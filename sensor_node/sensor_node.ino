// =====================================================================
//  sensor_node.ino  —  classic ESP32 sensor node (Freenove FNK0090, ESP32-WROOM-32E)
//  IoT Security project: MITM on the I2C sensor bus of a cooling controller
//
//  Role:
//   * Sensor side (private, NOT attacked): reads the temperature sensor.
//     Choose it with SENSOR_TYPE below:
//       SENSOR_DHT11 : one data wire with its own timing protocol (not I2C)
//       SENSOR_LM75  : LM75 / TMP102 on "bus A", hardware I2C MASTER (Wire1)
//   * Bus B (attacked): hardware I2C SLAVE (Wire) at NODE_ADDR, answering the
//     controller in mode D0, D1a or D1b (see secure_link.h).
//   * Prints the TRUE temperature on serial = ground truth for the experiments.
//   * TEST MODE (command "test 35"): sends a temperature that YOU choose, to check
//     the link and the relay without a working sensor. Those log lines start with
//     TEST instead of NODE: they are NOT measurements. It is always off after a
//     restart, and it is never saved.
//
//  IMPORTANT, how a classic ESP32 answers as an I2C slave:
//   It cannot hold the clock (no slave clock stretching), so there is no time
//   to build an answer when the master starts reading. The hardware sends
//   whatever is ALREADY in its 32-byte transmit FIFO, and the Arduino core
//   calls onRequest() only AFTER the read has finished. Therefore:
//     - every answer is loaded in advance with Wire.slaveWrite();
//     - onRequest() means "the loaded frame has just been read";
//     - between two answers a "not ready" frame is loaded, never an old one.
//
//  Board: Arduino-ESP32 core 3.x, board "ESP32 Dev Module".
//
//  Serial commands (115200 baud, end with newline):
//    mode d0|d1a|d1b   set the protocol (saved in flash, must match controller)
//    resetctr          restart the D1a counter at 1 (also do it on the controller)
//    test 35           TEST MODE: send 35 C instead of the sensor reading (-20 to 60)
//    test off          back to the real sensor (a restart does the same)
//    sensor            show how the last sensor readings went (use it to debug wiring)
//    bus               check bus B: wire levels, state, traffic seen (blocks for about 2 s)
//    busreset          restart the bus B hardware by hand
//    scan              LM75 only: list the I2C addresses on bus A (LM75 = 0x48)
//    status            print settings
//    selftest          HMAC test vector (RFC 4231, test case 2)
//    help
// =====================================================================
#include <Wire.h>

#include <Preferences.h>
#include "soc/i2c_struct.h"    // I2C0.status_reg.bus_busy
#include "driver/gpio.h"       // gpio_get_level(): reads a pin that the I2C hardware is using
#include "esp_system.h"        // esp_reset_reason()
#include "secure_link.h"

#if !CONFIG_IDF_TARGET_ESP32
#error "This sketch is for the classic ESP32. Select Tools > Board > ESP32 Dev Module."
#endif

// ---------------- which temperature sensor is connected? ----------------
#define SENSOR_DHT11 1
#define SENSOR_LM75  2
#define SENSOR_TYPE  SENSOR_DHT11      // <-- change to SENSOR_LM75 for an LM75 / TMP102

// ---------------- pins (classic ESP32) ----------------
// Never use GPIO 6-11 (module flash). Avoid the strapping pins 0, 2, 5, 12, 15.
// GPIO 33 appears twice because only ONE sensor type is used at a time.
#define DHT_PIN  33    // DHT11 pin S (V to 3.3V, G to GND)
#define BUSA_SDA 32    // LM75 SDA   (4.7k pull-up to 3.3V)
#define BUSA_SCL 33    // LM75 SCL   (4.7k pull-up to 3.3V)
#define BUSB_SDA 25    // to controller / Pico SDA (5.1k pull-up to 3.3V)
#define BUSB_SCL 27    // to controller / Pico SCL (5.1k pull-up to 3.3V)

#define LM75_ADDR      0x48   // A2..A0 = GND. TMP102 with ADD0=GND is also 0x48.
#if SENSOR_TYPE == SENSOR_DHT11
#define SAMPLE_MS      2500   // the DHT11 datasheet asks for MORE than 2 s between reads
#else
#define SAMPLE_MS      500    // the LM75A needs up to 300 ms per conversion
#endif
#define SENSOR_LOST_MS 8000   // no good reading for this long: stop sending a temperature
#define LOG_MS         1000   // how often we print the NODE line
#define SENSOR_INFO_MS 10000  // no good reading: print the sensor details this often
#define CTR_BLOCK      100    // D1a: counters reserved in flash per write
#define BUS_A_FREQ     100000
#define BUSY_MAX_MS    20     // longest wait for a quiet bus B before loading anyway
#define BUS_STUCK_MS   1000   // bus B busy for this long without a pause: restart it (a read takes < 3 ms)
#define BUS_RETRY_MS   300    // bus B not running: try to start it again this often
#define BUS_QUIET_US   400    // both wires high for this long = nobody is talking

// ---------------- state shared between loop() and the I2C callbacks ----------------
// The callbacks run in the I2C slave task, loop() in the Arduino task: every
// access to shared data AND to the transmit FIFO happens while holding gLock.
// (A mutex, not a spinlock, because Wire.slaveWrite() may block.)
static SemaphoreHandle_t gLock;
struct Guard {
  Guard()  { xSemaphoreTake(gLock, portMAX_DELAY); }
  ~Guard() { xSemaphoreGive(gLock); }
};

static volatile uint8_t gMode = MODE_D0;
static int16_t  gTemp = TEMP_NONE;       // the temperature we SEND, 0.01 degC

// Used only by loop() and the serial commands, never by the callbacks:
static int16_t  gReal     = TEMP_NONE;   // latest reading of the real sensor (ground truth)
static bool     gTestOn   = false;       // test mode: gTemp = gTestTemp instead of gReal
static int16_t  gTestTemp = TEMP_NONE;   // kept in RAM only, so a restart always ends test mode

// The next answer: first "pending" (built, waiting for a quiet bus), then
// "loaded" (in the FIFO, will be sent at the next read).
static uint8_t  gFrame[LEN_D1A];
static size_t   gFrameLen     = 0;
static bool     gPending      = false;
static uint32_t gPendingSince = 0;
static bool     gLoaded       = false;

// D1a
static uint32_t gNextCtr     = 1;        // counter that goes into the next frame
static uint32_t gCtrReserved = 0;        // never send a counter >= this (flash bound)

// D1b
static uint8_t  gNonce[NONCE_LEN];
static uint32_t gNonceSeq    = 0;        // +1 every time a nonce arrives
static bool     gNonceFresh  = false;

// statistics (evidence for pre-play: the Pico asks for EXTRA frames)
static uint32_t gServed = 0, gNotReady = 0, gNonces = 0, gBadWrites = 0;
static uint32_t gForced = 0;             // frames loaded although bus B looked busy

// state of the bus B hardware
static bool     gBusOk       = false;    // the I2C slave is running
static bool     gRebuild     = false;    // bus B, mode or source changed: build a new answer
static uint32_t gBusRestarts = 0;        // recoveries since boot (last column of the NODE line)
static uint32_t gBusFails    = 0;        // failed attempts to start it since boot

static Preferences prefs;

// =====================================================================
//  Temperature sensor
//  sensorPoll() is called in every loop(). It returns true when a reading has
//  just finished; "ok" then says if it is good. It never blocks for long,
//  because in D1b the answer must be computed within a few milliseconds.
// =====================================================================
static uint32_t gSensorOk = 0, gSensorBad = 0;

#if SENSOR_TYPE == SENSOR_DHT11
// DHT11 conversation on one wire:
//   1. we pull the wire low for at least 18 ms ("start"), then release it;
//   2. the sensor answers with one low/high pulse, then sends 40 bits;
//   3. every bit starts with a falling edge. The time to the NEXT falling edge
//      tells its value: about 78 us = 0, about 125 us = 1.
// An interrupt stores the time of each falling edge, and we decode afterwards.
#define DHT_START_MS   20
#define DHT_LISTEN_MS  10     // the whole answer takes about 5 ms
#define DHT_BIT_US     100    // shorter = 0, longer = 1

static volatile uint32_t gEdge[48];
static volatile uint8_t  gEdges = 0;
static uint8_t gDhtRaw[5];
static uint8_t gDhtEdges = 0;
static const char* gDhtResult = "no reading yet";

static void IRAM_ATTR onDhtEdge() {
  uint8_t n = gEdges;
  if (n < 48) { gEdge[n] = micros(); gEdges = n + 1; }
}

static bool dhtDecode(int16_t& centi) {
  uint8_t n = gEdges;
  gDhtEdges = n;
  memset(gDhtRaw, 0, sizeof(gDhtRaw));
  if (n == 0)  { gDhtResult = "no answer (check S, V, G)"; return false; }
  if (n < 41)  { gDhtResult = "incomplete answer (loose wire?)"; return false; }
  for (int i = 0; i < 40; i++) {                       // the last 41 edges enclose the 40 bits
    uint32_t us = gEdge[n - 40 + i] - gEdge[n - 41 + i];
    if (us < 50 || us > 180) { gDhtResult = "bad bit timing"; return false; }
    gDhtRaw[i / 8] = (gDhtRaw[i / 8] << 1) | (us > DHT_BIT_US ? 1 : 0);
  }
  // Check byte = sum of the other four. It finds ACCIDENTAL errors only: anyone
  // can compute a sum, so it gives no protection against an attacker.
  uint8_t sum = gDhtRaw[0] + gDhtRaw[1] + gDhtRaw[2] + gDhtRaw[3];
  if (sum != gDhtRaw[4])            { gDhtResult = "wrong check byte"; return false; }
  if (gDhtRaw[0] == 0 && sum == 0)  { gDhtResult = "all zeros"; return false; }
  centi = (int16_t)(gDhtRaw[2] * 100 + (gDhtRaw[3] & 0x0F) * 10);   // whole degrees + tenths
  if (gDhtRaw[3] & 0x80) centi = -centi;               // sign bit
  if (centi < -2000 || centi > 6000) { gDhtResult = "outside -20..60 C"; return false; }
  gDhtResult = "OK";
  return true;
}

static void sensorBegin() {
  pinMode(DHT_PIN, OUTPUT_OPEN_DRAIN | PULLUP);        // open drain: we only ever pull low
  digitalWrite(DHT_PIN, HIGH);                         // HIGH = released
}

static bool sensorPoll(uint32_t now, int16_t& centi, bool& ok) {
  static enum { WAIT, START, LISTEN } state = WAIT;
  static uint32_t lastStart = 0, since = 0;            // first read after SAMPLE_MS (sensor needs 1 s)
  switch (state) {
    case WAIT:
      if (now - lastStart < SAMPLE_MS) return false;
      lastStart = since = now;
      digitalWrite(DHT_PIN, LOW);
      state = START;
      return false;
    case START:
      if (now - since < DHT_START_MS) return false;
      gEdges = 0;
      attachInterrupt(digitalPinToInterrupt(DHT_PIN), onDhtEdge, FALLING);
      digitalWrite(DHT_PIN, HIGH);
      since = now;
      state = LISTEN;
      return false;
    case LISTEN:
      if (now - since < DHT_LISTEN_MS) return false;
      detachInterrupt(digitalPinToInterrupt(DHT_PIN));
      state = WAIT;
      ok = dhtDecode(centi);
      return true;
  }
  return false;
}

static void sensorInfo() {
  Serial.printf("# DHT11 on GPIO %d: last=%s | edges=%u (normal: 42) | bytes=%u %u %u %u %u | good=%lu bad=%lu\n",
                DHT_PIN, gDhtResult, gDhtEdges, gDhtRaw[0], gDhtRaw[1], gDhtRaw[2], gDhtRaw[3], gDhtRaw[4],
                (unsigned long)gSensorOk, (unsigned long)gSensorBad);
}

#else  // ---------------- LM75 / TMP102 on bus A ----------------
// Reads the temperature register (pointer 0x00). Returns false on NACK.
// LM75 (9/11-bit) and TMP102 (12-bit) both satisfy: degC = (int16)raw / 256.
static bool readChip(int16_t& centi) {
  Wire1.beginTransmission((uint8_t)LM75_ADDR);
  Wire1.write((uint8_t)0x00);                              // pointer = temperature
  if (Wire1.endTransmission(false) != 0) return false;     // false = repeated start
  if (Wire1.requestFrom((uint8_t)LM75_ADDR, (size_t)2) != 2) return false;
  uint8_t msb = Wire1.read();
  uint8_t lsb = Wire1.read();
  int16_t raw = (int16_t)((msb << 8) | lsb);
  centi = (int16_t)(((int32_t)raw * 100) / 256);
  return true;
}

static void scanBusA() {
  int found = 0;
  for (uint8_t a = 0x08; a < 0x78; a++) {
    Wire1.beginTransmission(a);
    if (Wire1.endTransmission() == 0) { Serial.printf("# bus A: device at 0x%02X\n", a); found++; }
  }
  Serial.printf("# bus A scan done, %d device(s)\n", found);
}

static void sensorBegin() {
  if (!Wire1.begin(BUSA_SDA, BUSA_SCL, BUS_A_FREQ)) Serial.println("# ERROR: bus A init failed");
  Wire1.setTimeOut(10);
}

static bool sensorPoll(uint32_t now, int16_t& centi, bool& ok) {
  static uint32_t last = 0;
  if (now - last < SAMPLE_MS) return false;
  last = now;
  ok = readChip(centi);
  return true;
}

static void sensorInfo() {
  Serial.printf("# LM75 on bus A: good=%lu bad=%lu (type 'scan' to look for it)\n",
                (unsigned long)gSensorOk, (unsigned long)gSensorBad);
}
#endif

// =====================================================================
//  Bus B: loading answers. Call these only while holding gLock.
// =====================================================================

// Replace whatever is in the FIFO by a "not ready" frame, which the controller
// logs as MISSING. In D0 that is the 0x8000 marker, because 0x0000 would be a
// valid 0.00 C. In D1a/D1b it is all zeros.
static void loadNotReady() {
  uint8_t z[LEN_D1A] = { 0 };
  size_t len = (gMode == MODE_D1A) ? LEN_D1A : (gMode == MODE_D1B) ? LEN_D1B : LEN_D0;
  if (gMode == MODE_D0) putU16(z, (uint16_t)TEMP_NONE);
  Wire.slaveWrite(z, len);                 // empties the FIFO first, then writes
  gPending = false;
  gLoaded  = false;
}

static void setPending(const uint8_t* f, size_t len) {
  memcpy(gFrame, f, len);
  gFrameLen     = len;
  gPending      = true;
  gPendingSince = millis();
}

// =====================================================================
//  Bus B: start, check and recover the I2C slave hardware
// =====================================================================

// True once both wires have been high for BUS_QUIET_US. During a transfer at
// 100 kHz the clock goes low every 10 us, so this means "nobody is talking".
static bool busQuiet(uint32_t maxWaitUs) {
  uint32_t t0 = micros(), quietSince = t0;
  while (true) {
    uint32_t now = micros();
    if (!gpio_get_level((gpio_num_t)BUSB_SDA) || !gpio_get_level((gpio_num_t)BUSB_SCL)) quietSince = now;
    else if (now - quietSince >= BUS_QUIET_US) return true;
    if (now - t0 >= maxWaitUs) return false;
  }
}

// (Re)start the slave. Espressif's start code FAILS if the bus is in use at that
// moment, and it does not try again: the node would stay silent until its next
// reboot. So we wait for a quiet bus first, and loop() repeats a failed start.
static bool busStart(uint32_t maxWaitUs) {
  Guard g;                                 // the callbacks cannot be in the middle of something
  // D1a: if a frame was loaded, the controller may have read it without us
  // noticing. Skip its counter, so that a counter is never sent twice.
  if (gBusOk && gLoaded && gMode == MODE_D1A) gNextCtr++;
  if (gBusOk) Wire.end();                  // also releases both wires if our side held them
  gBusOk = false;
  gNonceFresh = false;
  pinMode(BUSB_SDA, INPUT_PULLUP);
  pinMode(BUSB_SCL, INPUT_PULLUP);
  if (busQuiet(maxWaitUs)) gBusOk = Wire.begin((uint8_t)NODE_ADDR, BUSB_SDA, BUSB_SCL, BUS_B_FREQ);
  if (gBusOk) gRebuild = true; else gBusFails++;
  loadNotReady();                          // something defined for the very first read
  return gBusOk;
}

static void printBusFail() {
  Serial.printf("# BUS B ERROR: cannot start, SDA=%d SCL=%d (0 = held low), trying again\n",
                gpio_get_level((gpio_num_t)BUSB_SDA), gpio_get_level((gpio_num_t)BUSB_SCL));
}

// Called in every loop(): notices a stuck or stopped bus B and restarts it.
static void busCheck(uint32_t now) {
  static uint32_t lastIdle = 0, lastCheck = 0, lastTry = 0, tries = 0;
  if (now - lastCheck > 100) lastIdle = now;           // loop() was blocked: start measuring again
  lastCheck = now;
  bool stuck = false;
  if (gBusOk) {
    if (!I2C0.status_reg.bus_busy) { lastIdle = now; return; }
    if (now - lastIdle < BUS_STUCK_MS) return;
    stuck = true;
  } else if (now - lastTry < BUS_RETRY_MS) return;

  if (stuck) Serial.printf("# BUS B STUCK: busy for %d ms, SDA=%d SCL=%d, restarting it\n", BUS_STUCK_MS,
                           gpio_get_level((gpio_num_t)BUSB_SDA), gpio_get_level((gpio_num_t)BUSB_SCL));
  lastTry = lastIdle = now;
  tries++;
  if (busStart(5000)) {
    gBusRestarts++;
    Serial.printf("# BUS B RECOVERED at %lu ms after %lu attempt(s), restarts=%lu\n",
                  (unsigned long)now, (unsigned long)tries, (unsigned long)gBusRestarts);
    tries = 0;
  } else if (tries == 1 || tries % 30 == 0) {
    printBusFail();                                    // the first time, then about every 9 s
  }
}

// "bus" command. Watching for 2.2 s covers at least one read of the controller.
static void busInfo() {
  int sda = gpio_get_level((gpio_num_t)BUSB_SDA), scl = gpio_get_level((gpio_num_t)BUSB_SCL);
  bool busy = I2C0.status_reg.bus_busy;
  uint32_t n = 0, sdaLow = 0, sclLow = 0, t0 = millis();
  while (millis() - t0 < 2200) {
    n++;
    if (!gpio_get_level((gpio_num_t)BUSB_SDA)) sdaLow++;
    if (!gpio_get_level((gpio_num_t)BUSB_SCL)) sclLow++;
  }
  Serial.printf("# bus B: running=%d busy=%d | now SDA=%d SCL=%d | restarts=%lu failed_starts=%lu\n",
                gBusOk ? 1 : 0, busy ? 1 : 0, sda, scl, (unsigned long)gBusRestarts, (unsigned long)gBusFails);
  const char* verdict;
  if (sdaLow == n || sclLow == n)     verdict = "a wire is ALWAYS low: short circuit, or something holds it";
  else if (sdaLow == 0 && sclLow == 0) verdict = "no traffic seen: controller off or paused, or both wires loose";
  else if (sdaLow == 0)               verdict = "SCL moves but SDA never does: check the SDA wire (GPIO 25)";
  else if (sclLow == 0)               verdict = "SDA moves but SCL never does: check the SCL wire (GPIO 27)";
  else                                verdict = "both wires carry traffic: the wiring to this board looks fine";
  Serial.printf("# watched 2.2 s: SDA went low %s, SCL went low %s -> %s\n",
                sdaLow ? "yes" : "NO", sclLow ? "yes" : "NO", verdict);
}

static const char* resetReason() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON:  return "power on or EN button";
    case ESP_RST_BROWNOUT: return "BROWNOUT (supply voltage dropped)";
    case ESP_RST_SW:       return "software";
    case ESP_RST_PANIC:    return "CRASH";
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT: return "WATCHDOG";
    default:               return "other";
  }
}

// Move the pending frame into the FIFO, but not in the middle of a read: that
// would cut the frame being sent and look like an attack in the logs.
static void loadPending() {
  Guard g;
  if (!gPending || !gBusOk) return;
  if (I2C0.status_reg.bus_busy) {
    if (millis() - gPendingSince < BUSY_MAX_MS) return;    // try again in the next loop()
    gForced++;
  }
  Wire.slaveWrite(gFrame, gFrameLen);
  gPending = false;
  gLoaded  = true;
}

// =====================================================================
//  Bus B: I2C slave callbacks (keep them short: no crypto, no Serial)
// =====================================================================
static void onReceive(int n) {
  uint8_t buf[16]; int k = 0;
  while (Wire.available()) { int b = Wire.read(); if (k < (int)sizeof(buf)) buf[k] = (uint8_t)b; k++; }
  if (k == 0) return;
  Guard g;
  if (gMode == MODE_D1B && k == (int)NONCE_LEN) {
    memcpy(gNonce, buf, NONCE_LEN);
    gNonceSeq++;
    gNonceFresh = true;
    gNonces++;
    loadNotReady();               // an old answer must never be sent for a new nonce
  } else {
    gBadWrites++;
  }
}

// Classic ESP32: runs AFTER the master has finished reading.
static void onRequest() {
  Guard g;
  if (gLoaded) {
    gServed++;
    if (gMode == MODE_D1A) gNextCtr++;                     // this counter is now used up
  } else {
    gNotReady++;
  }

  if (gMode == MODE_D0 && gTemp != TEMP_NONE) {            // no crypto: reload at once
    uint8_t f[LEN_D0];
    putU16(f, (uint16_t)gTemp);
    Wire.slaveWrite(f, LEN_D0);
    gPending = false;
    gLoaded  = true;
  } else if (!gPending) {
    loadNotReady();                                        // loop() builds the next frame
  }
}

// =====================================================================
//  Frame preparation (runs in loop(), where the HMAC is computed)
// =====================================================================

// D0: keep the newest temperature loaded.
static void prepareD0(bool newSample) {
  Guard g;
  if (!newSample || gMode != MODE_D0) return;
  uint8_t f[LEN_D0];
  putU16(f, (uint16_t)gTemp);
  setPending(f, LEN_D0);
}

// D1a: keep a frame ready for counter gNextCtr, refreshed with every new sample.
static void prepareD1a(bool newSample) {
  uint32_t c; int16_t t; bool ready, allowed;
  { Guard g; c = gNextCtr; t = gTemp; ready = gLoaded || gPending; allowed = c < gCtrReserved; }
  if (t == TEMP_NONE || !allowed || (ready && !newSample)) return;

  uint8_t f[LEN_D1A];
  putU16(f, (uint16_t)t);
  putU32(f + 2, c);
  tag16(f, 6, f + 6);                              // tag over temp | ctr

  Guard g;
  if (gMode == MODE_D1A && gNextCtr == c) setPending(f, LEN_D1A);  // not consumed meanwhile
}

// D1a: reserve counters in flash BEFORE using them, so a reboot never reuses one.
static void reserveCounters() {
  uint32_t next, res;
  { Guard g; next = gNextCtr; res = gCtrReserved; }
  if (next + CTR_BLOCK / 2 < res) return;
  uint32_t newRes = next + CTR_BLOCK;
  prefs.putUInt("ctr_res", newRes);               // flash write first ...
  Guard g; gCtrReserved = newRes;                 // ... then allow use
}

// D1b: when a nonce arrives, answer temp | tag(temp | nonce).
static void prepareD1b() {
  uint8_t n[NONCE_LEN]; uint32_t seq; int16_t t;
  {
    Guard g;
    if (!gNonceFresh) return;
    memcpy(n, gNonce, NONCE_LEN); seq = gNonceSeq; t = gTemp; gNonceFresh = false;
  }
  if (t == TEMP_NONE) return;

  uint8_t msg[2 + NONCE_LEN];
  putU16(msg, (uint16_t)t);
  memcpy(msg + 2, n, NONCE_LEN);
  uint8_t f[LEN_D1B];
  memcpy(f, msg, 2);
  tag16(msg, sizeof(msg), f + 2);                  // tag over temp | nonce

  Guard g;
  if (gMode == MODE_D1B && gNonceSeq == seq) setPending(f, LEN_D1B);  // still the latest nonce
}

// =====================================================================
//  Serial commands
// =====================================================================
static void printStatus() {
  char src[32] = "real sensor";
  if (gTestOn) snprintf(src, sizeof(src), "TEST %.2f C (not real)", gTestTemp / 100.0f);
  Serial.printf("# sensor node | mode=%s | temperature=%s | next_ctr=%lu reserved=%lu | key_fp=%08lX%s\n",
                modeName(gMode), src, (unsigned long)gNextCtr, (unsigned long)gCtrReserved,
                (unsigned long)keyFingerprint(), KEY_IS_PLACEHOLDER ? " (PLACEHOLDER KEY!)" : "");
}

// "test <number>" and "test off".
static void testCommand(String arg) {
  arg.toLowerCase();
  if (arg == "off") {
    // Remove the test value at once, also from the FIFO. If the real sensor has
    // no reading, the controller then gets "not ready" and logs MISSING.
    gTestOn = false;
    { Guard g; gTemp = gReal; loadNotReady(); }
    gRebuild = true;
    Serial.println(gReal == TEMP_NONE ? "# TEST MODE OFF: real sensor again, but it has no good reading yet"
                                      : "# TEST MODE OFF: sending the real sensor again");
    return;
  }
  char* end;
  float v = strtof(arg.c_str(), &end);
  if (arg.length() == 0 || *end != 0 || !(v >= -20.0f && v <= 60.0f)) {   // "!(...)" also refuses nan
    Serial.println("# usage: test 35   (a number from -20 to 60, with a point: 28.5)   or: test off");
    return;
  }
  gTestTemp = (int16_t)lroundf(v * 100.0f);
  gTestOn = true;
  { Guard g; gTemp = gTestTemp; }
  gRebuild = true;
  Serial.printf("# TEST MODE ON: sending %.2f C. This is NOT a measurement. Type 'test off' to stop.\n", gTestTemp / 100.0f);
  Serial.println("TEST,ms,mode,true_temp_c,chip_ok,served,not_ready,nonces,bad_writes,next_ctr,forced,bus_ok,bus_restarts,test_temp_c");
}

static void handleSerial() {
  static String line;
  while (Serial.available()) {
    char ch = (char)Serial.read();
    if (ch == '\r') continue;
    if (ch != '\n') { if (line.length() < 64) line += ch; continue; }
    line.trim();
    String cmd = line, arg; line = "";
    int sp = cmd.indexOf(' ');
    if (sp > 0) { arg = cmd.substring(sp + 1); cmd = cmd.substring(0, sp); arg.trim(); }
    cmd.toLowerCase();

    if (cmd == "mode") {
      uint8_t m;
      if (parseMode(arg, m)) {
        { Guard g; gMode = m; gNonceFresh = false; loadNotReady(); }   // drop the old mode's frame
        gRebuild = true;
        prefs.putUChar("mode", m);
        printStatus();
      } else Serial.println("# usage: mode d0|d1a|d1b");
    } else if (cmd == "resetctr") {
      prefs.putUInt("ctr_res", 1 + CTR_BLOCK);
      { Guard g; gNextCtr = 1; gCtrReserved = 1 + CTR_BLOCK; loadNotReady(); }
      Serial.println("# counter reset to 1 (run 'resetctr' on the controller too)");
    } else if (cmd == "test") {
      testCommand(arg);
    } else if (cmd == "sensor") {
      sensorInfo();
    } else if (cmd == "bus") {
      busInfo();
    } else if (cmd == "busreset") {
      if (busStart(50000)) { gBusRestarts++; Serial.println("# bus B restarted by hand"); }
      else printBusFail();
    } else if (cmd == "scan") {
#if SENSOR_TYPE == SENSOR_LM75
      scanBusA();
#else
      Serial.println("# the DHT11 is not an I2C device, so there is nothing to scan: type 'sensor'");
#endif
    } else if (cmd == "status") {
      printStatus();
    } else if (cmd == "selftest") {
      Serial.printf("# HMAC self-test (RFC 4231 TC2): %s\n", hmacSelfTest() ? "PASS" : "FAIL");
    } else if (cmd.length()) {
      Serial.println("# commands: mode d0|d1a|d1b, resetctr, test <C>, test off, sensor, bus, busreset, scan, status, selftest");
    }
  }
}

// =====================================================================
void setup() {
  Serial.setTxBufferSize(1024);                     // long log lines must not delay a D1b answer
  Serial.begin(115200);
  delay(1500);
  gLock = xSemaphoreCreateMutex();

  prefs.begin("node", false);
  gMode = prefs.getUChar("mode", MODE_D0);
  if (gMode > MODE_D1B) gMode = MODE_D0;

  // D1a counter: start where the last reservation ended (all used counters are below it).
  uint32_t res = prefs.getUInt("ctr_res", 0);
  gNextCtr = (res == 0) ? 1 : res;
  gCtrReserved = 0;                                 // nothing usable until reserved
  reserveCounters();

  sensorBegin();

  // Bus B: hardware I2C slave
  Wire.onReceive(onReceive);
  Wire.onRequest(onRequest);
  Serial.printf("# reset reason: %s\n", resetReason());
  if (!busStart(50000)) printBusFail();             // loop() keeps trying

  Serial.printf("# HMAC self-test (RFC 4231 TC2): %s\n", hmacSelfTest() ? "PASS" : "FAIL");
  printStatus();
  Serial.println("NODE,ms,mode,true_temp_c,chip_ok,served,not_ready,nonces,bad_writes,next_ctr,forced,bus_ok,bus_restarts");
}

void loop() {
  static uint32_t lastGood = 0, lastLog = 0, lastInfo = 0;
  static bool chipOk = false;
  uint32_t now = millis();
  bool newSample = false;

  int16_t t = TEMP_NONE; bool ok = false;
  if (sensorPoll(now, t, ok)) {
    chipOk = ok;
    if (ok) { gSensorOk++; lastGood = now; gReal = t; if (!gTestOn) { newSample = true; Guard g; gTemp = t; } }
    else    { gSensorBad++; }
  }
  // Sensor lost: an old temperature must not go out with a fresh, valid tag.
  // The controller then logs MISSING and its fail policy takes over.
  if (gReal != TEMP_NONE && now - lastGood > SENSOR_LOST_MS) {
    gReal = TEMP_NONE;
    if (!gTestOn) { Guard g; gTemp = TEMP_NONE; loadNotReady(); }
    Serial.println(gTestOn ? "# ERROR: no good sensor reading for 8 s (the TEST value is still being sent)"
                           : "# ERROR: no good sensor reading for 8 s, temperature withdrawn");
  }
  // No good reading: show the sensor details now and then, without being asked.
  if (gReal != TEMP_NONE) lastInfo = now;
  else if (now - lastInfo >= SENSOR_INFO_MS) { lastInfo = now; sensorInfo(); }

  busCheck(now);
  if (gRebuild) { gRebuild = false; if (gTemp != TEMP_NONE) newSample = true; }

  if (gMode == MODE_D0)  prepareD0(newSample);
  if (gMode == MODE_D1A) { reserveCounters(); prepareD1a(newSample); }
  if (gMode == MODE_D1B) prepareD1b();
  loadPending();

  if (now - lastLog >= LOG_MS) {
    lastLog = now;
    uint32_t s, nr, nn, bw, nc, fo;
    { Guard g; s = gServed; nr = gNotReady; nn = gNonces; bw = gBadWrites; nc = gNextCtr; fo = gForced; }
    // true_temp_c is ALWAYS the real sensor. A test value appears only in the extra
    // last column of a TEST line, so a filter on "NODE," can never pick it up.
    Serial.printf("%s,%lu,%s,%.2f,%d,%lu,%lu,%lu,%lu,%lu,%lu,%d,%lu", gTestOn ? "TEST" : "NODE",
                  (unsigned long)now, modeName(gMode), gReal == TEMP_NONE ? NAN : gReal / 100.0f, chipOk ? 1 : 0,
                  (unsigned long)s, (unsigned long)nr, (unsigned long)nn, (unsigned long)bw, (unsigned long)nc,
                  (unsigned long)fo, gBusOk ? 1 : 0, (unsigned long)gBusRestarts);
    if (gTestOn) Serial.printf(",%.2f", gTestTemp / 100.0f);
    Serial.println();
  }

  handleSerial();
  delay(1);
}
