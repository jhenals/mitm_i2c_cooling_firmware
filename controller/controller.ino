// =====================================================================
//  controller.ino  —  ESP32 (classic, DevKit) cooling controller
//  IoT Security project: MITM on the I2C sensor bus of a cooling controller
//
//  Role: I2C MASTER on bus B. Every READ_PERIOD_MS it asks the sensor node
//  for a reading, verifies it according to the mode (D0 / D1a / D1b),
//  applies the fail policy (P1 hold last value / P2 fail safe) and drives
//  the fan relay with hysteresis (ON above 30.00 C, OFF below 28.00 C).
//  One CSV "LOG" line per read = the data for the results tables.
//
//  Board: Arduino-ESP32 core 3.x, board "ESP32 Dev Module".
//
//  Serial commands (115200 baud, end with newline):
//    mode d0|d1a|d1b   protocol (must match the sensor node)
//    policy p1|p2      P1 = hold last value, P2 = fail safe (fan ON + ALARM)
//    n <1..100>        consecutive missing/rejected reads before the policy acts
//    run 0|1           pause / resume polling (fan state is kept)
//    resetctr          forget the last accepted D1a counter (do it on the node too)
//    status            print settings
//    selftest          HMAC test vector (RFC 4231, test case 2)
//  Mode, policy and N are saved in flash.
// =====================================================================
#include <Wire.h>
#include <Preferences.h>
#include "esp_random.h"
#include "bootloader_random.h"
#include "secure_link.h"

// ---------------- pins ----------------
#define BUSB_SDA        21
#define BUSB_SCL        23
#define RELAY_PIN       18
#define RELAY_ACTIVE_LOW 1      // most cheap relay modules switch ON with a LOW input

// ---------------- control / timing parameters (fill the report tables with these) ----------------
#define READ_PERIOD_MS  2000    // one reading every 2 s
#define FAN_ON_CENTI    3000    // fan ON  above 30.00 C
#define FAN_OFF_CENTI   2800    // fan OFF below 28.00 C
#define D1B_WAIT_MS     20       // W: pause between "write nonce" and "read answer"
#define D1B_TIMEOUT_MS  50      // T: max time from nonce write to answer received
#define I2C_TIMEOUT_MS  100     // Wire timeout (bounds clock stretching by the Pico)
#define DEFAULT_N       3

enum Policy : uint8_t { P1_HOLD = 1, P2_FAILSAFE = 2 };
// "RES_" prefix: plain R_OK is already a macro in the ESP32 toolchain (unistd.h).
enum Result : uint8_t { RES_OK, RES_MISSING, RES_BAD_LEN, RES_BAD_TAG, RES_OLD_CTR, RES_TIMEOUT };
// Keep this struct ABOVE the first function: the Arduino IDE inserts its automatic
// function prototypes there, and some of them use Reading.
struct Reading {
  Result   result  = RES_MISSING;
  int16_t  rxTemp  = TEMP_NONE;   // temperature claimed in the frame (even if rejected)
  uint32_t ctr     = 0;           // D1a counter in the frame
  uint32_t latency = 0;           // us, from start of the exchange to end of verification
};

static const char* resultName(Result r) {
  switch (r) {
    case RES_OK: return "OK"; case RES_MISSING: return "MISSING"; case RES_BAD_LEN: return "BAD_LEN";
    case RES_BAD_TAG: return "BAD_TAG"; case RES_OLD_CTR: return "OLD_CTR"; case RES_TIMEOUT: return "TIMEOUT";
  }
  return "?";
}

// ---------------- state ----------------
static Preferences prefs;
static uint8_t  mode   = MODE_D0;
static uint8_t  policy = P2_FAILSAFE;
static uint8_t  nFail  = DEFAULT_N;
static bool     running = true;

static uint32_t lastCtr   = 0;          // D1a: highest counter accepted so far (kept in flash)
static int16_t  usedTemp  = TEMP_NONE;  // last ACCEPTED temperature (what the controller acts on)
static uint32_t fails     = 0;          // consecutive missing/rejected reads
static bool     failSafe  = false;
static bool     fanOn     = true;       // safe default until the first valid reading

// =====================================================================
//  Bus helpers
// =====================================================================
static size_t readFrame(uint8_t* buf, size_t len) {
  size_t got = Wire.requestFrom((uint16_t)NODE_ADDR, len);
  size_t k = 0;
  while (Wire.available()) { int b = Wire.read(); if (k < len) buf[k] = (uint8_t)b; k++; }
  return (got == len && k == len) ? len : 0;
}

static bool allZero(const uint8_t* b, size_t n) { uint8_t o = 0; for (size_t i = 0; i < n; i++) o |= b[i]; return o == 0; }

// =====================================================================
//  The three protocols
// =====================================================================
static Reading readD0() {
  Reading r; uint8_t f[LEN_D0];
  uint32_t t0 = micros();
  if (readFrame(f, LEN_D0) != LEN_D0) { r.result = RES_MISSING; r.latency = micros() - t0; return r; }
  r.rxTemp = (int16_t)getU16(f);
  r.result = (r.rxTemp == TEMP_NONE) ? RES_MISSING : RES_OK;   // D0 accepts anything else: no protection
  r.latency = micros() - t0;
  return r;
}

static Reading readD1a() {
  Reading r; uint8_t f[LEN_D1A];
  uint32_t t0 = micros();
  if (readFrame(f, LEN_D1A) != LEN_D1A) { r.result = RES_MISSING; r.latency = micros() - t0; return r; }
  r.rxTemp = (int16_t)getU16(f);
  r.ctr    = getU32(f + 2);
  if (allZero(f, LEN_D1A)) { r.result = RES_MISSING; r.latency = micros() - t0; return r; }  // node not ready

  uint8_t expect[TAG_LEN];
  tag16(f, 6, expect);                                      // 1) authenticity + integrity
  if (!ctEqual(expect, f + 6, TAG_LEN)) r.result = RES_BAD_TAG;
  else if (r.ctr <= lastCtr)            r.result = RES_OLD_CTR; // 2) freshness = "newer than last accepted"
  else {
    r.result = RES_OK;
    lastCtr = r.ctr;
    prefs.putUInt("last_ctr", lastCtr);                     // survive a controller reboot
  }
  r.latency = micros() - t0;
  return r;
}

static Reading readD1b() {
  Reading r;
  uint8_t nonce[NONCE_LEN];
  esp_fill_random(nonce, NONCE_LEN);                        // hardware RNG (entropy enabled in setup)

  uint32_t t0 = micros();
  Wire.beginTransmission((uint16_t)NODE_ADDR);              // transaction 1: send the nonce
  Wire.write(nonce, NONCE_LEN);
  if (Wire.endTransmission() != 0) { r.result = RES_MISSING; r.latency = micros() - t0; return r; }

  delay(D1B_WAIT_MS);                                       // give the node time to compute the HMAC

  uint8_t f[LEN_D1B];                                       // transaction 2: read the answer
  size_t got = readFrame(f, LEN_D1B);
  uint32_t elapsed = micros() - t0;
  if (got != LEN_D1B) { r.result = RES_MISSING; r.latency = elapsed; return r; }
  r.rxTemp = (int16_t)getU16(f);
  if (allZero(f, LEN_D1B)) { r.result = RES_MISSING; r.latency = elapsed; return r; }

  uint8_t msg[2 + NONCE_LEN], expect[TAG_LEN];
  memcpy(msg, f, 2);
  memcpy(msg + 2, nonce, NONCE_LEN);                        // the nonce WE chose, not one from the bus
  tag16(msg, sizeof(msg), expect);

  if (elapsed > (uint32_t)D1B_TIMEOUT_MS * 1000UL)    r.result = RES_TIMEOUT;   // delayed answer
  else if (!ctEqual(expect, f + 2, TAG_LEN))          r.result = RES_BAD_TAG;   // forged / old answer
  else                                                r.result = RES_OK;
  r.latency = micros() - t0;
  // the nonce is a local variable: it is used for exactly one answer and then forgotten
  return r;
}

// =====================================================================
//  Fail policy + fan control
// =====================================================================
static void setFan(bool on) {
  fanOn = on;
  digitalWrite(RELAY_PIN, (on ^ (RELAY_ACTIVE_LOW == 1)) ? HIGH : LOW);
}

static void control(const Reading& r) {
  if (r.result == RES_OK) {
    usedTemp = r.rxTemp;
    fails = 0;
    if (failSafe) { failSafe = false; Serial.println("# ALARM cleared: valid readings resumed"); }
  } else {
    fails++;
    if (fails >= nFail && policy == P2_FAILSAFE && !failSafe) {
      failSafe = true;
      Serial.printf("# ALARM: %lu consecutive missing/rejected readings -> FAIL SAFE (fan ON)\n", (unsigned long)fails);
    }
    // P1: nothing to do -> keeps acting on usedTemp (the last accepted value)
  }

  if (failSafe || usedTemp == TEMP_NONE) setFan(true);       // fail safe, or no valid reading yet
  else if (usedTemp > FAN_ON_CENTI)      setFan(true);
  else if (usedTemp < FAN_OFF_CENTI)     setFan(false);
  // between 28 and 30 C: keep the current state (hysteresis)
}

static void logLine(const Reading& r) {
  // LOG,ms,mode,policy,result,rx_temp_c,ctr,latency_us,fails,used_temp_c,fan,alarm
  Serial.printf("LOG,%lu,%s,P%u,%s,", (unsigned long)millis(), modeName(mode), policy, resultName(r.result));
  if (r.rxTemp == TEMP_NONE) Serial.print(""); else Serial.printf("%.2f", r.rxTemp / 100.0f);
  Serial.printf(",%lu,%lu,%lu,", (unsigned long)r.ctr, (unsigned long)r.latency, (unsigned long)fails);
  if (usedTemp == TEMP_NONE) Serial.print(""); else Serial.printf("%.2f", usedTemp / 100.0f);
  Serial.printf(",%d,%d\n", fanOn ? 1 : 0, failSafe ? 1 : 0);
}

// =====================================================================
//  Serial commands
// =====================================================================
static void printStatus() {
  Serial.printf("# controller | mode=%s policy=P%u N=%u run=%d | last_ctr=%lu | W=%dms T=%dms period=%dms | key_fp=%08lX%s\n",
                modeName(mode), policy, nFail, running ? 1 : 0, (unsigned long)lastCtr,
                D1B_WAIT_MS, D1B_TIMEOUT_MS, READ_PERIOD_MS,
                (unsigned long)keyFingerprint(), KEY_IS_PLACEHOLDER ? " (PLACEHOLDER KEY!)" : "");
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
    cmd.toLowerCase(); arg.toLowerCase();

    if (cmd == "mode") {
      uint8_t m;
      if (parseMode(arg, m)) { mode = m; prefs.putUChar("mode", m); fails = 0; printStatus(); }
      else Serial.println("# usage: mode d0|d1a|d1b");
    } else if (cmd == "policy") {
      if (arg == "p1")      { policy = P1_HOLD;     prefs.putUChar("policy", policy); failSafe = false; printStatus(); }
      else if (arg == "p2") { policy = P2_FAILSAFE; prefs.putUChar("policy", policy); printStatus(); }
      else Serial.println("# usage: policy p1|p2");
    } else if (cmd == "n") {
      long v = arg.toInt();
      if (v >= 1 && v <= 100) { nFail = (uint8_t)v; prefs.putUChar("n", nFail); printStatus(); }
      else Serial.println("# usage: n 1..100");
    } else if (cmd == "run") {
      running = (arg != "0"); printStatus();
    } else if (cmd == "resetctr") {
      lastCtr = 0; prefs.putUInt("last_ctr", 0);
      Serial.println("# last accepted counter reset to 0 (run 'resetctr' on the node too)");
    } else if (cmd == "status") {
      printStatus();
    } else if (cmd == "selftest") {
      Serial.printf("# HMAC self-test (RFC 4231 TC2): %s\n", hmacSelfTest() ? "PASS" : "FAIL");
    } else if (cmd.length()) {
      Serial.println("# commands: mode d0|d1a|d1b, policy p1|p2, n <1..100>, run 0|1, resetctr, status, selftest");
    }
  }
}

// =====================================================================
void setup() {
  Serial.begin(115200);
  delay(1500);

  // Open drain: LOW = pull IN1 to GND (relay ON), HIGH = let go (relay OFF). A 3.3 V
  // "HIGH" may not be fully OFF for a 5 V relay board. Only for active-LOW boards.
  pinMode(RELAY_PIN, RELAY_ACTIVE_LOW ? OUTPUT_OPEN_DRAIN : OUTPUT);
  setFan(true);                                  // safe state at power-up

  // True randomness for D1b nonces. Without Wi-Fi/BT, esp_random() is only
  // pseudo-random unless this entropy source is enabled (ESP-IDF docs).
  // We never use Wi-Fi, BT or the ADC on this board, so it can stay enabled.
  bootloader_random_enable();

  prefs.begin("ctrl", false);
  mode    = prefs.getUChar("mode", MODE_D0);   if (mode > MODE_D1B) mode = MODE_D0;
  policy  = prefs.getUChar("policy", P2_FAILSAFE); if (policy != P1_HOLD && policy != P2_FAILSAFE) policy = P2_FAILSAFE;
  nFail   = prefs.getUChar("n", DEFAULT_N);    if (nFail < 1) nFail = DEFAULT_N;
  lastCtr = prefs.getUInt("last_ctr", 0);

  Wire.begin(BUSB_SDA, BUSB_SCL, BUS_B_FREQ);
  Wire.setTimeOut(I2C_TIMEOUT_MS);

  Serial.printf("# HMAC self-test (RFC 4231 TC2): %s\n", hmacSelfTest() ? "PASS" : "FAIL");
  printStatus();
  Serial.printf("# pins: SDA=%d SCL=%d relay=%d\n", BUSB_SDA, BUSB_SCL, RELAY_PIN);   // compare with the wires
  Serial.println("LOG,ms,mode,policy,result,rx_temp_c,ctr,latency_us,fails,used_temp_c,fan,alarm");
}

void loop() {
  static uint32_t lastRead = 0;
  handleSerial();
  if (!running || millis() - lastRead < READ_PERIOD_MS) { delay(1); return; }
  lastRead = millis();

  Reading r;
  switch (mode) {
    case MODE_D0:  r = readD0();  break;
    case MODE_D1A: r = readD1a(); break;
    case MODE_D1B: r = readD1b(); break;
  }
  control(r);
  logLine(r);
}
