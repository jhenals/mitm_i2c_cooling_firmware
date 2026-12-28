// secure_link.h  —  shared by sensor_node and controller.
// KEEP THIS FILE IDENTICAL IN BOTH SKETCH FOLDERS.
//
// Defines the protocol on the attacked I2C bus ("bus B"):
//   D0  : node -> controller : temp(2)                              = 2 bytes
//   D1a : node -> controller : temp(2) | ctr(4) | tag16(temp|ctr)    = 22 bytes
//   D1b : controller -> node : nonce(8)
//         node -> controller : temp(2) | tag16(temp|nonce)          = 18 bytes
// tag16(m) = first 16 bytes of HMAC-SHA256(K, m)   (RFC 2104 / NIST, 128-bit truncation)
// All integers are big-endian. temp = signed 16-bit, hundredths of a degree C.
#pragma once
#include <Arduino.h>
#include <string.h>
#include "mbedtls/md.h"
#include "secrets.h"

// ---------------- bus B parameters ----------------
static const uint8_t  NODE_ADDR  = 0x30;     // I2C address of the sensor node (slave)
static const uint32_t BUS_B_FREQ = 100000;   // 100 kHz standard mode

// ---------------- modes ----------------
enum Mode : uint8_t { MODE_D0 = 0, MODE_D1A = 1, MODE_D1B = 2 };

static const size_t LEN_D0    = 2;
static const size_t LEN_D1A   = 22;
static const size_t LEN_D1B   = 18;
static const size_t NONCE_LEN = 8;
static const size_t TAG_LEN   = 16;

// D0 "no reading yet" marker (0x8000 = INT16_MIN)
static const int16_t TEMP_NONE = INT16_MIN;

inline const char* modeName(uint8_t m) {
  switch (m) { case MODE_D0: return "D0"; case MODE_D1A: return "D1a"; case MODE_D1B: return "D1b"; }
  return "?";
}
inline bool parseMode(const String& s, uint8_t& out) {
  String t = s; t.toLowerCase();
  if (t == "d0")  { out = MODE_D0;  return true; }
  if (t == "d1a") { out = MODE_D1A; return true; }
  if (t == "d1b") { out = MODE_D1B; return true; }
  return false;
}

// ---------------- byte helpers (big-endian) ----------------
inline void putU16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
inline void putU32(uint8_t* p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v & 0xFF; }
inline uint16_t getU16(const uint8_t* p) { return ((uint16_t)p[0] << 8) | p[1]; }
inline uint32_t getU32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

// ---------------- crypto ----------------
// Full HMAC-SHA256 with an explicit key (used by the self-test).
inline bool hmacSha256(const uint8_t* key, size_t keyLen,
                       const uint8_t* msg, size_t len, uint8_t out[32]) {
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  return md != nullptr && mbedtls_md_hmac(md, key, keyLen, msg, len, out) == 0;
}

// tag16 = HMAC-SHA256(HMAC_KEY, msg) truncated to 128 bits.
inline bool tag16(const uint8_t* msg, size_t len, uint8_t out[TAG_LEN]) {
  uint8_t full[32];
  bool ok = hmacSha256(HMAC_KEY, sizeof(HMAC_KEY), msg, len, full);
  memcpy(out, full, TAG_LEN);
  memset(full, 0, sizeof(full));
  return ok;
}

// Constant-time comparison: always looks at all n bytes, no early exit,
// so the time taken does not reveal how many leading bytes were correct.
inline bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  volatile uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

// RFC 4231, test case 2. Both boards must print PASS.
inline bool hmacSelfTest() {
  const uint8_t key[] = { 'J', 'e', 'f', 'e' };
  const char* data = "what do ya want for nothing?";
  const uint8_t expect[32] = {
    0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
    0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43 };
  uint8_t out[32];
  if (!hmacSha256(key, sizeof(key), (const uint8_t*)data, strlen(data), out)) return false;
  return ctEqual(out, expect, 32);
}

// Short key fingerprint (first 4 bytes of HMAC(K, "fp")) so you can check
// both boards hold the same key without printing the key itself.
inline uint32_t keyFingerprint() {
  uint8_t t[TAG_LEN];
  const uint8_t m[] = { 'f', 'p' };
  tag16(m, sizeof(m), t);
  return getU32(t);
}

inline void printHex(Print& p, const uint8_t* b, size_t n) {
  for (size_t i = 0; i < n; i++) { if (b[i] < 16) p.print('0'); p.print(b[i], HEX); }
}
