// secrets.example.h  —  template with a PLACEHOLDER key. Copy it to secrets.h and edit THAT file.
// secrets.h must be identical on both boards. Git ignores it: never put a real key in this template.
//
// 1. Generate a fresh 32-byte (256-bit) key on your PC:
//      python3 -c "import secrets;print(', '.join(f'0x{b:02x}' for b in secrets.token_bytes(32)))"
// 2. Paste the output between the braces below, in BOTH sketch folders.
// 3. Set KEY_IS_PLACEHOLDER to 0.
// At boot both boards print a "key fingerprint": it must be the same on both.
#pragma once
#include <stdint.h>

#define KEY_IS_PLACEHOLDER 1

static const uint8_t HMAC_KEY[32] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
  0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
