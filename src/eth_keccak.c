#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <lua.h>
#include <lauxlib.h>

#define KECCAK_RATE 136
#define KECCAK_ROUNDS 24

static const uint64_t keccak_round_constants[KECCAK_ROUNDS] = {
  0x0000000000000001ULL, 0x0000000000008082ULL,
  0x800000000000808aULL, 0x8000000080008000ULL,
  0x000000000000808bULL, 0x0000000080000001ULL,
  0x8000000080008081ULL, 0x8000000000008009ULL,
  0x000000000000008aULL, 0x0000000000000088ULL,
  0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL,
  0x8000000000008089ULL, 0x8000000000008003ULL,
  0x8000000000008002ULL, 0x8000000000000080ULL,
  0x000000000000800aULL, 0x800000008000000aULL,
  0x8000000080008081ULL, 0x8000000000008080ULL,
  0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const unsigned int keccak_rotation_offsets[25] = {
  0,  1, 62, 28, 27,
 36, 44,  6, 55, 20,
  3, 10, 43, 25, 39,
 41, 45, 15, 21,  8,
 18,  2, 61, 56, 14,
};

static const unsigned int keccak_pi_lane[25] = {
   0, 10, 20,  5, 15,
  16,  1, 11, 21,  6,
   7, 17,  2, 12, 22,
  23,  8, 18,  3, 13,
  14, 24,  9, 19,  4,
};

static uint64_t rotl64(uint64_t value, unsigned int shift) {
  if (shift == 0) {
    return value;
  }
  return (value << shift) | (value >> (64U - shift));
}

static uint64_t load64_le(const unsigned char *input) {
  uint64_t value = 0;
  size_t i;
  for (i = 0; i < 8; i++) {
    value |= ((uint64_t)input[i]) << (8 * i);
  }
  return value;
}

static void store64_le(unsigned char *output, uint64_t value) {
  size_t i;
  for (i = 0; i < 8; i++) {
    output[i] = (unsigned char)((value >> (8 * i)) & 0xffU);
  }
}

static void keccak_f1600(uint64_t state[25]) {
  unsigned int round;
  for (round = 0; round < KECCAK_ROUNDS; round++) {
    uint64_t c[5];
    uint64_t d[5];
    uint64_t b[25];
    unsigned int x;
    unsigned int y;

    for (x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (x = 0; x < 5; x++) {
      for (y = 0; y < 25; y += 5) {
        state[y + x] ^= d[x];
      }
    }
    for (x = 0; x < 25; x++) {
      b[keccak_pi_lane[x]] = rotl64(state[x], keccak_rotation_offsets[x]);
    }
    for (y = 0; y < 25; y += 5) {
      for (x = 0; x < 5; x++) {
        state[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)]);
      }
    }
    state[0] ^= keccak_round_constants[round];
  }
}

static void keccak_256_bytes(const unsigned char *input, size_t input_len, unsigned char output[32]) {
  uint64_t state[25];
  unsigned char block[KECCAK_RATE];
  size_t offset = 0;
  size_t remaining;
  size_t i;

  memset(state, 0, sizeof(state));

  while (input_len >= KECCAK_RATE) {
    for (i = 0; i < (KECCAK_RATE / 8); i++) {
      state[i] ^= load64_le(input + offset + (i * 8));
    }
    keccak_f1600(state);
    offset += KECCAK_RATE;
    input_len -= KECCAK_RATE;
  }

  memset(block, 0, sizeof(block));
  if (input_len > 0) {
    memcpy(block, input + offset, input_len);
  }
  block[input_len] = 0x01;
  block[KECCAK_RATE - 1] |= 0x80;

  for (i = 0; i < (KECCAK_RATE / 8); i++) {
    state[i] ^= load64_le(block + (i * 8));
  }
  keccak_f1600(state);

  remaining = 32;
  offset = 0;
  while (remaining > 0) {
    unsigned char lane[8];
    size_t take;

    store64_le(lane, state[offset / 8]);
    take = remaining < 8 ? remaining : 8;
    memcpy(output + offset, lane, take);
    remaining -= take;
    offset += take;
  }
}

static void bytes_to_hex(const unsigned char *input, size_t input_len, char *output) {
  static const char hex[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < input_len; i++) {
    output[i * 2] = hex[(input[i] >> 4) & 0x0fU];
    output[i * 2 + 1] = hex[input[i] & 0x0fU];
  }
}

static int l_digest(lua_State *L) {
  size_t input_len = 0;
  const unsigned char *input = (const unsigned char *)luaL_checklstring(L, 1, &input_len);
  unsigned char output[32];

  keccak_256_bytes(input, input_len, output);
  lua_pushlstring(L, (const char *)output, sizeof(output));
  return 1;
}

static int l_digest_hex(lua_State *L) {
  size_t input_len = 0;
  const unsigned char *input = (const unsigned char *)luaL_checklstring(L, 1, &input_len);
  unsigned char output[32];
  char hex_output[64];

  keccak_256_bytes(input, input_len, output);
  bytes_to_hex(output, sizeof(output), hex_output);
  lua_pushlstring(L, hex_output, sizeof(hex_output));
  return 1;
}

int luaopen_eth_keccak(lua_State *L) {
  luaL_Reg funcs[] = {
    {"digest", l_digest},
    {"digest_hex", l_digest_hex},
    {NULL, NULL}
  };

#if LUA_VERSION_NUM >= 502
  luaL_newlib(L, funcs);
#else
  lua_newtable(L);
  luaL_register(L, NULL, funcs);
#endif
  return 1;
}
