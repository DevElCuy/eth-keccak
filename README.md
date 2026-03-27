# lua5.1-eth-keccak

LuaRocks-ready Keccak-256 module for Ethereum-style hashing on standard Lua 5.1.

## API
- `require("eth_keccak").digest(input)` returns 32 raw bytes.
- `require("eth_keccak").digest_hex(input)` returns a lowercase hex digest.

## Notes
- This module is stateless and allocation-light on the hot path.
- The release rockspec is pinned to the immutable `v0.1.0` source tag.

## Build Locally
```bash
cd /sandbox/lua5.1-eth-keccak
luarocks make --local eth-keccak-0.1.0-1.rockspec
```

## Quick Test
```bash
lua5.1 -e 'require("luarocks.loader"); local k=require("eth_keccak"); print(k.digest_hex("abc"))'
```
Expected:
```text
4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45
```
