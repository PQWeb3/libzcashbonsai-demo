# libzcashbonsai-demo

[![Multi-platform KAT test (macOS)](https://github.com/PQWeb3/libzcashbonsai-demo/actions/workflows/kat-macos.yml/badge.svg)](https://github.com/PQWeb3/libzcashbonsai-demo/actions/workflows/kat-macos.yml)
[![Multi-platform KAT test (Linux & Windows)](https://github.com/PQWeb3/libzcashbonsai-demo/actions/workflows/kat-Windows+linux.yml/badge.svg)](https://github.com/PQWeb3/libzcashbonsai-demo/actions/workflows/kat-Windows+linux.yml)
<br>
![License](badges/License-Apache%202.0-blue.svg)
![Language](badges/language-C99-blue.svg)
![Platform](badges/platform.svg)

A strict C99, zero-heap implementation of Bonsai (ZIP 274) verification for
Zcash. This repository is a **verify-only prototype**: it contains
`zpq_verify()` and a bundled BLAKE2s/BLAKE2b implementation, and it passes the
official KAT vectors for both Regular and Custody modes (positive and negative
cases).

## Repository Layout

```
.
├── .github/
│   └── workflows/                 # CI
├── src/
│   ├── blake2/
│   │   ├── blake2.h               # BLAKE2s/BLAKE2b interface: states, params, API
│   │   ├── blake2b.c              # BLAKE2b implementation
│   │   └── blake2s.c              # BLAKE2s implementation
│   ├── zpq_params.h               # Bonsai protocol constants and parameter block
│   ├── zpq_verify.c               # Verification implementation
│   └── zpq_verify.h               # Public interface for zpq_verify()
├── test/
│   ├── kat.json                   # Official Bonsai KAT vectors
│   ├── test_verify.c              # KAT regression driver for zpq_verify()
│   └── test_verify.h              # Generated from kat.json; do not edit by hand
├── badges/
├── .clang-format
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

## Features

- Strict C99, no heap, no VLA, no compiler extensions
- Self-contained BLAKE2s/BLAKE2b implementation, no external dependencies
- `zpq_verify()` for Bonsai (ZIP 274) signatures, Regular and Custody modes
- Verified against the official KAT vectors (positive and negative cases)
- Portable across MSVC, GCC, Clang, and any C99-compatible compiler
- No dynamic allocation; all state lives on the stack

## Status

| Component | Status |
|---|---|
| `zpq_verify()` | Implemented, passes official KAT |
| `zpq_derive_public_key()` | Not implemented in this repository |
| `zpq_sign()` | Not implemented in this repository |
| CI | Ready for zpq_verify() |

The full implementation (derive, sign, WASM, JNI) is in a private, self-use
state and is not part of this prototype. See `CONTRIBUTING.md` for the intended
direction.

## Constants

| Constant | Value |
|---|---|
| `ZPQ_N` | 20 |
| `ZPQ_PUBLIC_KEY_BYTES` | 40 |
| `ZPQ_SIGNATURE_BYTES` | 7812 |
| `ZPQ_MAX_CONTEXT_BYTES` | 255 |

See `src/zpq_params.h` for the complete parameter block, personalization
strings, and tree height arrays.

## API

```c
bool zpq_verify(const uint8_t *public_key, size_t pk_len,
                const uint8_t *message, size_t message_len,
                const uint8_t *context, size_t context_len,
                const uint8_t *signature, size_t signature_len);
```

Returns `true` if and only if the signature is valid for the given public key,
message, and context. Arguments and preconditions are documented in
`src/zpq_verify.h`.

### Return Values

`zpq_verify()` returns `bool`: `true` on valid signature, `false` otherwise.
Invalid argument combinations (wrong `pk_len`, `signature_len`, `context_len`,
or `NULL` pointer with non-zero length) return `false`.

## Integration

This project does not use CMake or Makefile. You compile the source files
directly with your C compiler. Copy `src/blake2/blake2.h`,
`src/blake2/blake2b.c`, `src/blake2/blake2s.c`, `src/zpq_params.h`,
`src/zpq_verify.h`, and `src/zpq_verify.c` into your project, then compile them
alongside your own code. No library installation is required.

Recommended compilation with GCC/Clang:

```bash
cc -std=c99 -O3 -march=native -mtune=native -Wall -Wextra \
   youapp.c src/zpq_verify.c src/blake2/blake2b.c src/blake2/blake2s.c \
   -o youapp
./youapp
```

If `zpq_verify.h` or `blake2.h` is placed in a different directory than your
source file, add the include path:

```bash
cc -std=c99 -I src -I src/blake2 your_app.c src/zpq_verify.c \
   src/blake2/blake2b.c src/blake2/blake2s.c -o your_app
```

## Usage Examples

### Verify a signature

```c
#include "zpq_verify.h"
#include <stdint.h>
#include <stdio.h>

int main(void) {
    const uint8_t *pk = /* 40 bytes */;
    const uint8_t *sig = /* 7812 bytes */;
    const uint8_t *msg = (const uint8_t *)"hello";
    const uint8_t *ctx = (const uint8_t *)"";

    bool ok = zpq_verify(pk, ZPQ_PUBLIC_KEY_BYTES,
                         msg, 5,
                         ctx, 0,
                         sig, ZPQ_SIGNATURE_BYTES);

    printf("%s\n", ok ? "valid" : "invalid");
    return ok ? 0 : 1;
}
```



## Testing

The `test/` directory contains the KAT regression driver:

- `test_verify.c` — iterates over every vector in `test_verify.h`, calls
  `zpq_verify()`, and compares the result with the `valid` field.
- `test_verify.h` — generated from `test/kat.json`; do not edit by hand.
- `kat.json` — official Bonsai KAT vectors, including both `regular` and
  `custody` cases with `valid: true` and `valid: false`.

Build and run:

```bash
cc -std=c99 -O3 -march=native -mtune=native -Wall -Wextra \
   test/test_verify.c src/zpq_verify.c src/blake2/blake2b.c src/blake2/blake2s.c \
   -o test_verify
./test_verify
```

Expected output:

```
test_libzcashbonsai_verify...  ok  (avg ... s)
```

The test program exits with 0 when all vectors match expectation and non-zero
if any vector fails.

## Contributing

See `CONTRIBUTING.md`. Contributions that help close the gaps listed under
[Status](#status), or that improve the existing verification code and its
tests, are welcome.

- **Formatting**: all C sources must be formatted with `clang-format` using the
  repository's `.clang-format` before submitting a pull request. Run:

  ```bash
  clang-format -i src/zpq_*.c src/zpq_*.h src/blake2/*.c src/blake2/*.h test/*.c
  ```

- **Commit messages and PR titles** must follow the `xxx：content` format
  (prefix followed by a full-width colon and the description), e.g.:

  ```
  fix：correct context length check in zpq_verify
  docs：add KAT output to README
  test：add negative KAT vectors
  ```

## Notes

- `zpq_verify()` performs no heap allocation. All state lives on the stack
  (arena 56 × 20 = 1120 bytes plus hash state).
- The bundled BLAKE2 implementation is not the official BLAKE2 reference
  implementation; it is a self-contained C99 implementation used by this
  project.
- This is a portable implementation, prioritizing clarity and portability over
  speed. It has no platform-specific SIMD optimization.
- `test_verify.h` is generated from `kat.json`; do not edit it by hand.

## License

Licensed under the Apache License 2.0. See the [LICENSE](LICENSE) file for
details.