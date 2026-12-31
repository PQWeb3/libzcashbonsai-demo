# Contributing to libzcashbonsai-demo

First off, thank you for taking the time to contribute.

This project is a strict C99, zero-heap implementation of Bonsai (ZIP 274) verification. It is currently a **verify-only prototype**: `zpq_verify()` is implemented and passes the official KAT vectors, while public key derivation, signing, WASM/JNI bindings, and production hardening are not yet available. 

Contributions that help close these gaps, or that improve the existing verification code and its tests, are highly welcome.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [I Have a Question](#i-have-a-question)
- [I Want to Contribute](#i-want-to-contribute)
- [Reporting Bugs](#reporting-bugs)
- [Suggesting Enhancements](#suggesting-enhancements)
- [Styleguides](#styleguides)
  - [Git Usage](#git-usage)
  - [Coding Style](#coding-style)

## Code of Conduct

This project and everyone participating in it is governed by the [Zcash Code of Conduct](https://github.com/zcash/zcash/blob/master/code_of_conduct.md). By participating, you are expected to uphold this code. Please report unacceptable behavior as documented in the code of conduct.

## I Have a Question

> **Note:** We assume that you have read the available documentation for this project, including the `README.md` and the comments in the source files, before asking a question.

Before you ask a question, please search the existing [Issues](https://github.com/PQWeb3/libzcashbonsai-demo/issues) to see if someone has already asked it. If you find a suitable issue and still need clarification, you can add your question to that thread. It is also advisable to search the internet for answers first.

If you still need to ask a question:
- Open a new [Issue](https://github.com/PQWeb3/libzcashbonsai-demo/issues/new). Provide as much context as possible about what you are trying to achieve, and include relevant platform, compiler, and version information.
- Please be aware that this project is maintained on a best-effort basis. We appreciate your patience while waiting for a response.

## I Want to Contribute

> ### Legal Notice
> When contributing to this project, you must agree that you have authored 100% of the content, that you have the necessary rights to the content, and that the content you contribute may be provided under the project license (Apache-2.0).

### Project Structure

The project is intentionally minimal and has no external dependencies beyond the C standard library and the bundled BLAKE2 implementation.

- `src/` contains the C99 implementation:
  - `blake2/blake2.h` — BLAKE2s/BLAKE2b interface: states, params, API.
  - `blake2/blake2b.c` — BLAKE2b implementation.
  - `blake2/blake2s.c` — BLAKE2s implementation.
  - `zpq_params.h` — Bonsai protocol constants and parameter block.
  - `zpq_verify.h` / `zpq_verify.c` — The verification entry point.
- `test/` contains the KAT regression driver and generated test vectors:
  - `test_verify.c` — Driver for `zpq_verify()`.
  - `test_verify.h` — Generated from `kat.json`; **do not edit by hand**.
  - `kat.json` — Official Bonsai KAT vectors.
- `badges/` — SVG badges used in the README.
- `.github/workflows/` — CI workflows.

### Project Versioning

This project does not yet have a public release. The current state is a verify-only prototype. API stability is not guaranteed until a `v1.0` release; breaking changes may occur without notice before that point.

---

### Reporting Bugs

#### Before Submitting a Bug Report
A good bug report should not leave others needing to chase you up for more information. Before submitting a report:
- Determine if the behavior is truly a bug and not an error on your side (e.g., incompatible compiler flags, missing headers, or violating the documented preconditions of `zpq_verify()`).
- Check the existing [Issues](https://github.com/PQWeb3/libzcashbonsai-demo/issues) to see if the bug has already been reported.
- Collect information about the problem:
  - OS, platform, and architecture (e.g., Linux/x86_64, macOS/ARM64, Windows/MSVC).
  - Compiler and version (e.g., GCC 11, Clang 14, MSVC 19.30).
  - The inputs and resulting output, provided that revealing these values does not impact your privacy or security.
  - Whether the issue is reliably reproducible.

#### How to Submit a Good Bug Report

> ⚠️ **Security Notice:** Never report security-related issues, vulnerabilities, or bugs involving sensitive information to the public issue tracker. Security issues must be reported privately at [GitHub Security Advisory](https://github.com/PQWeb3/libzcashbonsai-demo/security/advisories/new).

We use GitHub Issues to track bugs and unexpected behavior. If you run into an issue:
- Open a new [Issue](https://github.com/PQWeb3/libzcashbonsai-demo/issues/new).
- **Expected vs. Actual Behavior:** Clearly describe what you expected to happen and what actually occurred.
- **Reproduction Steps:** Provide step-by-step instructions to recreate the issue. A minimal, reproducible test case (e.g., a short C snippet or specific input data/KAT vector) is highly appreciated.
- **Environment Details:** Specify your operating system, compiler, compiler version, and any relevant build flags (e.g., `-O3`, `-march=native`).
- **Leave Labeling to Us:** Please do not apply labels to the issue; the project team will triage and label it accordingly.

---

### Suggesting Enhancements

This section guides you through submitting an enhancement suggestion, including completely new features and minor improvements to existing functionality.

#### Before Submitting an Enhancement
- Read the existing code and comments to determine if the functionality is already provided.
- Search the existing [Issues](https://github.com/PQWeb3/libzcashbonsai-demo/issues) to see if the enhancement has already been suggested.
- Ensure your idea fits the scope of the project. This project is a strict C99 Bonsai library, not a general-purpose cryptography toolkit. Keep in mind that features should be useful to the intended audience: C/C++ projects, browser (WASM) wallets, and Android (Kotlin/Java via JNI) projects that cannot or do not want to introduce a Rust toolchain.

#### How to Submit a Good Enhancement Suggestion
Enhancement suggestions are tracked as [GitHub issues](https://github.com/PQWeb3/libzcashbonsai-demo/issues).
- Use a **clear and descriptive title** for the issue.
- Provide a **step-by-step description of the suggested enhancement** in as much detail as possible.
- **Describe the current behavior** and **explain which behavior you expected to see instead**, and why.
- **Explain why this enhancement would be useful** to the intended audience.

---

## Styleguides

### Git Usage

This project uses a merge-based workflow with a strong preference for preserving commit history.
- Commits should represent discrete, semantic changes.
- Avoid "work in progress" commits in the final history. If a commit is intentionally partial, the commit message must clearly document what remains to be done.
- When a commit has multiple authors, add `Co-Authored-By: Name <email>` metadata to the commit message.
- **Commit messages and PR titles must follow the `xxx：content` format** (prefix followed by a **full-width colon** `：` and the description). Examples:
  ```text
  fix：correct context length check in zpq_verify
  docs：add KAT output to README
  test：add negative KAT vectors
  ```
- When a commit changes the public API or the semantics of existing behavior, update the relevant comments and documentation in the same commit.

### Coding Style

The project holds its code to a high standard of quality, prioritizing clarity, portability, and security. Violation of any of the following rules is likely to require changes before a pull request is accepted.

#### Formatting
Formatting is mandatory. All C sources must be formatted with `clang-format` using the repository's `.clang-format` file before submitting a pull request. Run:
```bash
clang-format -i src/zpq_*.c src/zpq_*.h src/blake2/*.c src/blake2/*.h test/*.c
```
*Do not reformat generated files such as `test/test_verify.h`.*

#### Language and Portability
- The code must be **strict C99**. Do not use compiler extensions, Variable Length Arrays (VLAs), or features from later C standards.
- **No heap allocation.** All state must live on the stack or in static `.bss` buffers.
- No `malloc`, `calloc`, `realloc`, or `free`.
- Do not rely on unspecified behavior, implementation-defined behavior, or platform-specific integer sizes beyond what `<stdint.h>` guarantees.
- The code must compile cleanly with `-std=c99 -Wall -Wextra` on GCC and Clang, and with MSVC in C mode.

#### Naming and Structure
- Use the `zpq_` prefix for public symbols and file-scope helpers.
- Keep functions small and focused. Prefer static helper functions over monolithic functions.
- Public headers must be self-contained and include what they use.
- Every public function must have a Doxygen-style comment block describing its arguments, return value, and any preconditions.
- Use `bool` for boolean results and `size_t` for lengths and indices.

#### Security and Correctness
- Do not introduce secret-dependent branches or memory accesses in code that handles secret material (constant-time execution is a goal).
- Zeroize sensitive buffers with `secure_zero_memory()` (from `blake2.h`) or an equivalent mechanism that the compiler cannot optimize away.
- Do not log, print, or otherwise expose secret material.
- New cryptographic code must be accompanied by KAT vectors or other reproducible tests. If the official KAT does not cover the new code path, explain why in the pull request.

#### Tests
- Every behavior change must be covered by a test in the `test/` directory.
- Tests must be deterministic and reproducible. Do not depend on wall-clock time, network access, or random inputs unless the test explicitly seeds them.
- The KAT regression driver must continue to pass. Do not modify generated headers by hand; regenerate them from `kat.json` using the appropriate generator script.

#### Serialization
Serialization formats and serialized data impose a permanent compatibility burden. If you add or change a serialized format:
- Version it at the top level.
- Document the format thoroughly in the source comments.
- Do not change an existing format in a way that breaks previously serialized data without a version bump.

## Attribution

This guide is based on the template supplied by the [contributing.md](https://contributing.md/) project, with structural adaptations from the `librustzcash` contributing guide.