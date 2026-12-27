# Contributing to KeepSync

Thank you for your interest in contributing to KeepSync.

## Prerequisites

- CMake 3.25+ and Ninja
- A C++23 compiler (GCC 13+, Clang 17+, Apple Clang, or MSVC 19.38+)
- Optional: Rust stable toolchain (for `sdk/rust`), Zig (for `sdk/zig`), `clang-format`

## Building and testing

```bash
cmake --preset release -DKEEPSYNC_WARNINGS_AS_ERRORS=ON
cmake --build --preset release --parallel
ctest --test-dir build/release --output-on-failure
```

KeepSync targets Linux, Windows (MSVC and Clang-CL), and macOS. Changes touching headers, parsers, or `sdk/cpp/keepsync.hpp` should compile cleanly with warnings treated as errors.

## Code style

- Follow `.clang-format` (Chromium style, 2-space indentation, `NamespaceIndentation: All`).
- Keep `sdk/cpp/keepsync.hpp` compatible with C11 and C++17/20/23/26 under `-fno-exceptions -fno-rtti`.
- Do not add forced-retention attributes (`[[gnu::used]]`, `#[used]`, `/INCLUDE:`) to SDK markers.
- Add regression tests in `tests/` for parser, SIMD, or adapter changes (especially corrupt/truncated inputs).

## Pull requests

1. Create a focused branch for one logical change (Conventional Commits: `feat:`, `fix:`, `refactor:`, `perf:`, `docs:`, `ci:`, `build:`, `test:`).
2. Run `clang-format --dry-run --Werror` on touched C/C++ files and `ctest --test-dir build/release --output-on-failure`.
3. Describe what changed, why, and which checks were executed.

## Releases

KeepSync uses semantic versioning tags (`vMAJOR.MINOR.PATCH`). Pushing a `v*` tag triggers `.github/workflows/release.yml`, which builds and tests precompiled archives for `linux-x64`, `linux-arm64`, `windows-x64`, and `macos-arm64`, generates `SHA256SUMS.txt`, and publishes a GitHub Release using `.github/release.yml`.
