<div align="center">

# KeepSync

[![CI](https://github.com/WeekAhrin/keepsync/actions/workflows/ci.yml/badge.svg)](https://github.com/WeekAhrin/keepsync/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/WeekAhrin/keepsync?include_prereleases&sort=semver)](https://github.com/WeekAhrin/keepsync/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/WeekAhrin/keepsync/badge)](https://scorecard.dev/viewer/?uri=github.com/WeekAhrin/keepsync)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-blue.svg)](https://en.cppreference.com/w/cpp/23)
[![CMake](https://img.shields.io/badge/CMake-3.25%2B-064F8C?logo=cmake)](https://cmake.org/)
[![Highway](https://img.shields.io/badge/Highway-1.4.0-orange.svg)](https://github.com/google/highway)
[![BLAKE3](https://img.shields.io/badge/BLAKE3-1.8.9-green.svg)](https://github.com/BLAKE3-team/BLAKE3)

</div>

**Cross-language dead-code stripping engine for C++, Rust, and Zig** — keeping **Kotlin/Java (Android R8/ProGuard)**, **GPU shaders**, **Apple ld64**, **WebAssembly**, and **asset bundles** in exact lockstep with native linker GC.

## The problem -> How KeepSync solves it

**The problem:** Native linkers (`--gc-sections`, `-dead_strip`, `/OPT:REF`, LTO) aggressively delete unused C++, Rust, and Zig functions—but the other side of your boundary cannot see what survived. Android R8/ProGuard either keeps dead JNI methods alive (bloating APK/DEX size) or strips live ones (crashing at runtime with `UnsatisfiedLinkError`). Ubershaders, Swift bridges, Wasm exports, and icon fonts suffer the exact same drift, forcing teams to maintain brittle hand-written keep rules.

**How KeepSync solves it:** Tiny `KSYN1` keep-markers live *inside* compiled functions without forced-retention attributes (`[[gnu::used]]`, `#[used]`, `/INCLUDE:`). When the native linker drops a function, its marker disappears automatically. KeepSync scans the surviving binaries via `mmap` + runtime-dispatched Highway SIMD and emits minimal, deterministic rules—zero manual ProGuard files, zero stale shader variants, and bidirectional verification against `classes.dex`.

```text
C++ / Rust / Zig + LTO (--gc-sections / -dead_strip / /OPT:REF)
                         │
                         ▼  (only surviving KSYN1 markers remain)
            keepsync sync --config keepsync.toml libapp.so
       ┌────────────┬────────────┬────────────┬────────────┐
       ▼            ▼            ▼            ▼            ▼
  R8/ProGuard   GPU Shaders  Apple ld64   Wasm .rsp   Asset/Font
  keepsync.pro  CMake/.h/    exports.exp  exports.rsp  manifest &
  (+DEX verify) SPIR-V/bin                            codepoints
```

## Quick start

### Prebuilt binaries

Download precompiled archives for `linux-x64`, `linux-arm64`, `windows-x64`, and `macos-arm64` (with `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/WeekAhrin/keepsync/releases).

### Build from source

```bash
# Linux / macOS
cmake --preset release -DKEEPSYNC_WARNINGS_AS_ERRORS=ON
cmake --build --preset release --parallel
ctest --test-dir build/release --output-on-failure

# Windows (MSVC Developer Command Prompt)
cmake --preset windows-msvc-release -DKEEPSYNC_WARNINGS_AS_ERRORS=ON
cmake --build --preset windows-msvc-release --parallel
ctest --test-dir build/windows-msvc-release --output-on-failure
```

### Basic usage

```bash
keepsync init --preset android --out keepsync.toml
keepsync sync --config keepsync.toml --prune-shaders --verify-dex classes.dex libapp.so
keepsync report libapp.so --html report.html
```

## Shader pipeline configuration (`[shaders]`)

`keepsync sync --prune-shaders` compiles live shaders into a BLAKE3 content-addressed cache and prunes dead outputs across `shaderc`, `glslc`, `glslangValidator`, and `dxc`:

```toml
[shaders]
shader_dir = "shaders"
cache_dir = ".keepsync-cache/shaders"
output_dir = "build/shaders"
include_dirs = ["shaders/common"]
varying_def = "shaders/varying.def.sc"
extra_args = []
preprocessor = ["my-pp", "--stage", "{stage}", "-i", "{input}", "-o", "{output}"]
```

| Field | Description |
| --- | --- |
| `include_dirs` | Extra `#include` search directories forwarded to the compiler (and hashed for cache invalidation). CLI: `--shader-include-dir` (repeatable). |
| `varying_def` | Varying definition file path (e.g. `varying.def.sc` for bgfx `shaderc`). CLI: `--shader-varying-def`. |
| `output_dir` | Destination directory for compiled shader binaries. CLI: `--shader-out-dir`. |
| `extra_args` | Extra verbatim flags appended to the shader compiler command line. |
| `preprocessor` | Optional argv template executed into a temp file in `cache_dir` before hashing/compiling. Placeholders: `{input}`, `{output}`, `{stage}` (`vs`/`fs`/`cs`), `{shader}` (stem), `{dir}` (source parent directory). Both command and output are folded into the BLAKE3 cache key; temp files are removed cleanly afterwards. |

Override the shader compiler executable with `--shader-compiler <path>`.

## Modules

- **SDKs (`sdk/`)**: single-header C11/C++17–26 (`sdk/cpp/keepsync.hpp`), `#![no_std]` Rust (`sdk/rust`), and Zig (`sdk/zig`).
- **Format parsers (`src/formats/`)**: ELF32/64 (LE/BE), Mach-O/Fat, PE32/PE32+, Wasm, and DEX v35–v41 with R8 `mapping.txt`.
- **Base engine (`src/base/`)**: `config`, `scanner`, `verifier`, `explainer`, `differ`, `budget`, and JSON/HTML treemap `report`.
- **Adapters (`src/adapters/`)**: `jvm_r8`, `gpu_shader` (BLAKE3 cache), `apple` (`.exp`), `wasm` (`.rsp`), and `asset` manifests.

## CLI commands

| Command | Purpose |
| --- | --- |
| `scan` | Discover surviving markers via `mmap` + Highway SIMD |
| `emit` | Emit R8, CMake/header/spec shader rules, Apple `.exp`, Wasm `.rsp`, and asset manifests |
| `sync` | Run full pipeline from `keepsync.toml` (optional `--prune-shaders`, `--verify-dex`, `--shader-*` overrides) |
| `verify` | Bidirectionally verify JNI and shader markers against `classes.dex` and `mapping.txt` |
| `explain` | Trace which symbol or relocation keeps a marker alive |
| `diff` | Compare sections, symbols, markers, and DEX deltas between two builds |
| `check` | Enforce size budgets, forbidden symbols, and required markers |
| `report` | Generate self-contained HTML treemap (no external CDN) and JSON output |
| `init` | Generate a starter `keepsync.toml` (`android` or `generic-cpp`) |

## Supported platforms

- **Linux** (`x86_64`, `arm64`) — GCC 13+, Clang 17+ (`-Wl,--gc-sections`)
- **Windows** (`x64`) — MSVC, Clang-CL, MinGW (`/Gy /OPT:REF /OPT:ICF`)
- **macOS** (`arm64`, `x86_64`) — Apple Clang (`-Wl,-dead_strip`)

## Integrations & documentation

| Resource | Description |
| --- | --- |
| [Marker ABI v1](spec/marker-abi-v1.md) | Wire format for `KSYN1` and configurable `[[scan.custom_schemas]]` |
| [CMake integration](integrations/cmake/KeepSync.cmake) | `keepsync_enable_sync` and `keepsync_check_budgets` helpers |
| [Gradle plugin](integrations/gradle-plugin) | AGP 8/9/10 plugin (`dev.keepsync.gradle`) with pure-Kotlin fallback |
| [GitHub Action](integrations/github-action/action.yml) | CI checks, PR diff summaries, and HTML treemap upload |
| [Examples](examples) | C++23 JNI/shader demo and Android configuration example |
| [Contributing](CONTRIBUTING.md) | Build prerequisites, code style, and release process |
| [Security](SECURITY.md) | Private vulnerability reporting policy |

## License

Licensed under the [Apache License 2.0](LICENSE).
