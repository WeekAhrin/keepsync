# KeepSync Marker ABI v1 Specification

## 1. Overview

KeepSync Marker ABI v1 (`KSYN1`) defines a compact, zero-dependency,
linker-GC-safe binary record format embedded directly in compiled artifacts
(ELF, Mach-O, PE/COFF, WebAssembly). It allows a post-link scanner to discover
which cross-boundary symbols (JNI classes/methods, shader features, assets,
Swift exports, WebAssembly exports, or custom entries) are genuinely **live**
after linker dead-code elimination.

## 2. Canonical Wire Format (`KSYN1`)

A `KSYN1` record consists of exactly **five consecutive NUL-terminated UTF-8
strings** with no alignment padding between fields:

```text
Offset   Field      Bytes
------   --------   --------------------------------
0        magic      'K' 'S' 'Y' 'N' '1' '\0'   (6 B)
6        domain     <utf8-bytes> '\0'
...      target     <utf8-bytes> '\0'
...      symbol     <utf8-bytes> '\0'
...      meta       <utf8-bytes> '\0'
```

### Field Semantics

| Field    | Required | Description |
| -------- | -------- | ----------- |
| `magic`  | Yes      | Literal ASCII tag `KSYN1` followed by `\0`. |
| `domain` | Yes      | Lowercase domain identifier (`jni`, `shader`, `asset`, `swift`, `wasm`, or custom). |
| `target` | May be empty | Owning container/type/shader/group (e.g., JVM class descriptor or shader name). |
| `symbol` | Yes      | Kept symbol, field, method, feature, or identifier. |
| `meta`   | May be empty | Auxiliary metadata (e.g., `<java_name><jvm_sig>` for JNI methods). |

### Standard Domain Mappings

| SDK Helper | `domain` | `target` | `symbol` | `meta` |
| ---------- | -------- | -------- | -------- | ------ |
| `KEEPSYNC_MARKER(d, t, s, m)` | `d` | `t` | `s` | `m` |
| `KEEPSYNC_JNI(cls, member)` | `"jni"` | `cls` | `member` | `""` |
| `KEEPSYNC_JNI_METHOD(cls, name, sig, member)` | `"jni"` | `cls` | `member` | `name sig` |
| `KEEPSYNC_SHADER_FEAT(shader, feat)` | `"shader"` | `shader` | `feat` | `""` |
| `KEEPSYNC_ASSET(group, id)` | `"asset"` | `group` | `id` | `""` |
| `KEEPSYNC_SWIFT(type, sym)` | `"swift"` | `type` | `sym` | `""` |
| `KEEPSYNC_WASM(sym)` | `"wasm"` | `""` | `sym` | `""` |

For `KEEPSYNC_JNI_METHOD`, `meta` concatenates the Java method name and JVM
descriptor (which always begins with `(`), e.g. `"render(IF)V"`. Parsers split
at the first `'('`.

### Validation Rules

- Embedded `\0` bytes inside any field are forbidden (they terminate the field).
- Non-ASCII control bytes (`0x01..0x1F`, `0x7F`) are rejected by strict parsers.
- Recommended maximum total record size: `4096` bytes (scanners may enforce a
  configurable upper bound when scanning arbitrary `.rodata` bytes).
- Trailing padding after the 5th `\0` is NOT part of the record.

## 3. Custom Schemas (`[[scan.custom_schemas]]`)

Projects with existing NUL- or delimiter-separated marker records can declare
custom decoders in `keepsync.toml` without modifying KeepSync:

```toml
[[scan.custom_schemas]]
name = "custom-jni"
prefix = "MY_JNI_KEEP\\0"
default_domain = "jni"
delimiter = "\\0"
field_count = 3
target_field = -1       # -1 uses [jni].class as fallback target
symbol_field = 2
meta_fields = [0, 1]    # joined with '|' -> "<name>|<sig>"
```

Fields are validated against the same printable-character and maximum-length
rules as `KSYN1`.

## 4. Section Placement

| Platform / Format | Default Placement | Opt-In Custom Section |
| ----------------- | ----------------- | --------------------- |
| ELF (Linux/Android) | `.rodata` (per-variable under `-fdata-sections`) | `.rodata.keepsync` |
| Mach-O (macOS/iOS) | `__TEXT,__const` | `__TEXT,__keepsync` |
| PE/COFF (Windows) | `.rdata` (per-COMDAT under `/Gy`) | `.rdata$keepsync` |
| WebAssembly | `.rodata` data segment | (default `.rodata`) |

### Do NOT Use Mergeable String Sections

Markers MUST NOT be placed in `SHF_MERGE | SHF_STRINGS` (e.g., `.rodata.str1.1`).
String tail-merging or deduplication can split the 5-tuple across unrelated
offsets, breaking sequential field parsing.

### Per-TU GC Granularity Caveat

On ELF, placing all markers in one translation unit into a single named section
`.rodata.keepsync` causes `--gc-sections` to keep the entire section if **any**
caller in that TU is live. Therefore:

- The SDK leaves `KEEPSYNC_SECTION` empty by default so `-fdata-sections` /
  `-dead_strip` / `/Gy` assigns each marker its own GC-able subsection.
- When `KEEPSYNC_ENABLE_CUSTOM_SECTION` is defined, a single custom section
  is emitted (useful for fast targeted scanning when one-TU-per-feature holds,
  or combined with linker rules matching `.rodata.keepsync.*`).

## 5. Linker GC, ThinLTO, and ICF Safety Invariants

1. **No forced-retention attributes**: SDKs MUST NOT emit `[[gnu::used]]`,
   `__attribute__((used))`, `#[used]`, `/INCLUDE:`, or `no_dead_strip`.
   A marker for a dead function must be completely removed by `--gc-sections`,
   `-dead_strip`, or `/OPT:REF`.
2. **Volatile pointer + byte OR-fold anchor**: Each marker emission binds the
   static byte array to its enclosing function through an O(1) volatile anchor:

   ```cpp
   volatile const unsigned char* volatile p =
       reinterpret_cast<const unsigned char*>(keepsync_marker_);
   volatile unsigned char sink = static_cast<unsigned char>(p[0] | p[1]);
   (void)sink;
   ```

   - The volatile pointer prevents constant propagation from folding away the
     symbol reference.
   - Reading `p[0] | p[1]` forces the linker to retain the array data whenever
     the enclosing function is live, including under `-flto=thin` and `-O3`.
   - Because the anchor lives inside the caller, removing the caller removes
     the sole reference and lets the linker discard the marker bytes cleanly.
3. **ICF (Identical Code Folding) safety**: Because the anchor references the
   marker symbol's concrete address/contents (`p[0] | p[1]`), functions carrying
   distinct markers have distinct referenced relocations. On toolchains with
   aggressive `--icf=all` (e.g., lld), use `--icf=safe` when auditing symbol
   provenance; raw marker discovery remains accurate under both modes because
   identical markers represent the same keep obligation.

## 6. Provenance & Verification

Scanners record for every discovered marker:
- `file`: path to the scanned binary artifact
- `section`: containing section name (if mapped)
- `file_offset`: byte offset of the `'K'` in `KSYN1`
- `vaddr`: translated virtual address (when covered by an allocatable section)
- `owner_symbol`: optional enclosing symbol when resolved

## 7. Versioning

Future incompatible wire formats will use distinct 5-byte magic prefixes
(`KSYN2`, `KSYN3`, ...). Scanners MUST ignore unknown magic tags without error.
