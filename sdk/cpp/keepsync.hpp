/*
 * KeepSync Marker ABI v1 (KSYN1) single-header C/C++ SDK.
 *
 * Compatible with:
 *   - C11+ and C++17 / C++20 / C++23 / C++26
 *   - -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Werror
 *   - GCC, Clang, and MSVC
 *
 * Linker-GC invariant:
 *   This header intentionally does NOT use [[gnu::used]] or
 *   __attribute__((used)) so that --gc-sections / -dead_strip / /OPT:REF
 *   completely discard markers belonging to dead functions.
 */
#ifndef KEEPSYNC_HPP_
#define KEEPSYNC_HPP_

#ifndef KEEPSYNC_SECTION
#if defined(KEEPSYNC_ENABLE_CUSTOM_SECTION)
#if defined(__APPLE__)
#define KEEPSYNC_SECTION __attribute__((section("__TEXT,__keepsync")))
#elif defined(_MSC_VER)
#pragma section(".rdata$keepsync", read)
#define KEEPSYNC_SECTION __declspec(allocate(".rdata$keepsync"))
#elif defined(_WIN32)
#define KEEPSYNC_SECTION __attribute__((section(".rdata$keepsync")))
#elif defined(__wasm__) || defined(__EMSCRIPTEN__)
#define KEEPSYNC_SECTION
#elif defined(__GNUC__) || defined(__clang__)
#define KEEPSYNC_SECTION __attribute__((section(".rodata.keepsync")))
#else
#define KEEPSYNC_SECTION
#endif
#else
/* Empty by default so -fdata-sections / subsections-via-symbols / /Gy GC
 * each marker independently even when multiple markers share one TU. */
#define KEEPSYNC_SECTION
#endif
#endif

#ifdef __cplusplus
#define KEEPSYNC_CAST_U8_(x) static_cast<unsigned char>(x)
#define KEEPSYNC_CAST_CU8P_(x) reinterpret_cast<const unsigned char*>(x)
#else
#define KEEPSYNC_CAST_U8_(x) ((unsigned char)(x))
#define KEEPSYNC_CAST_CU8P_(x) ((const unsigned char*)(x))
#endif

/*
 * Emit a KSYN1 marker tied to the liveness of the enclosing function:
 *   "KSYN1\0" <domain> "\0" <target> "\0" <sym> "\0" <meta> "\0"
 *
 * The trailing implicit NUL of the C string literal provides the 5th field
 * terminator with no extra padding byte.
 */
#define KEEPSYNC_MARKER(domain, target, sym, meta)                                                \
  do {                                                                                            \
    KEEPSYNC_SECTION static const char keepsync_marker_[] =                                       \
        "KSYN1\0" domain "\0" target "\0" sym "\0" meta;                                          \
    volatile const unsigned char* volatile keepsync_ptr_ = KEEPSYNC_CAST_CU8P_(keepsync_marker_); \
    volatile unsigned char keepsync_sink_ =                                                       \
        KEEPSYNC_CAST_U8_(keepsync_ptr_[0] | keepsync_ptr_[1]);                                   \
    (void)keepsync_sink_;                                                                         \
  } while (0)

#define KEEPSYNC_JNI(cls, member) KEEPSYNC_MARKER("jni", cls, member, "")

#define KEEPSYNC_JNI_METHOD(cls, name, sig, member) KEEPSYNC_MARKER("jni", cls, member, name sig)

#define KEEPSYNC_SHADER_FEAT(shader, feat) KEEPSYNC_MARKER("shader", shader, feat, "")

#define KEEPSYNC_ASSET(group, id) KEEPSYNC_MARKER("asset", group, id, "")

#define KEEPSYNC_SWIFT(type, sym) KEEPSYNC_MARKER("swift", type, sym, "")

#define KEEPSYNC_WASM(sym) KEEPSYNC_MARKER("wasm", "", sym, "")

#endif /* KEEPSYNC_HPP_ */
