// Minimal cross-platform C++23 demo showing KeepSync Marker ABI v1 (KSYN1).
// Live functions retain their markers; dead functions are stripped completely
// by --gc-sections / -dead_strip / /OPT:REF.

#include <cstdio>

#include "keepsync.hpp"

#if defined(_MSC_VER)
#define DEMO_NOINLINE __declspec(noinline)
#else
#define DEMO_NOINLINE __attribute__((noinline))
#endif

DEMO_NOINLINE static void initJniBridge() {
  KEEPSYNC_JNI("dev/example/DemoActivity", "nativeInit");
  KEEPSYNC_JNI_METHOD("dev/example/DemoActivity", "nativeRender", "(IF)V", "nativeRender");
}

DEMO_NOINLINE static void drawAnimatedCard() {
  KEEPSYNC_SHADER_FEAT("fs_sdf_shapes", "ANIM_BANDS");
  KEEPSYNC_ASSET("icons", "star");
}

DEMO_NOINLINE static void exportWasmEntry() {
  KEEPSYNC_WASM("demo_tick");
}

// Intentionally uncalled: linker GC discards both code and marker bytes.
DEMO_NOINLINE [[maybe_unused]] static void unusedLegacyFeature() {
  KEEPSYNC_JNI("dev/example/DemoActivity", "deadMethod");
  KEEPSYNC_SHADER_FEAT("fs_mtsdf_text", "DEAD_OUTLINE");
}

int main() {
  initJniBridge();
  drawAnimatedCard();
  exportWasmEntry();
  std::puts("keepsync demo executed (live markers retained, dead markers stripped).");
  return 0;
}
