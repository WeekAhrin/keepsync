// End-to-end linker-GC proof: compiles a temporary C++ file using
// sdk/cpp/keepsync.hpp with the real host compiler (once with section GC and
// once with LTO), scans the linked binary with keepsync::scanBinaries(), and
// asserts that live markers survive 100% while dead markers are 0 bytes.
#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/marker.hpp"
#include "keepsync/base/scanner.hpp"
#include "test_support.hpp"

namespace {

  using namespace keepsync::testing_support;

  constexpr std::string_view kProbeSource = R"cpp(
#include "keepsync.hpp"

#if defined(_MSC_VER)
#define KS_NOINLINE __declspec(noinline)
#else
#define KS_NOINLINE __attribute__((noinline))
#endif

    KS_NOINLINE static void liveJni() {
      KEEPSYNC_JNI("dev/keepsync/E2E", "liveMethod");
      KEEPSYNC_JNI_METHOD("dev/keepsync/E2E", "liveRender", "(IF)V", "liveRender");
    }

    KS_NOINLINE static void liveShader() {
      KEEPSYNC_SHADER_FEAT("fs_sdf_shapes", "LIVE_E2E_FEAT");
    }

    KS_NOINLINE static void liveAssetAndWasm() {
      KEEPSYNC_ASSET("icons", "live_icon");
      KEEPSYNC_WASM("live_wasm_entry");
    }

    KS_NOINLINE static void deadJni() {
      KEEPSYNC_JNI("dev/keepsync/E2E", "DEAD_MARKER_SHOULD_VANISH_JNI");
    }

    KS_NOINLINE static void deadShader() {
      KEEPSYNC_SHADER_FEAT("fs_mtsdf_text", "DEAD_MARKER_SHOULD_VANISH_SHADER");
    }

    KS_NOINLINE static void deadWasm() {
      KEEPSYNC_WASM("DEAD_MARKER_SHOULD_VANISH_WASM");
    }

    int main() {
      liveJni();
      liveShader();
      liveAssetAndWasm();
      (void)&deadJni;
      (void)&deadShader;
      (void)&deadWasm;
      return 0;
    }
  )cpp";

  std::string quotePath(const fs::path& p) {
#if defined(_WIN32)
    return "\"" + p.string() + "\"";
#else
    std::string out = "'";
    for (const char c : p.string()) {
      if (c == '\'') {
        out += "'\\''";
      } else {
        out.push_back(c);
      }
    }
    out.push_back('\'');
    return out;
#endif
  }

  fs::path findSdkIncludeDir() {
    // Walk up from __FILE__ so the test works from any build directory layout.
    fs::path dir = fs::path(__FILE__).parent_path();
    for (int i = 0; i < 4; ++i) {
      const fs::path candidate = dir / "sdk" / "cpp";
      if (fs::is_regular_file(candidate / "keepsync.hpp")) {
        return candidate;
      }
      if (!dir.has_parent_path()) {
        break;
      }
      dir = dir.parent_path();
    }
    return fs::current_path() / "sdk" / "cpp";
  }

  int runShell(const std::string& cmd) {
    return std::system(cmd.c_str());  // NOLINT(cert-env33-c)
  }

  bool hasSymbol(const keepsync::ScanResult& scan, std::string_view sym) {
    for (const auto& m : scan.markers) {
      if (m.symbol == sym) {
        return true;
      }
    }
    return false;
  }

  void runGcE2E(bool with_lto) {
    const fs::path sdk_inc = findSdkIncludeDir();
    ASSERT_TRUE(fs::is_regular_file(sdk_inc / "keepsync.hpp"))
        << "Cannot locate sdk/cpp/keepsync.hpp from " << sdk_inc;

    TempDir tmp;
    const fs::path src = tmp / "probe.cpp";
    ASSERT_TRUE(writeText(src, kProbeSource));

#if defined(_MSC_VER)
    const fs::path exe = tmp / "probe.exe";
    const fs::path obj = tmp / "probe.obj";
    std::ostringstream cmd;
    cmd << "cl /nologo /std:c++20 /O2 /Gy /EHsc /I" << quotePath(sdk_inc)
        << (with_lto ? " /GL" : "") << " /Fo" << quotePath(obj) << " /Fe" << quotePath(exe) << ' '
        << quotePath(src) << " /link /OPT:REF /OPT:ICF" << (with_lto ? " /LTCG" : "");
    // Avoid failing hard if a test runner lacks Developer Command Prompt in PATH.
    if (runShell("where cl >NUL 2>NUL") != 0) {
      GTEST_SKIP() << "MSVC cl.exe not on PATH";
    }
    const int rc = runShell(cmd.str());
    if (with_lto && rc != 0) {
      GTEST_SKIP() << "MSVC /GL /LTCG link failed";
    }
    ASSERT_EQ(rc, 0) << "Command failed: " << cmd.str();
#else
    const fs::path exe = tmp / "probe";
    std::string compiler;
    for (const std::string_view cand : {"c++", "g++", "clang++"}) {
      if (runShell("command -v " + std::string(cand) + " >/dev/null 2>&1") == 0) {
        compiler = std::string(cand);
        break;
      }
    }
    if (compiler.empty()) {
      GTEST_SKIP() << "No host C++ compiler (c++/g++/clang++) found on PATH";
    }

    std::ostringstream cmd;
    cmd << compiler << " -std=c++20 -O3 -ffunction-sections -fdata-sections"
        << " -fno-exceptions -fno-rtti";
    if (with_lto) {
      cmd << " -flto";
    }
    cmd << " -I" << quotePath(sdk_inc) << ' ' << quotePath(src) << " -o " << quotePath(exe);
#if defined(__APPLE__)
    cmd << " -Wl,-dead_strip";
#else
    cmd << " -Wl,--gc-sections";
#endif
    cmd << " 2>&1";

    const int rc = runShell(cmd.str());
    if (with_lto && rc != 0) {
      GTEST_SKIP() << "Compiler/linker rejected -flto: " << cmd.str();
    }
    ASSERT_EQ(rc, 0) << "Command failed: " << cmd.str();
#endif

    ASSERT_TRUE(fs::is_regular_file(exe));

    // Also inspect raw linked bytes to guarantee dead markers are literally 0 bytes.
    const std::string raw = readText(exe);
    EXPECT_FALSE(contains(raw, "DEAD_MARKER_SHOULD_VANISH_JNI"));
    EXPECT_FALSE(contains(raw, "DEAD_MARKER_SHOULD_VANISH_SHADER"));
    EXPECT_FALSE(contains(raw, "DEAD_MARKER_SHOULD_VANISH_WASM"));

    // Scan with the real KeepSync Scanner.
    keepsync::ScanOptions opts;
    opts.schemas = {keepsync::MarkerSchema::Ksyn1};
    opts.full_file_fallback = true;
    const std::vector<fs::path> inputs = {exe};
    auto scan = keepsync::scanBinaries(inputs, opts);
    ASSERT_TRUE(scan.has_value()) << scan.error().message;

    EXPECT_TRUE(hasSymbol(*scan, "liveMethod"));
    EXPECT_TRUE(hasSymbol(*scan, "liveRender"));
    EXPECT_TRUE(hasSymbol(*scan, "LIVE_E2E_FEAT"));
    EXPECT_TRUE(hasSymbol(*scan, "live_icon"));
    EXPECT_TRUE(hasSymbol(*scan, "live_wasm_entry"));

    EXPECT_FALSE(hasSymbol(*scan, "DEAD_MARKER_SHOULD_VANISH_JNI"));
    EXPECT_FALSE(hasSymbol(*scan, "DEAD_MARKER_SHOULD_VANISH_SHADER"));
    EXPECT_FALSE(hasSymbol(*scan, "DEAD_MARKER_SHOULD_VANISH_WASM"));
  }

  TEST(SdkGcSectionsE2E, LiveSurvivesAndDeadIsStrippedWithGcSections) {
    runGcE2E(/*with_lto=*/false);
  }

  TEST(SdkGcSectionsE2E, LiveSurvivesAndDeadIsStrippedWithLto) {
    runGcE2E(/*with_lto=*/true);
  }

}  // namespace
