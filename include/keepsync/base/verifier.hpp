#pragma once

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"
#include "keepsync/base/scanner.hpp"

namespace keepsync {

  enum class Severity : std::uint8_t { Info = 0, Warning, Error };

  enum class VerifyCode : std::uint8_t {
    MissingInDex = 0,         // MISSING_IN_DEX
    SignatureMismatch,        // SIGNATURE_MISMATCH
    OrphanNativeInDex,        // ORPHAN_NATIVE_IN_DEX
    UnknownShaderFeature,     // UNKNOWN_SHADER_FEATURE
    NativeSymbolMissing,      // NATIVE_SYMBOL_MISSING (DEX native method w/o Java_* export)
    NativeViaRegisterNatives  // NATIVE_VIA_REGISTER_NATIVES (informational)
  };

  [[nodiscard]] constexpr std::string_view severityName(Severity s) noexcept {
    switch (s) {
      case Severity::Info:
        return "info";
      case Severity::Warning:
        return "warning";
      case Severity::Error:
        return "error";
    }
    return "error";
  }

  [[nodiscard]] constexpr std::string_view verifyCodeName(VerifyCode c) noexcept {
    switch (c) {
      case VerifyCode::MissingInDex:
        return "MISSING_IN_DEX";
      case VerifyCode::SignatureMismatch:
        return "SIGNATURE_MISMATCH";
      case VerifyCode::OrphanNativeInDex:
        return "ORPHAN_NATIVE_IN_DEX";
      case VerifyCode::UnknownShaderFeature:
        return "UNKNOWN_SHADER_FEATURE";
      case VerifyCode::NativeSymbolMissing:
        return "NATIVE_SYMBOL_MISSING";
      case VerifyCode::NativeViaRegisterNatives:
        return "NATIVE_VIA_REGISTER_NATIVES";
    }
    return "UNKNOWN";
  }

  struct VerifyDiagnostic {
    Severity severity = Severity::Error;
    VerifyCode code = VerifyCode::MissingInDex;
    std::string message;
    std::optional<MarkerRecord> marker;  // offending marker, if any
  };

  struct VerifyOptions {
    // Promote warnings to errors (`keepsync verify --strict`).
    bool strict = false;
    // shader stem -> known features (from `[shaders.features]`). Empty => shader check skipped.
    std::unordered_map<std::string, std::vector<std::string>> known_shader_features;
    // Optional alias maps (from `[shaders.aliases]` / `[shaders.feature_aliases]`).
    std::map<std::string, std::string> shader_aliases;
    std::map<std::string, std::map<std::string, std::string>> shader_feature_aliases;
    // Cross-check DEX ACC_NATIVE methods against ELF/PE exports (`Java_*`).
    bool check_native_exports = true;
  };

  struct VerifyReport {
    std::vector<VerifyDiagnostic> diagnostics;
    std::size_t jni_markers_checked = 0;
    std::size_t shader_markers_checked = 0;
    std::size_t native_methods_checked = 0;
    std::size_t errors = 0;
    std::size_t warnings = 0;
    bool passed = true;  // errors == 0
  };

  // `dex` may be nullptr (JNI checks are then skipped; shader checks still run).
  // `mapping` (R8/ProGuard mapping.txt) is applied when the DEX is obfuscated: marker classes
  // and members are translated original -> obfuscated before lookup.
  // Native export cross-checks use `scan.images`.
  [[nodiscard]] VerifyReport verifyMarkers(const ScanResult& scan,
                                           const DexImage* dex,
                                           const ProguardMapping* mapping,
                                           const VerifyOptions& options = {});

  // Plain-text rendering ("error[MISSING_IN_DEX]: ..."), ANSI colors when `color`.
  [[nodiscard]] std::string formatVerifyReport(const VerifyReport& report, bool color);

  // JNI name mangling helpers (exposed for tests / adapters).
  [[nodiscard]] std::string jniMangle(std::string_view text);
  [[nodiscard]] std::string jniShortName(std::string_view class_internal_name,
                                         std::string_view method_name);

}  // namespace keepsync
