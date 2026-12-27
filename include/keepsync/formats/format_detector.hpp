#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"

namespace keepsync {

  /// Inspects the leading magic bytes (and PE header when applicable) to classify `data`.
  /// Never reads out of bounds.
  [[nodiscard]] BinaryFormat detectFormat(std::span<const std::uint8_t> data) noexcept;

  /// Human-readable canonical name for a BinaryFormat value.
  [[nodiscard]] std::string_view formatName(BinaryFormat fmt) noexcept;

  /// Detects the format of `data` and dispatches to the appropriate parser
  /// (ELF32/64, Mach-O 64/Fat, PE32/PE32+, or WebAssembly).
  /// Returns ErrorCode::UnsupportedFormat for DEX (use parseDex()) or unrecognized binaries.
  [[nodiscard]] Result<BinaryImage> parseBinary(std::span<const std::uint8_t> data,
                                                std::string_view path = {});

}  // namespace keepsync
