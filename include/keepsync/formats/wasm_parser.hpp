#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"

namespace keepsync {

  /// Parses a WebAssembly v1 binary module (`\0asm` + version 1).
  /// Uses overflow-checked ULEB128 decoding and strict section bounds validation.
  ///
  /// Conventions:
  ///  * Data section (id 11) segments are exposed as scannable SectionInfo entries named
  ///    "wasm.data.<idx>" (e.g. "wasm.data.0") with file_offset/file_size pointing to the
  ///    raw segment payload inside `data` (and vaddr set to the active offset expression value
  ///    when it is a constant i32.const/i64.const).
  ///  * Import section (id 2) entries populate BinaryImage::imports (library = module name,
  ///    name = field name) and imported SymbolInfo entries for function imports.
  ///  * Export section (id 7) entries populate BinaryImage::exports and exported SymbolInfo
  ///    entries (function exports marked is_function = true).
  ///  * Custom "name" section (id 0) subsection 1 (function names) populates SymbolInfo entries.
  [[nodiscard]] Result<BinaryImage> parseWasm(std::span<const std::uint8_t> data,
                                              std::string_view path = {});

}  // namespace keepsync
