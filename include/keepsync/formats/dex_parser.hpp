#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"

namespace keepsync {

  /// Parses an Android Dalvik Executable (DEX) file (`dex\n035\0` .. `dex\n041\0`).
  /// Validates header size, file_size bounds, and strictly bounds-checks all ID tables,
  /// MUTF-8/UTF-8 string decoding, proto descriptor reconstruction, and class_data_item ULEB128
  /// records.
  ///
  /// Populates:
  ///  * DexImage::version (e.g. 35, 37, 38, 39, 40, 41)
  ///  * DexImage::strings (decoded string_ids table)
  ///  * DexImage::classes (descriptor, super_descriptor, interfaces, access_flags, fields,
  ///    and direct/virtual methods with exact JVM descriptors, return/param types, and
  ///    is_native / is_static / is_direct flags).
  [[nodiscard]] Result<DexImage> parseDex(std::span<const std::uint8_t> data,
                                          std::string_view path = {});

  /// Parses an R8/ProGuard `mapping.txt` file.
  /// Handles class mappings (`orig.pkg.Cls -> a.b:`) and indented field/method lines
  /// (including optional line-number ranges like `12:15:void foo(int,java.lang.String):42 -> a`).
  /// Populates both `classes_by_original` and `original_by_obfuscated`.
  [[nodiscard]] Result<ProguardMapping> parseProguardMapping(std::string_view text);

}  // namespace keepsync
