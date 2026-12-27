#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"

namespace keepsync {

  /// Parses a PE32 or PE32+ executable/DLL (MZ -> PE\0\0 -> COFF -> Optional Header).
  /// Never reads out of bounds or overflows on truncated/malformed inputs.
  ///
  /// Conventions:
  ///  * SectionInfo::vaddr is ImageBase + VirtualAddress (so vaddrToFileOffset / fileOffsetToVaddr
  ///    translate directly between file offsets and virtual addresses).
  ///  * BinaryImage::sections is 0-indexed (COFF 1-based SectionNumber N maps to sections[N - 1]).
  ///  * Exports from IMAGE_DIRECTORY_ENTRY_EXPORT are added to BinaryImage::exports and as
  ///    defined/exported SymbolInfo entries.
  ///  * Imports from IMAGE_DIRECTORY_ENTRY_IMPORT populate BinaryImage::imports and
  ///    BinaryImage::dependencies (DLL names).
  ///  * If a COFF symbol table is present (e.g. MinGW-linked images), symbols and per-section
  ///    relocations are also parsed into BinaryImage::symbols and BinaryImage::relocations.
  [[nodiscard]] Result<BinaryImage> parsePe(std::span<const std::uint8_t> data,
                                            std::string_view path = {});

}  // namespace keepsync
