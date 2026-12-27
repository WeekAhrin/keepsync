#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"

namespace keepsync {

  /// One architecture slice of a Fat/Universal binary (or the single slice of a thin file).
  struct MachOSlice {
    std::uint32_t cputype = 0;
    std::uint32_t cpusubtype = 0;
    std::uint64_t offset = 0;  ///< Byte offset of the slice inside the file.
    std::uint64_t size = 0;
    std::string arch;  ///< "x86_64", "arm64", "arm64e", ... or "unknown".
    bool is_64bit = false;
    bool is_parsed = false;  ///< True for the slice that populated the BinaryImage.
  };

  /// Parses a thin 64-bit Mach-O (little or big endian) or a Fat/Universal archive.
  ///
  /// For Fat files, `preferred_cputype` selects the slice (falls back to the first 64-bit slice).
  /// All slices are reported through `slices` when non-null.
  ///
  /// Conventions:
  ///  * SectionInfo::name is "segname,sectname" (e.g. "__TEXT,__const"), SectionInfo::segment
  ///    is the segment name. SectionInfo::file_offset is relative to the *whole* file
  ///    (slice offset included), so scanners can use the original buffer directly.
  ///  * BinaryImage::sections is in load-command order: n_sect N maps to sections[N - 1], and
  ///    SymbolInfo::section_index holds that 0-based index for defined symbols.
  ///  * Mach-O has no symbol sizes: SymbolInfo::size is the distance to the next symbol in the
  ///    same section (or the section end).
  ///  * RelocationInfo::offset is section vaddr + r_address (object files); only extern
  ///    relocations carry a symbol_name.
  ///  * imports come from LC_DYSYMTAB indirect symbol tables (stubs / symbol pointers) and
  ///    from remaining undefined external symbols (vaddr 0).
  [[nodiscard]] Result<BinaryImage> parseMachO(
      std::span<const std::uint8_t> data,
      std::string_view path = {},
      std::vector<MachOSlice>* slices = nullptr,
      std::optional<std::uint32_t> preferred_cputype = std::nullopt);

}  // namespace keepsync
