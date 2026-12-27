#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"

namespace keepsync {

  /// Extra per-relocation context produced by parseElf(). One entry per element of
  /// BinaryImage::relocations, in the same order.
  struct ElfRelocationRef {
    /// ELF section index the relocation patches (sh_info of the .rel[a] section), 0 if unknown.
    std::uint32_t source_section = 0;
    /// Index of the .rel / .rela section the entry came from.
    std::uint32_t relocation_section = 0;
    /// Offset of the patched location from the start of `source_section`
    /// (or from the start of the containing section for linked images).
    std::uint64_t section_offset = 0;
    /// Name of the defined function symbol whose [vaddr, vaddr+size) range contains the
    /// patched location (empty when no function covers it).
    std::string referencing_symbol;
  };

  /// Parses ELF32/ELF64, little/big endian. Never reads out of bounds.
  ///
  /// Conventions:
  ///  * BinaryImage::sections is indexed by the ELF section index (index 0 = SHN_UNDEF).
  ///  * For ET_REL objects every SHF_ALLOC section has a synthetic vaddr equal to its file
  ///    offset, so symbol vaddrs (section vaddr + st_value) and relocation offsets are unique
  ///    and convertible with BinaryImage::vaddrToFileOffset().
  ///  * RelocationInfo::offset is a vaddr (see above), symbol_index is the ELF symtab index,
  ///    symbol_name the resolved target symbol name, addend the explicit r_addend (0 for REL).
  [[nodiscard]] Result<BinaryImage> parseElf(
      std::span<const std::uint8_t> data,
      std::string_view path = {},
      std::vector<ElfRelocationRef>* relocation_refs = nullptr);

}  // namespace keepsync
