#include "keepsync/formats/elf_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <optional>

namespace keepsync {
  namespace {

    constexpr std::uint64_t kNameBudgetBytes = 256ull * 1024 * 1024;

    // Bounds-checked byte reader with sticky failure flag.
    class Reader {
    public:
      Reader(std::span<const std::uint8_t> d, bool little) noexcept : d_(d), le_(little) {}

      [[nodiscard]] std::size_t size() const noexcept { return d_.size(); }
      [[nodiscard]] bool fits(std::uint64_t off, std::uint64_t n) const noexcept {
        return off <= d_.size() && n <= d_.size() - off;
      }
      [[nodiscard]] bool ok() const noexcept { return ok_; }
      void clear() noexcept { ok_ = true; }

      std::uint8_t u8(std::uint64_t off) noexcept { return static_cast<std::uint8_t>(rd(off, 1)); }
      std::uint16_t u16(std::uint64_t off) noexcept {
        return static_cast<std::uint16_t>(rd(off, 2));
      }
      std::uint32_t u32(std::uint64_t off) noexcept {
        return static_cast<std::uint32_t>(rd(off, 4));
      }
      std::uint64_t u64(std::uint64_t off) noexcept { return rd(off, 8); }
      std::uint64_t word(std::uint64_t off, bool is64) noexcept {
        return is64 ? rd(off, 8) : rd(off, 4);
      }

    private:
      std::uint64_t rd(std::uint64_t off, unsigned n) noexcept {
        if (!fits(off, n)) {
          ok_ = false;
          return 0;
        }
        std::uint64_t v = 0;
        if (le_) {
          for (unsigned i = n; i-- > 0;) {
            v = (v << 8) | d_[static_cast<std::size_t>(off) + i];
          }
        } else {
          for (unsigned i = 0; i < n; ++i) {
            v = (v << 8) | d_[static_cast<std::size_t>(off) + i];
          }
        }
        return v;
      }

      std::span<const std::uint8_t> d_;
      bool le_;
      bool ok_ = true;
    };

    struct SecHdr {
      std::uint32_t name = 0;
      std::uint32_t type = 0;
      std::uint64_t flags = 0;
      std::uint64_t addr = 0;
      std::uint64_t offset = 0;
      std::uint64_t size = 0;
      std::uint32_t link = 0;
      std::uint32_t info = 0;
      std::uint64_t entsize = 0;
    };

    struct RawSym {
      std::string name;
      std::uint64_t vaddr = 0;
    };

    constexpr std::uint32_t SHT_SYMTAB = 2;
    constexpr std::uint32_t SHT_RELA = 4;
    constexpr std::uint32_t SHT_NOBITS = 8;
    constexpr std::uint32_t SHT_REL = 9;
    constexpr std::uint32_t SHT_DYNAMIC = 6;
    constexpr std::uint32_t SHT_DYNSYM = 11;
    constexpr std::uint16_t SHN_LORESERVE = 0xff00;
    constexpr std::uint16_t SHN_ABS = 0xfff1;

    std::string_view archName(std::uint16_t machine) noexcept {
      switch (machine) {
        case 3:
          return "x86";
        case 62:
          return "x86_64";
        case 40:
          return "arm";
        case 183:
          return "aarch64";
        case 243:
          return "riscv";
        case 8:
          return "mips";
        case 20:
          return "ppc";
        case 21:
          return "ppc64";
        case 22:
          return "s390";
        case 258:
          return "loongarch";
        case 94:
          return "xtensa";
        case 4:
          return "m68k";
        case 42:
          return "sh";
        case 2:
        case 43:
          return "sparc";
        case 50:
          return "ia64";
        default:
          return "unknown";
      }
    }

    bool inFile(const Reader& r, const SecHdr& s) noexcept {
      return s.type != SHT_NOBITS && r.fits(s.offset, s.size);
    }

    // Reads a NUL-terminated string at idx inside the string table `tab` (clamped to the table).
    std::string strAt(const Reader& r,
                      const std::vector<SecHdr>& secs,
                      std::uint32_t tab_index,
                      std::uint64_t idx,
                      const std::span<const std::uint8_t>& data) {
      if (tab_index >= secs.size()) {
        return {};
      }
      const SecHdr& tab = secs[tab_index];
      if (!inFile(r, tab) || idx >= tab.size) {
        return {};
      }
      const std::size_t begin = static_cast<std::size_t>(tab.offset + idx);
      const std::size_t end = static_cast<std::size_t>(tab.offset + tab.size);
      std::size_t p = begin;
      while (p < end && data[p] != 0) {
        ++p;
      }
      return std::string(reinterpret_cast<const char*>(data.data() + begin), p - begin);
    }

  }  // namespace

  Result<BinaryImage> parseElf(std::span<const std::uint8_t> data,
                               std::string_view path,
                               std::vector<ElfRelocationRef>* relocation_refs) {
    if (relocation_refs != nullptr) {
      relocation_refs->clear();
    }
    if (data.size() < 16) {
      return makeError(ErrorCode::Truncated, "ELF: file shorter than e_ident");
    }
    if (data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
      return makeError(ErrorCode::FormatError, "ELF: bad magic");
    }
    const std::uint8_t cls = data[4];
    const std::uint8_t enc = data[5];
    if ((cls != 1 && cls != 2) || (enc != 1 && enc != 2)) {
      return makeError(ErrorCode::FormatError, "ELF: invalid EI_CLASS/EI_DATA");
    }
    const bool is64 = cls == 2;
    const bool little = enc == 1;
    Reader r(data, little);

    const std::uint64_t ehdr_size = is64 ? 64 : 52;
    if (!r.fits(0, ehdr_size)) {
      return makeError(ErrorCode::Truncated, "ELF: truncated file header");
    }

    const std::uint16_t e_type = r.u16(16);
    const std::uint16_t e_machine = r.u16(18);
    const std::uint64_t e_entry = r.word(24, is64);
    const std::uint64_t e_shoff = is64 ? r.u64(40) : r.u32(32);
    const std::uint16_t e_shentsize = r.u16(is64 ? 58 : 46);
    std::uint64_t shnum = r.u16(is64 ? 60 : 48);
    std::uint64_t shstrndx = r.u16(is64 ? 62 : 50);

    BinaryImage image;
    image.format = is64 ? BinaryFormat::Elf64 : BinaryFormat::Elf32;
    image.path = std::string(path);
    image.arch = std::string(archName(e_machine));
    image.is_little_endian = little;
    image.is_64bit = is64;
    image.entry_point = e_entry;

    if (e_shoff == 0) {
      return image;  // No section header table (e.g. stripped by sstrip): nothing more to parse.
    }

    const std::uint64_t min_shent = is64 ? 64 : 40;
    if (e_shentsize < min_shent) {
      return makeError(ErrorCode::FormatError, "ELF: e_shentsize too small");
    }
    if (!r.fits(e_shoff, e_shentsize)) {
      return makeError(ErrorCode::Truncated, "ELF: section header table out of bounds");
    }

    auto readSec = [&](std::uint64_t idx) {
      const std::uint64_t o = e_shoff + idx * e_shentsize;
      SecHdr s;
      s.name = r.u32(o);
      s.type = r.u32(o + 4);
      if (is64) {
        s.flags = r.u64(o + 8);
        s.addr = r.u64(o + 16);
        s.offset = r.u64(o + 24);
        s.size = r.u64(o + 32);
        s.link = r.u32(o + 40);
        s.info = r.u32(o + 44);
        s.entsize = r.u64(o + 56);
      } else {
        s.flags = r.u32(o + 8);
        s.addr = r.u32(o + 12);
        s.offset = r.u32(o + 16);
        s.size = r.u32(o + 20);
        s.link = r.u32(o + 24);
        s.info = r.u32(o + 28);
        s.entsize = r.u32(o + 36);
      }
      return s;
    };

    const SecHdr sec0 = readSec(0);
    if (shnum == 0) {
      shnum = sec0.size;  // extended section count
    }
    if (shstrndx == 0xffff) {
      shstrndx = sec0.link;  // SHN_XINDEX
    }
    if (shnum > data.size() / e_shentsize || !r.fits(e_shoff, shnum * e_shentsize)) {
      return makeError(ErrorCode::Truncated, "ELF: section header table out of bounds");
    }
    if (shstrndx != 0 && shstrndx >= shnum) {
      return makeError(ErrorCode::ParseError, "ELF: e_shstrndx out of bounds");
    }

    std::vector<SecHdr> secs;
    secs.reserve(static_cast<std::size_t>(shnum));
    for (std::uint64_t i = 0; i < shnum; ++i) {
      secs.push_back(readSec(i));
    }
    if (!r.ok()) {
      return makeError(ErrorCode::Truncated, "ELF: truncated section header");
    }

    const bool is_rel_object = e_type == 1;  // ET_REL
    std::uint64_t budget = kNameBudgetBytes;
    auto takeBudget = [&budget](std::size_t n) {
      if (n > budget) {
        return false;
      }
      budget -= n;
      return true;
    };

    // ---- sections ---------------------------------------------------------------------------
    image.sections.reserve(secs.size());
    for (std::size_t i = 0; i < secs.size(); ++i) {
      const SecHdr& s = secs[i];
      SectionInfo si;
      si.name = strAt(r, secs, static_cast<std::uint32_t>(shstrndx), s.name, data);
      if (!takeBudget(si.name.size())) {
        return makeError(ErrorCode::ParseError, "ELF: section names exceed size budget");
      }
      si.flags = s.flags;
      si.is_writable = (s.flags & 0x1) != 0;
      si.is_alloc = (s.flags & 0x2) != 0;
      si.is_exec = (s.flags & 0x4) != 0;
      si.vaddr_size = s.size;
      if (s.type == SHT_NOBITS || s.type == 0) {
        si.file_offset = s.offset;
        si.file_size = 0;
      } else {
        if (!r.fits(s.offset, s.size)) {
          return makeError(ErrorCode::Truncated,
                           "ELF: section '" + si.name + "' extends past end of file");
        }
        si.file_offset = s.offset;
        si.file_size = s.size;
      }
      si.vaddr = (is_rel_object && si.is_alloc) ? s.offset : s.addr;
      image.sections.push_back(std::move(si));
    }

    // ---- symbols ----------------------------------------------------------------------------
    std::vector<std::vector<RawSym>> symtabs(secs.size());
    std::vector<std::size_t> function_idx;  // indices into image.symbols (functions with size)
    for (std::size_t si = 0; si < secs.size(); ++si) {
      const SecHdr& s = secs[si];
      if ((s.type != SHT_SYMTAB && s.type != SHT_DYNSYM) || !inFile(r, s)) {
        continue;
      }
      const std::uint64_t min_ent = is64 ? 24 : 16;
      const std::uint64_t ent = s.entsize >= min_ent ? s.entsize : min_ent;
      const std::uint64_t count = s.size / ent;
      const bool dynamic_table = s.type == SHT_DYNSYM;
      symtabs[si].reserve(static_cast<std::size_t>(count));
      for (std::uint64_t k = 0; k < count; ++k) {
        const std::uint64_t o = s.offset + k * ent;
        std::uint32_t st_name = r.u32(o);
        std::uint8_t info;
        std::uint8_t other;
        std::uint16_t shndx;
        std::uint64_t value;
        std::uint64_t size;
        if (is64) {
          info = r.u8(o + 4);
          other = r.u8(o + 5);
          shndx = r.u16(o + 6);
          value = r.u64(o + 8);
          size = r.u64(o + 16);
        } else {
          value = r.u32(o + 4);
          size = r.u32(o + 8);
          info = r.u8(o + 12);
          other = r.u8(o + 13);
          shndx = r.u16(o + 14);
        }
        if (!r.ok()) {
          return makeError(ErrorCode::Truncated, "ELF: truncated symbol table");
        }
        const std::uint8_t type = info & 0xf;
        const std::uint8_t bind = info >> 4;

        std::uint64_t vaddr = value;
        if (is_rel_object && shndx != 0 && shndx < SHN_LORESERVE && shndx < image.sections.size()) {
          vaddr = image.sections[shndx].vaddr + value;
        } else if (is_rel_object && shndx >= SHN_LORESERVE) {
          vaddr = shndx == SHN_ABS ? value : 0;
        }

        RawSym raw;
        if (type == 3 /*STT_SECTION*/) {
          if (shndx != 0 && shndx < image.sections.size()) {
            raw.name = image.sections[shndx].name;
          }
        } else {
          raw.name = strAt(r, secs, s.link, st_name, data);
        }
        raw.vaddr = vaddr;

        if (k != 0 && type != 4 /*STT_FILE*/ && type != 3 /*STT_SECTION*/) {
          if (!takeBudget(raw.name.size())) {
            return makeError(ErrorCode::ParseError, "ELF: symbol names exceed size budget");
          }
          SymbolInfo sym;
          sym.name = raw.name;
          sym.vaddr = vaddr;
          sym.size = size;
          sym.section_index = shndx;
          sym.is_defined = shndx != 0;
          sym.is_weak = bind == 2;
          sym.is_function = type == 2 || type == 10;
          const bool visible = (other & 3) == 0 || (other & 3) == 3;
          sym.is_exported = sym.is_defined && (bind == 1 || bind == 2 || bind == 10) && visible;
          sym.is_imported = !sym.is_defined && !sym.name.empty();
          if (sym.is_function && sym.is_defined && sym.size > 0) {
            function_idx.push_back(image.symbols.size());
          }
          if (dynamic_table) {
            if (sym.is_imported) {
              ImportInfo imp;
              imp.name = sym.name;
              image.imports.push_back(std::move(imp));
            } else if (sym.is_exported && !sym.name.empty()) {
              image.exports.push_back(sym.name);
            }
          }
          image.symbols.push_back(std::move(sym));
        }
        symtabs[si].push_back(std::move(raw));
      }
    }

    // ---- DT_NEEDED --------------------------------------------------------------------------
    for (const SecHdr& s : secs) {
      if (s.type != SHT_DYNAMIC || !inFile(r, s)) {
        continue;
      }
      const std::uint64_t ent = is64 ? 16 : 8;
      for (std::uint64_t k = 0; k + 1 <= s.size / ent; ++k) {
        const std::uint64_t o = s.offset + k * ent;
        const std::uint64_t tag = r.word(o, is64);
        const std::uint64_t val = r.word(o + (is64 ? 8 : 4), is64);
        if (!r.ok() || tag == 0) {
          break;
        }
        if (tag == 1 /*DT_NEEDED*/) {
          std::string lib = strAt(r, secs, s.link, val, data);
          if (!lib.empty() && takeBudget(lib.size())) {
            image.dependencies.push_back(std::move(lib));
          }
        }
      }
      r.clear();
    }

    // ---- relocations ------------------------------------------------------------------------
    std::vector<std::size_t> fn_sorted = function_idx;
    std::sort(fn_sorted.begin(), fn_sorted.end(), [&](std::size_t a, std::size_t b) {
      return image.symbols[a].vaddr < image.symbols[b].vaddr;
    });
    auto functionAt = [&](std::uint64_t va) -> const SymbolInfo* {
      auto it = std::upper_bound(
          fn_sorted.begin(), fn_sorted.end(), va,
          [&](std::uint64_t v, std::size_t idx) { return v < image.symbols[idx].vaddr; });
      // Walk back a few candidates to tolerate overlapping/aliased symbols.
      for (int n = 0; n < 8 && it != fn_sorted.begin(); ++n) {
        --it;
        const SymbolInfo& s = image.symbols[*it];
        if (va >= s.vaddr && va - s.vaddr < s.size) {
          return &s;
        }
      }
      return nullptr;
    };

    for (std::size_t si = 0; si < secs.size(); ++si) {
      const SecHdr& s = secs[si];
      const bool is_rela = s.type == SHT_RELA;
      if ((!is_rela && s.type != SHT_REL) || !inFile(r, s)) {
        continue;
      }
      const std::uint64_t min_ent = is64 ? (is_rela ? 24 : 16) : (is_rela ? 12 : 8);
      const std::uint64_t ent = s.entsize >= min_ent ? s.entsize : min_ent;
      const std::uint64_t count = s.size / ent;
      const bool has_target = s.info != 0 && s.info < image.sections.size();
      const std::vector<RawSym>* table =
          (s.link < symtabs.size() && !symtabs[s.link].empty()) ? &symtabs[s.link] : nullptr;
      image.relocations.reserve(image.relocations.size() + static_cast<std::size_t>(count));
      for (std::uint64_t k = 0; k < count; ++k) {
        const std::uint64_t o = s.offset + k * ent;
        std::uint64_t r_offset = r.word(o, is64);
        const std::uint64_t r_info = r.word(o + (is64 ? 8 : 4), is64);
        std::int64_t addend = 0;
        if (is_rela) {
          addend = is64 ? static_cast<std::int64_t>(r.u64(o + 16))
                        : static_cast<std::int64_t>(static_cast<std::int32_t>(r.u32(o + 8)));
        }
        if (!r.ok()) {
          return makeError(ErrorCode::Truncated, "ELF: truncated relocation table");
        }
        RelocationInfo rel;
        rel.type = static_cast<std::uint32_t>(is64 ? (r_info & 0xffffffffu) : (r_info & 0xffu));
        rel.symbol_index = static_cast<std::uint32_t>(is64 ? (r_info >> 32) : (r_info >> 8));
        rel.addend = addend;
        if (table != nullptr && rel.symbol_index < table->size()) {
          rel.symbol_name = (*table)[rel.symbol_index].name;
        }
        if (!takeBudget(rel.symbol_name.size())) {
          return makeError(ErrorCode::ParseError, "ELF: relocation names exceed size budget");
        }

        ElfRelocationRef ref;
        ref.relocation_section = static_cast<std::uint32_t>(si);
        std::uint64_t vaddr = r_offset;
        if (has_target && is_rel_object) {
          ref.source_section = s.info;
          ref.section_offset = r_offset;
          vaddr = image.sections[s.info].vaddr + r_offset;
        } else if (const SectionInfo* sec = image.findSectionByVaddr(r_offset); sec != nullptr) {
          const auto idx = static_cast<std::uint32_t>(sec - image.sections.data());
          ref.source_section = has_target ? s.info : idx;
          ref.section_offset = r_offset - sec->vaddr;
        } else if (has_target) {
          ref.source_section = s.info;
          ref.section_offset = r_offset;
        }
        rel.offset = vaddr;
        if (const SymbolInfo* fn = functionAt(vaddr); fn != nullptr) {
          ref.referencing_symbol = fn->name;
        }
        if (relocation_refs != nullptr) {
          relocation_refs->push_back(std::move(ref));
        }
        image.relocations.push_back(std::move(rel));
      }
    }

    return image;
  }

}  // namespace keepsync
