#include "keepsync/formats/macho_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <unordered_set>

namespace keepsync {
  namespace {

    constexpr std::uint64_t kNameBudgetBytes = 256ull * 1024 * 1024;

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

      // NUL-terminated string in [off, limit) (limit clamped to the buffer).
      std::string cstr(std::uint64_t off, std::uint64_t limit) const {
        limit = std::min<std::uint64_t>(limit, d_.size());
        if (off >= limit) {
          return {};
        }
        std::size_t p = static_cast<std::size_t>(off);
        const std::size_t end = static_cast<std::size_t>(limit);
        while (p < end && d_[p] != 0) {
          ++p;
        }
        return std::string(reinterpret_cast<const char*>(d_.data() + off),
                           p - static_cast<std::size_t>(off));
      }

      // Fixed-width, possibly non-terminated name field (segname / sectname).
      std::string fixedName(std::uint64_t off, std::size_t n) {
        if (!fits(off, n)) {
          ok_ = false;
          return {};
        }
        std::size_t len = 0;
        while (len < n && d_[static_cast<std::size_t>(off) + len] != 0) {
          ++len;
        }
        return std::string(reinterpret_cast<const char*>(d_.data() + off), len);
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

    constexpr std::uint32_t CPU_ARCH_ABI64 = 0x01000000;
    constexpr std::uint32_t CPU_ARCH_ABI64_32 = 0x02000000;

    std::string archName(std::uint32_t cputype, std::uint32_t subtype) {
      switch (cputype) {
        case 7:
          return "x86";
        case 7 | CPU_ARCH_ABI64:
          return "x86_64";
        case 12:
          return "arm";
        case 12 | CPU_ARCH_ABI64:
          return (subtype & 0xff) == 2 ? "arm64e" : "arm64";
        case 12 | CPU_ARCH_ABI64_32:
          return "arm64_32";
        case 18:
          return "ppc";
        case 18 | CPU_ARCH_ABI64:
          return "ppc64";
        default:
          return "unknown";
      }
    }

    struct Magic {
      bool valid = false;
      bool is64 = false;
      bool little = true;
    };

    // Classifies the first 4 bytes of a thin Mach-O image.
    Magic thinMagic(std::span<const std::uint8_t> d) noexcept {
      if (d.size() < 4) {
        return {};
      }
      const std::uint32_t be = (static_cast<std::uint32_t>(d[0]) << 24) |
                               (static_cast<std::uint32_t>(d[1]) << 16) |
                               (static_cast<std::uint32_t>(d[2]) << 8) | d[3];
      switch (be) {
        case 0xcffaedfe:
          return {true, true, true};
        case 0xfeedfacf:
          return {true, true, false};
        case 0xcefaedfe:
          return {true, false, true};
        case 0xfeedface:
          return {true, false, false};
        default:
          return {};
      }
    }

    struct NSym {
      std::string name;
      std::uint8_t type = 0;
      std::uint8_t sect = 0;
      std::uint16_t desc = 0;
      std::uint64_t value = 0;
    };

    constexpr std::uint32_t LC_SEGMENT_64 = 0x19;
    constexpr std::uint32_t LC_SYMTAB = 0x2;
    constexpr std::uint32_t LC_DYSYMTAB = 0xb;
    constexpr std::uint32_t LC_MAIN = 0x80000028;

    Result<BinaryImage> parseSlice(std::span<const std::uint8_t> whole,
                                   std::uint64_t base,
                                   std::uint64_t slice_size,
                                   std::string_view path) {
      const auto slice =
          whole.subspan(static_cast<std::size_t>(base), static_cast<std::size_t>(slice_size));
      const Magic mg = thinMagic(slice);
      if (!mg.valid) {
        return makeError(ErrorCode::FormatError, "Mach-O: bad magic");
      }
      if (!mg.is64) {
        return makeError(ErrorCode::UnsupportedFormat, "Mach-O: 32-bit images are not supported");
      }
      Reader r(slice, mg.little);
      if (!r.fits(0, 32)) {
        return makeError(ErrorCode::Truncated, "Mach-O: truncated mach_header_64");
      }
      const std::uint32_t cputype = r.u32(4);
      const std::uint32_t cpusubtype = r.u32(8);
      const std::uint32_t ncmds = r.u32(16);
      const std::uint32_t sizeofcmds = r.u32(20);
      if (!r.fits(32, sizeofcmds)) {
        return makeError(ErrorCode::Truncated, "Mach-O: load commands out of bounds");
      }

      BinaryImage image;
      image.format = BinaryFormat::MachO64;
      image.path = std::string(path);
      image.arch = archName(cputype, cpusubtype);
      image.is_little_endian = mg.little;
      image.is_64bit = true;

      std::uint64_t budget = kNameBudgetBytes;
      auto takeBudget = [&budget](std::size_t n) {
        if (n > budget) {
          return false;
        }
        budget -= n;
        return true;
      };

      struct SectExtra {
        std::uint32_t type = 0;
        std::uint32_t reloff = 0;
        std::uint32_t nreloc = 0;
        std::uint32_t reserved1 = 0;
        std::uint32_t reserved2 = 0;
      };
      std::vector<SectExtra> extras;
      std::vector<std::string> dylibs;
      std::uint64_t text_vmaddr = 0;
      bool have_text = false;
      std::uint64_t main_entryoff = 0;
      bool have_main = false;

      std::uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
      bool have_symtab = false;
      std::uint32_t indirectoff = 0, nindirect = 0;
      bool have_dysymtab = false;

      std::uint64_t off = 32;
      const std::uint64_t cmds_end = 32 + static_cast<std::uint64_t>(sizeofcmds);
      for (std::uint32_t c = 0; c < ncmds; ++c) {
        if (!r.fits(off, 8) || off + 8 > cmds_end) {
          return makeError(ErrorCode::Truncated, "Mach-O: load command table truncated");
        }
        const std::uint32_t cmd = r.u32(off);
        const std::uint32_t cmdsize = r.u32(off + 4);
        if (cmdsize < 8 || cmdsize > cmds_end - off) {
          return makeError(ErrorCode::FormatError, "Mach-O: invalid load command size");
        }
        switch (cmd) {
          case LC_SEGMENT_64: {
            if (cmdsize < 72) {
              return makeError(ErrorCode::FormatError, "Mach-O: LC_SEGMENT_64 too small");
            }
            const std::string segname = r.fixedName(off + 8, 16);
            const std::uint64_t vmaddr = r.u64(off + 24);
            const std::uint32_t initprot = r.u32(off + 60);
            const std::uint32_t nsects = r.u32(off + 64);
            if (segname == "__TEXT") {
              text_vmaddr = vmaddr;
              have_text = true;
            }
            if ((static_cast<std::uint64_t>(cmdsize) - 72) / 80 < nsects) {
              return makeError(ErrorCode::Truncated, "Mach-O: section table exceeds command size");
            }
            for (std::uint32_t s = 0; s < nsects; ++s) {
              const std::uint64_t so = off + 72 + static_cast<std::uint64_t>(s) * 80;
              const std::string sectname = r.fixedName(so, 16);
              const std::string seg = r.fixedName(so + 16, 16);
              SectionInfo si;
              si.name = seg + "," + sectname;
              si.segment = seg;
              si.vaddr = r.u64(so + 32);
              si.vaddr_size = r.u64(so + 40);
              const std::uint32_t foff = r.u32(so + 48);
              SectExtra ex;
              ex.reloff = r.u32(so + 56);
              ex.nreloc = r.u32(so + 60);
              si.flags = r.u32(so + 64);
              ex.reserved1 = r.u32(so + 68);
              ex.reserved2 = r.u32(so + 72);
              ex.type = static_cast<std::uint32_t>(si.flags & 0xff);
              if (!r.ok()) {
                return makeError(ErrorCode::Truncated, "Mach-O: truncated section header");
              }
              if (!takeBudget(si.name.size())) {
                return makeError(ErrorCode::ParseError, "Mach-O: names exceed size budget");
              }
              const bool zerofill = ex.type == 0x1 || ex.type == 0xc || ex.type == 0x12;
              si.is_alloc = initprot != 0;
              si.is_exec = (initprot & 4) != 0 || (si.flags & 0x80000000u) != 0;
              si.is_writable = (initprot & 2) != 0;
              if (!zerofill && foff != 0) {
                if (!r.fits(foff, si.vaddr_size)) {
                  return makeError(ErrorCode::Truncated,
                                   "Mach-O: section '" + si.name + "' extends past end of file");
                }
                si.file_offset = base + foff;
                si.file_size = si.vaddr_size;
              } else {
                si.file_offset = foff != 0 ? base + foff : 0;
                si.file_size = 0;
              }
              image.sections.push_back(std::move(si));
              extras.push_back(ex);
            }
            break;
          }
          case LC_SYMTAB:
            if (cmdsize >= 24) {
              symoff = r.u32(off + 8);
              nsyms = r.u32(off + 12);
              stroff = r.u32(off + 16);
              strsize = r.u32(off + 20);
              have_symtab = true;
            }
            break;
          case LC_DYSYMTAB:
            if (cmdsize >= 64) {
              indirectoff = r.u32(off + 56);
              nindirect = r.u32(off + 60);
              have_dysymtab = true;
            }
            break;
          case LC_MAIN:
            if (cmdsize >= 16) {
              main_entryoff = r.u64(off + 8);
              have_main = true;
            }
            break;
          case 0xc:                 // LC_LOAD_DYLIB
          case 0x80000018:          // LC_LOAD_WEAK_DYLIB
          case 0x1f | 0x80000000u:  // LC_REEXPORT_DYLIB
          case 0x20:                // LC_LAZY_LOAD_DYLIB
          case 0x23 | 0x80000000u:  // LC_LOAD_UPWARD_DYLIB
            if (cmdsize >= 24) {
              const std::uint32_t name_off = r.u32(off + 8);
              if (name_off < cmdsize) {
                std::string lib = r.cstr(off + name_off, off + cmdsize);
                if (takeBudget(lib.size())) {
                  image.dependencies.push_back(lib);
                  dylibs.push_back(std::move(lib));
                }
              }
            }
            break;
          default:
            break;
        }
        if (!r.ok()) {
          return makeError(ErrorCode::Truncated, "Mach-O: truncated load command");
        }
        off += cmdsize;
      }
      if (have_main && have_text) {
        image.entry_point = text_vmaddr + main_entryoff;
      }

      // ---- symbols ----------------------------------------------------------------------------
      std::vector<NSym> nsym_table;
      // raw nlist index -> index in image.symbols (or npos)
      constexpr std::size_t kNone = std::numeric_limits<std::size_t>::max();
      std::vector<std::size_t> sym_map;
      if (have_symtab && nsyms != 0) {
        if (!r.fits(symoff, static_cast<std::uint64_t>(nsyms) * 16)) {
          return makeError(ErrorCode::Truncated, "Mach-O: symbol table out of bounds");
        }
        const bool str_ok = r.fits(stroff, strsize);
        const std::uint64_t str_limit = static_cast<std::uint64_t>(stroff) + strsize;
        nsym_table.reserve(nsyms);
        sym_map.assign(nsyms, kNone);
        for (std::uint32_t i = 0; i < nsyms; ++i) {
          const std::uint64_t o = symoff + static_cast<std::uint64_t>(i) * 16;
          NSym n;
          const std::uint32_t strx = r.u32(o);
          n.type = r.u8(o + 4);
          n.sect = r.u8(o + 5);
          n.desc = r.u16(o + 6);
          n.value = r.u64(o + 8);
          if (str_ok && strx < strsize) {
            n.name = r.cstr(static_cast<std::uint64_t>(stroff) + strx, str_limit);
          }
          if (!takeBudget(n.name.size())) {
            return makeError(ErrorCode::ParseError, "Mach-O: symbol names exceed size budget");
          }
          nsym_table.push_back(std::move(n));
        }

        for (std::uint32_t i = 0; i < nsyms; ++i) {
          const NSym& n = nsym_table[i];
          if ((n.type & 0xe0) != 0) {
            continue;  // N_STAB debugging entry
          }
          const std::uint8_t kind = n.type & 0x0e;
          SymbolInfo sym;
          sym.name = n.name;
          sym.is_defined = kind == 0x0e && n.sect != 0 && n.sect <= image.sections.size();
          const bool ext = (n.type & 0x01) != 0;
          sym.is_imported = kind == 0 && ext && !n.name.empty();
          sym.is_exported = sym.is_defined && ext && (n.type & 0x10) == 0;
          sym.is_weak = (n.desc & (sym.is_defined ? 0x80 : 0x40)) != 0;
          if (sym.is_defined) {
            sym.vaddr = n.value;
            sym.section_index = static_cast<std::uint32_t>(n.sect - 1);
            sym.is_function = image.sections[n.sect - 1].is_exec;
            if (sym.is_exported) {
              image.exports.push_back(sym.name);
            }
          } else if (kind == 0x02) {
            sym.vaddr = n.value;  // N_ABS
          }
          sym_map[i] = image.symbols.size();
          image.symbols.push_back(std::move(sym));
        }

        // Derive sizes: distance to the next symbol in the same section.
        std::vector<std::size_t> order;
        for (std::size_t i = 0; i < image.symbols.size(); ++i) {
          if (image.symbols[i].is_defined) {
            order.push_back(i);
          }
        }
        std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
          const SymbolInfo& x = image.symbols[a];
          const SymbolInfo& y = image.symbols[b];
          return x.section_index != y.section_index ? x.section_index < y.section_index
                                                    : x.vaddr < y.vaddr;
        });
        for (std::size_t k = 0; k < order.size(); ++k) {
          SymbolInfo& s = image.symbols[order[k]];
          const SectionInfo& sec = image.sections[s.section_index];
          std::uint64_t next = sec.vaddr + sec.vaddr_size;
          for (std::size_t j = k + 1; j < order.size(); ++j) {
            const SymbolInfo& t = image.symbols[order[j]];
            if (t.section_index != s.section_index) {
              break;
            }
            if (t.vaddr > s.vaddr) {
              next = t.vaddr;
              break;
            }
          }
          s.size = next > s.vaddr ? next - s.vaddr : 0;
        }
      }

      auto libraryFor = [&](const NSym& n) -> std::string {
        const unsigned ord = (n.desc >> 8) & 0xff;
        if (ord >= 1 && ord <= dylibs.size()) {
          return dylibs[ord - 1];
        }
        return {};
      };

      // ---- imports via indirect symbol table
      // -----------------------------------------------------
      std::unordered_set<std::uint32_t> imported_syms;
      if (have_dysymtab && nindirect != 0 && !nsym_table.empty()) {
        if (!r.fits(indirectoff, static_cast<std::uint64_t>(nindirect) * 4)) {
          return makeError(ErrorCode::Truncated, "Mach-O: indirect symbol table out of bounds");
        }
        for (std::size_t si = 0; si < image.sections.size(); ++si) {
          const SectExtra& ex = extras[si];
          const SectionInfo& sec = image.sections[si];
          std::uint64_t stride = 0;
          if (ex.type == 0x6 || ex.type == 0x7) {
            stride = 8;  // non-lazy / lazy symbol pointers
          } else if (ex.type == 0x8 && ex.reserved2 != 0) {
            stride = ex.reserved2;  // symbol stubs
          } else {
            continue;
          }
          const std::uint64_t count = sec.vaddr_size / stride;
          for (std::uint64_t k = 0; k < count; ++k) {
            const std::uint64_t idx = static_cast<std::uint64_t>(ex.reserved1) + k;
            if (idx >= nindirect) {
              break;
            }
            const std::uint32_t symidx = r.u32(indirectoff + idx * 4);
            if (symidx == 0x80000000u || symidx == 0x40000000u || symidx >= nsym_table.size()) {
              continue;  // INDIRECT_SYMBOL_LOCAL / ABS / out of range
            }
            const NSym& n = nsym_table[symidx];
            ImportInfo imp;
            imp.name = n.name;
            imp.library = libraryFor(n);
            imp.vaddr = sec.vaddr + k * stride;
            if (!takeBudget(imp.name.size() + imp.library.size())) {
              return makeError(ErrorCode::ParseError, "Mach-O: import names exceed size budget");
            }
            image.imports.push_back(std::move(imp));
            imported_syms.insert(symidx);
          }
        }
      }
      for (std::uint32_t i = 0; i < nsym_table.size(); ++i) {
        const NSym& n = nsym_table[i];
        if ((n.type & 0xe0) == 0 && (n.type & 0x0e) == 0 && (n.type & 1) != 0 && !n.name.empty() &&
            !imported_syms.contains(i)) {
          ImportInfo imp;
          imp.name = n.name;
          imp.library = libraryFor(n);
          image.imports.push_back(std::move(imp));
        }
      }

      // ---- section relocations (object files)
      // -----------------------------------------------------
      for (std::size_t si = 0; si < image.sections.size(); ++si) {
        const SectExtra& ex = extras[si];
        if (ex.nreloc == 0) {
          continue;
        }
        if (!r.fits(ex.reloff, static_cast<std::uint64_t>(ex.nreloc) * 8)) {
          return makeError(ErrorCode::Truncated, "Mach-O: relocation table out of bounds");
        }
        for (std::uint32_t k = 0; k < ex.nreloc; ++k) {
          const std::uint64_t o = ex.reloff + static_cast<std::uint64_t>(k) * 8;
          const std::uint32_t r_address = r.u32(o);
          const std::uint32_t word = r.u32(o + 4);
          if ((r_address & 0x80000000u) != 0) {
            continue;  // scattered relocation
          }
          std::uint32_t symbolnum;
          bool is_extern;
          std::uint32_t type;
          if (mg.little) {
            symbolnum = word & 0xffffff;
            is_extern = ((word >> 27) & 1) != 0;
            type = word >> 28;
          } else {
            symbolnum = word >> 8;
            is_extern = ((word >> 4) & 1) != 0;
            type = word & 0xf;
          }
          RelocationInfo rel;
          rel.offset = image.sections[si].vaddr + r_address;
          rel.type = type;
          rel.symbol_index = symbolnum;
          if (is_extern && symbolnum < nsym_table.size()) {
            rel.symbol_name = nsym_table[symbolnum].name;
          }
          image.relocations.push_back(std::move(rel));
        }
      }
      if (!r.ok()) {
        return makeError(ErrorCode::Truncated, "Mach-O: truncated data");
      }
      return image;
    }

  }  // namespace

  Result<BinaryImage> parseMachO(std::span<const std::uint8_t> data,
                                 std::string_view path,
                                 std::vector<MachOSlice>* slices,
                                 std::optional<std::uint32_t> preferred_cputype) {
    if (slices != nullptr) {
      slices->clear();
    }
    if (data.size() < 4) {
      return makeError(ErrorCode::Truncated, "Mach-O: file too short");
    }
    const std::uint32_t be = (static_cast<std::uint32_t>(data[0]) << 24) |
                             (static_cast<std::uint32_t>(data[1]) << 16) |
                             (static_cast<std::uint32_t>(data[2]) << 8) | data[3];
    const bool fat_be32 = be == 0xcafebabe;
    const bool fat_be64 = be == 0xcafebabf;
    const bool fat_le32 = be == 0xbebafeca;
    const bool fat_le64 = be == 0xbfbafeca;

    if (!(fat_be32 || fat_be64 || fat_le32 || fat_le64)) {
      const Magic mg = thinMagic(data);
      if (!mg.valid) {
        return makeError(ErrorCode::FormatError, "Mach-O: bad magic");
      }
      Result<BinaryImage> img = parseSlice(data, 0, data.size(), path);
      if (img.has_value() && slices != nullptr) {
        Reader r(data, mg.little);
        MachOSlice s;
        s.cputype = r.u32(4);
        s.cpusubtype = r.u32(8);
        s.offset = 0;
        s.size = data.size();
        s.arch = archName(s.cputype, s.cpusubtype);
        s.is_64bit = mg.is64;
        s.is_parsed = true;
        slices->push_back(std::move(s));
      }
      return img;
    }

    // ---- Fat / Universal
    // --------------------------------------------------------------------------
    const bool fat64 = fat_be64 || fat_le64;
    const bool little = fat_le32 || fat_le64;
    Reader r(data, little);
    if (!r.fits(0, 8)) {
      return makeError(ErrorCode::Truncated, "Mach-O fat: truncated header");
    }
    const std::uint32_t nfat = r.u32(4);
    const std::uint64_t ent = fat64 ? 32 : 20;
    if (nfat == 0 || nfat > 64 || !r.fits(8, nfat * ent)) {
      return makeError(ErrorCode::FormatError, "Mach-O fat: invalid architecture count");
    }
    std::vector<MachOSlice> found;
    for (std::uint32_t i = 0; i < nfat; ++i) {
      const std::uint64_t o = 8 + static_cast<std::uint64_t>(i) * ent;
      MachOSlice s;
      s.cputype = r.u32(o);
      s.cpusubtype = r.u32(o + 4);
      s.offset = fat64 ? r.u64(o + 8) : r.u32(o + 8);
      s.size = fat64 ? r.u64(o + 16) : r.u32(o + 12);
      s.arch = archName(s.cputype, s.cpusubtype);
      if (!r.fits(s.offset, s.size)) {
        return makeError(ErrorCode::Truncated, "Mach-O fat: slice extends past end of file");
      }
      const Magic mg = thinMagic(
          data.subspan(static_cast<std::size_t>(s.offset), static_cast<std::size_t>(s.size)));
      s.is_64bit = mg.valid && mg.is64;
      found.push_back(std::move(s));
    }

    std::size_t chosen = found.size();
    if (preferred_cputype.has_value()) {
      for (std::size_t i = 0; i < found.size(); ++i) {
        if (found[i].is_64bit && found[i].cputype == *preferred_cputype) {
          chosen = i;
          break;
        }
      }
    }
    if (chosen == found.size()) {
      for (std::size_t i = 0; i < found.size(); ++i) {
        if (found[i].is_64bit) {
          chosen = i;
          break;
        }
      }
    }
    if (chosen == found.size()) {
      if (slices != nullptr) {
        *slices = std::move(found);
      }
      return makeError(ErrorCode::UnsupportedFormat, "Mach-O fat: no 64-bit slice found");
    }
    found[chosen].is_parsed = true;
    Result<BinaryImage> img = parseSlice(data, found[chosen].offset, found[chosen].size, path);
    if (img.has_value()) {
      img->format = BinaryFormat::MachOFat;
    }
    if (slices != nullptr) {
      *slices = std::move(found);
    }
    return img;
  }

}  // namespace keepsync
