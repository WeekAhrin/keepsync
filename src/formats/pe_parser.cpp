#include "keepsync/formats/pe_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace keepsync {
  namespace {

    constexpr std::uint64_t kNameBudgetBytes = 256ull * 1024 * 1024;
    constexpr std::uint32_t kMaxImportDescriptors = 65536;
    constexpr std::uint32_t kMaxThunksPerDll = 1u << 20;

    class Reader {
    public:
      explicit Reader(std::span<const std::uint8_t> d) noexcept : d_(d) {}

      [[nodiscard]] std::size_t size() const noexcept { return d_.size(); }
      [[nodiscard]] bool fits(std::uint64_t off, std::uint64_t n) const noexcept {
        return off <= d_.size() && n <= d_.size() - off;
      }
      [[nodiscard]] bool ok() const noexcept { return ok_; }

      std::uint16_t u16(std::uint64_t off) noexcept {
        return static_cast<std::uint16_t>(rd(off, 2));
      }
      std::uint32_t u32(std::uint64_t off) noexcept {
        return static_cast<std::uint32_t>(rd(off, 4));
      }
      std::uint64_t u64(std::uint64_t off) noexcept { return rd(off, 8); }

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

      std::string cstr(std::uint64_t off, std::size_t max_len = 4096) const {
        if (off >= d_.size()) {
          return {};
        }
        const std::size_t start = static_cast<std::size_t>(off);
        const std::size_t limit = std::min(d_.size(), start + max_len);
        std::size_t p = start;
        while (p < limit && d_[p] != 0) {
          ++p;
        }
        return std::string(reinterpret_cast<const char*>(d_.data() + start), p - start);
      }

    private:
      std::uint64_t rd(std::uint64_t off, unsigned n) noexcept {
        if (!fits(off, n)) {
          ok_ = false;
          return 0;
        }
        std::uint64_t v = 0;
        for (unsigned i = n; i-- > 0;) {
          v = (v << 8) | d_[static_cast<std::size_t>(off) + i];
        }
        return v;
      }

      std::span<const std::uint8_t> d_;
      bool ok_ = true;
    };

    std::string_view archName(std::uint16_t machine) noexcept {
      switch (machine) {
        case 0x014c:
          return "x86";
        case 0x8664:
          return "x86_64";
        case 0x01c0:
        case 0x01c2:
        case 0x01c4:
          return "arm";
        case 0xaa64:
          return "aarch64";
        case 0x5032:
          return "riscv32";
        case 0x5064:
          return "riscv64";
        case 0x0200:
          return "ia64";
        case 0x6264:
          return "loongarch64";
        default:
          return "unknown";
      }
    }

    struct RawSection {
      std::uint32_t rva = 0;
      std::uint32_t vsize = 0;
      std::uint32_t raw_size = 0;
      std::uint32_t raw_ptr = 0;
      std::uint32_t reloc_ptr = 0;
      std::uint16_t num_relocs = 0;
      std::uint32_t chars = 0;
    };

    struct DataDir {
      std::uint32_t rva = 0;
      std::uint32_t size = 0;
    };

    bool parseDecimal(std::string_view s, std::uint64_t& out) noexcept {
      if (s.empty()) {
        return false;
      }
      std::uint64_t val = 0;
      for (char ch : s) {
        if (ch < '0' || ch > '9') {
          return false;
        }
        const auto digit = static_cast<std::uint64_t>(ch - '0');
        if (val > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
          return false;
        }
        val = val * 10 + digit;
      }
      out = val;
      return true;
    }

    std::optional<std::uint64_t> rvaToFileOffset(const std::vector<RawSection>& secs,
                                                 std::uint32_t rva) noexcept {
      for (const RawSection& s : secs) {
        if (s.raw_ptr == 0 || s.raw_size == 0) {
          continue;
        }
        const std::uint32_t span = s.vsize != 0 ? std::max(s.vsize, s.raw_size) : s.raw_size;
        if (rva >= s.rva && (rva - s.rva) < span) {
          const std::uint32_t delta = rva - s.rva;
          if (delta < s.raw_size) {
            return static_cast<std::uint64_t>(s.raw_ptr) + delta;
          }
        }
      }
      return std::nullopt;
    }

    std::uint32_t sectionIndexForRva(const std::vector<RawSection>& secs,
                                     std::uint32_t rva) noexcept {
      for (std::size_t i = 0; i < secs.size(); ++i) {
        const RawSection& s = secs[i];
        const std::uint32_t span = s.vsize != 0 ? s.vsize : s.raw_size;
        if (rva >= s.rva && (rva - s.rva) < span) {
          return static_cast<std::uint32_t>(i);
        }
      }
      return 0;
    }

  }  // namespace

  Result<BinaryImage> parsePe(std::span<const std::uint8_t> data, std::string_view path) {
    Reader r(data);
    if (!r.fits(0, 64)) {
      return makeError(ErrorCode::Truncated, "PE: file shorter than DOS header");
    }
    if (data[0] != 'M' || data[1] != 'Z') {
      return makeError(ErrorCode::FormatError, "PE: bad DOS magic");
    }
    const std::uint32_t e_lfanew = r.u32(60);
    if (!r.fits(e_lfanew, 24)) {
      return makeError(ErrorCode::Truncated, "PE: e_lfanew out of bounds");
    }
    if (data[e_lfanew] != 'P' || data[e_lfanew + 1] != 'E' || data[e_lfanew + 2] != 0 ||
        data[e_lfanew + 3] != 0) {
      return makeError(ErrorCode::FormatError, "PE: bad PE signature");
    }

    const std::uint64_t coff_off = static_cast<std::uint64_t>(e_lfanew) + 4;
    const std::uint16_t machine = r.u16(coff_off);
    const std::uint16_t num_sections = r.u16(coff_off + 2);
    const std::uint32_t symtab_ptr = r.u32(coff_off + 8);
    const std::uint32_t num_symbols = r.u32(coff_off + 12);
    const std::uint16_t opt_size = r.u16(coff_off + 16);

    const std::uint64_t opt_off = coff_off + 20;
    if (!r.fits(opt_off, opt_size)) {
      return makeError(ErrorCode::Truncated, "PE: optional header out of bounds");
    }
    if (opt_size < 2) {
      return makeError(ErrorCode::FormatError, "PE: missing optional header");
    }
    const std::uint16_t opt_magic = r.u16(opt_off);
    bool is64 = false;
    if (opt_magic == 0x010b) {
      is64 = false;
    } else if (opt_magic == 0x020b) {
      is64 = true;
    } else {
      return makeError(ErrorCode::FormatError, "PE: unsupported optional header magic");
    }

    const std::uint64_t min_opt = is64 ? 112 : 96;
    if (opt_size < min_opt) {
      return makeError(ErrorCode::Truncated, "PE: optional header truncated");
    }
    const std::uint32_t entry_rva = r.u32(opt_off + 16);
    const std::uint64_t image_base = is64 ? r.u64(opt_off + 24) : r.u32(opt_off + 28);
    const std::uint32_t raw_dir_count = r.u32(opt_off + (is64 ? 108 : 92));
    const std::uint64_t dir_off = opt_off + min_opt;
    const std::uint64_t dir_avail = (opt_off + opt_size - dir_off) / 8;
    const std::uint32_t dir_count =
        static_cast<std::uint32_t>(std::min<std::uint64_t>({raw_dir_count, dir_avail, 16}));

    std::vector<DataDir> dirs(dir_count);
    for (std::uint32_t i = 0; i < dir_count; ++i) {
      dirs[i].rva = r.u32(dir_off + static_cast<std::uint64_t>(i) * 8);
      dirs[i].size = r.u32(dir_off + static_cast<std::uint64_t>(i) * 8 + 4);
    }

    BinaryImage image;
    image.format = is64 ? BinaryFormat::Pe32Plus : BinaryFormat::Pe32;
    image.path = std::string(path);
    image.arch = std::string(archName(machine));
    image.is_little_endian = true;
    image.is_64bit = is64;
    if (entry_rva != 0 && image_base <= std::numeric_limits<std::uint64_t>::max() - entry_rva) {
      image.entry_point = image_base + entry_rva;
    }

    // Optional COFF string table (used for long section names and MinGW COFF symbols).
    std::uint64_t strtab_off = 0;
    std::uint32_t strtab_size = 0;
    bool have_strtab = false;
    if (symtab_ptr != 0 && num_symbols != 0) {
      const std::uint64_t sym_bytes = static_cast<std::uint64_t>(num_symbols) * 18;
      if (r.fits(symtab_ptr, sym_bytes)) {
        const std::uint64_t end = static_cast<std::uint64_t>(symtab_ptr) + sym_bytes;
        if (r.fits(end, 4)) {
          const std::uint32_t sz = r.u32(end);
          if (sz >= 4 && r.fits(end, sz)) {
            strtab_off = end;
            strtab_size = sz;
            have_strtab = true;
          }
        }
      }
    }

    auto readCoffStr = [&](std::uint32_t off_in_tab) -> std::string {
      if (!have_strtab || off_in_tab < 4 || off_in_tab >= strtab_size) {
        return {};
      }
      return r.cstr(strtab_off + off_in_tab, strtab_size - off_in_tab);
    };

    std::uint64_t budget = kNameBudgetBytes;
    auto takeBudget = [&budget](std::size_t n) {
      if (n > budget) {
        return false;
      }
      budget -= n;
      return true;
    };

    // ---- sections ---------------------------------------------------------------------------
    const std::uint64_t sec_off = opt_off + opt_size;
    if (!r.fits(sec_off, static_cast<std::uint64_t>(num_sections) * 40)) {
      return makeError(ErrorCode::Truncated, "PE: section header table out of bounds");
    }

    std::vector<RawSection> raw_secs;
    raw_secs.reserve(num_sections);
    image.sections.reserve(num_sections);
    for (std::uint16_t i = 0; i < num_sections; ++i) {
      const std::uint64_t o = sec_off + static_cast<std::uint64_t>(i) * 40;
      std::string name = r.fixedName(o, 8);
      if (have_strtab && name.size() > 1 && name[0] == '/') {
        std::uint64_t off_val = 0;
        if (parseDecimal(std::string_view(name).substr(1), off_val) && off_val < strtab_size) {
          std::string resolved = readCoffStr(static_cast<std::uint32_t>(off_val));
          if (!resolved.empty()) {
            name = std::move(resolved);
          }
        }
      }
      if (!takeBudget(name.size())) {
        return makeError(ErrorCode::ParseError, "PE: section names exceed size budget");
      }

      RawSection rs;
      rs.vsize = r.u32(o + 8);
      rs.rva = r.u32(o + 12);
      rs.raw_size = r.u32(o + 16);
      rs.raw_ptr = r.u32(o + 20);
      rs.reloc_ptr = r.u32(o + 24);
      rs.num_relocs = r.u16(o + 32);
      rs.chars = r.u32(o + 36);
      if (!r.ok()) {
        return makeError(ErrorCode::Truncated, "PE: truncated section header");
      }

      if (rs.raw_ptr != 0 && rs.raw_size != 0 && !r.fits(rs.raw_ptr, rs.raw_size)) {
        return makeError(ErrorCode::Truncated,
                         "PE: section '" + name + "' extends past end of file");
      }

      SectionInfo si;
      si.name = std::move(name);
      si.file_offset = rs.raw_ptr;
      si.file_size = (rs.raw_ptr != 0) ? rs.raw_size : 0;
      if (image_base <= std::numeric_limits<std::uint64_t>::max() - rs.rva) {
        si.vaddr = image_base + rs.rva;
      } else {
        si.vaddr = rs.rva;
      }
      si.vaddr_size = rs.vsize != 0 ? rs.vsize : rs.raw_size;
      si.flags = rs.chars;
      si.is_alloc = true;
      si.is_exec = (rs.chars & 0x20000000u) != 0;
      si.is_writable = (rs.chars & 0x80000000u) != 0;

      raw_secs.push_back(rs);
      image.sections.push_back(std::move(si));
    }

    // ---- exports (data dir 0) ----------------------------------------------------------------
    if (dirs.size() > 0 && dirs[0].rva != 0 && dirs[0].size >= 40) {
      const auto exp_off_opt = rvaToFileOffset(raw_secs, dirs[0].rva);
      if (exp_off_opt.has_value() && r.fits(*exp_off_opt, 40)) {
        const std::uint64_t eo = *exp_off_opt;
        const std::uint32_t num_funcs = r.u32(eo + 20);
        const std::uint32_t num_names = r.u32(eo + 24);
        const std::uint32_t funcs_rva = r.u32(eo + 28);
        const std::uint32_t names_rva = r.u32(eo + 32);
        const std::uint32_t ords_rva = r.u32(eo + 36);

        const auto funcs_off = rvaToFileOffset(raw_secs, funcs_rva);
        const auto names_off = rvaToFileOffset(raw_secs, names_rva);
        const auto ords_off = rvaToFileOffset(raw_secs, ords_rva);

        if (funcs_off.has_value() && names_off.has_value() && ords_off.has_value() &&
            r.fits(*funcs_off, static_cast<std::uint64_t>(num_funcs) * 4) &&
            r.fits(*names_off, static_cast<std::uint64_t>(num_names) * 4) &&
            r.fits(*ords_off, static_cast<std::uint64_t>(num_names) * 2)) {
          for (std::uint32_t i = 0; i < num_names; ++i) {
            const std::uint32_t name_rva = r.u32(*names_off + static_cast<std::uint64_t>(i) * 4);
            const std::uint16_t ord_idx = r.u16(*ords_off + static_cast<std::uint64_t>(i) * 2);
            const auto name_off = rvaToFileOffset(raw_secs, name_rva);
            if (!name_off.has_value()) {
              continue;
            }
            std::string sym_name = r.cstr(*name_off);
            if (sym_name.empty()) {
              continue;
            }
            if (!takeBudget(sym_name.size())) {
              return makeError(ErrorCode::ParseError, "PE: export names exceed size budget");
            }
            image.exports.push_back(sym_name);

            if (ord_idx < num_funcs) {
              const std::uint32_t func_rva =
                  r.u32(*funcs_off + static_cast<std::uint64_t>(ord_idx) * 4);
              const bool is_forwarder =
                  func_rva >= dirs[0].rva && (func_rva - dirs[0].rva) < dirs[0].size;
              SymbolInfo sym;
              sym.name = std::move(sym_name);
              sym.is_exported = true;
              sym.is_defined = !is_forwarder;
              if (!is_forwarder && func_rva != 0) {
                sym.vaddr = (image_base <= std::numeric_limits<std::uint64_t>::max() - func_rva)
                                ? image_base + func_rva
                                : func_rva;
                const std::uint32_t si = sectionIndexForRva(raw_secs, func_rva);
                sym.section_index = si;
                if (si < image.sections.size()) {
                  sym.is_function = image.sections[si].is_exec;
                }
              }
              image.symbols.push_back(std::move(sym));
            }
          }
        }
      }
    }

    // ---- imports (data dir 1) ----------------------------------------------------------------
    if (dirs.size() > 1 && dirs[1].rva != 0) {
      const auto imp_off_opt = rvaToFileOffset(raw_secs, dirs[1].rva);
      if (imp_off_opt.has_value()) {
        std::uint64_t cur = *imp_off_opt;
        const std::uint64_t limit = (dirs[1].size != 0 && dirs[1].size <= data.size() - cur)
                                        ? cur + dirs[1].size
                                        : data.size();
        for (std::uint32_t d = 0; d < kMaxImportDescriptors; ++d) {
          if (cur > limit || limit - cur < 20) {
            break;
          }
          const std::uint32_t oft = r.u32(cur);
          const std::uint32_t ts = r.u32(cur + 4);
          const std::uint32_t fwd = r.u32(cur + 8);
          const std::uint32_t name_rva = r.u32(cur + 12);
          const std::uint32_t ft = r.u32(cur + 16);
          cur += 20;
          if (oft == 0 && ts == 0 && fwd == 0 && name_rva == 0 && ft == 0) {
            break;
          }

          std::string dll;
          if (const auto dll_off = rvaToFileOffset(raw_secs, name_rva); dll_off.has_value()) {
            dll = r.cstr(*dll_off);
            if (!takeBudget(dll.size())) {
              return makeError(ErrorCode::ParseError, "PE: DLL names exceed size budget");
            }
            if (!dll.empty()) {
              image.dependencies.push_back(dll);
            }
          }

          const std::uint32_t thunk_rva = oft != 0 ? oft : ft;
          if (thunk_rva == 0) {
            continue;
          }
          const auto thunk_off_opt = rvaToFileOffset(raw_secs, thunk_rva);
          if (!thunk_off_opt.has_value()) {
            continue;
          }
          const std::uint64_t step = is64 ? 8 : 4;
          const std::uint64_t ord_flag = is64 ? (1ull << 63) : (1ull << 31);
          std::uint64_t toff = *thunk_off_opt;
          for (std::uint32_t t = 0; t < kMaxThunksPerDll && r.fits(toff, step); ++t) {
            const std::uint64_t entry = is64 ? r.u64(toff) : r.u32(toff);
            toff += step;
            if (entry == 0) {
              break;
            }
            ImportInfo imp;
            imp.library = dll;
            if (ft != 0) {
              const std::uint64_t iat_rva = static_cast<std::uint64_t>(ft) + t * step;
              imp.vaddr = (image_base <= std::numeric_limits<std::uint64_t>::max() - iat_rva)
                              ? image_base + iat_rva
                              : iat_rva;
            }
            if ((entry & ord_flag) != 0) {
              imp.is_by_ordinal = true;
              imp.ordinal = static_cast<std::uint32_t>(entry & 0xffffu);
            } else {
              const std::uint32_t hn_rva = static_cast<std::uint32_t>(entry & 0x7fffffffu);
              if (const auto hn_off = rvaToFileOffset(raw_secs, hn_rva);
                  hn_off.has_value() && r.fits(*hn_off, 2)) {
                imp.ordinal = r.u16(*hn_off);  // hint
                imp.name = r.cstr(*hn_off + 2);
                if (!takeBudget(imp.name.size())) {
                  return makeError(ErrorCode::ParseError, "PE: import names exceed size budget");
                }
              }
            }
            image.imports.push_back(std::move(imp));
          }
        }
      }
    }

    // ---- optional COFF symbol table (e.g. MinGW) --------------------------------------------
    std::vector<std::string> coff_sym_names;
    if (symtab_ptr != 0 && num_symbols != 0 &&
        r.fits(symtab_ptr, static_cast<std::uint64_t>(num_symbols) * 18)) {
      coff_sym_names.resize(num_symbols);
      for (std::uint32_t i = 0; i < num_symbols; ++i) {
        const std::uint64_t o = static_cast<std::uint64_t>(symtab_ptr) + i * 18;
        const std::uint32_t zero_check = r.u32(o);
        std::string name;
        if (zero_check == 0) {
          const std::uint32_t str_off = r.u32(o + 4);
          name = readCoffStr(str_off);
        } else {
          name = r.fixedName(o, 8);
        }
        const std::uint32_t value = r.u32(o + 8);
        const auto sec_num = static_cast<std::int16_t>(r.u16(o + 12));
        const std::uint16_t type = r.u16(o + 14);
        const std::uint8_t storage_class =
            static_cast<std::uint8_t>(data[static_cast<std::size_t>(o) + 16]);
        const std::uint8_t aux_count =
            static_cast<std::uint8_t>(data[static_cast<std::size_t>(o) + 17]);

        if (!takeBudget(name.size())) {
          return makeError(ErrorCode::ParseError, "PE: COFF symbol names exceed size budget");
        }
        coff_sym_names[i] = name;

        if (!name.empty() && storage_class != 103 /*IMAGE_SYM_CLASS_FILE*/ &&
            storage_class != 104 /*IMAGE_SYM_CLASS_SECTION*/) {
          SymbolInfo sym;
          sym.name = std::move(name);
          sym.is_function = (type >> 4) == 2;
          sym.is_weak = storage_class == 105 /*IMAGE_SYM_CLASS_WEAK_EXTERNAL*/;
          if (sec_num > 0 && static_cast<std::size_t>(sec_num) <= image.sections.size()) {
            const auto idx = static_cast<std::uint32_t>(sec_num - 1);
            sym.is_defined = true;
            sym.section_index = idx;
            sym.vaddr = image.sections[idx].vaddr + value;
            sym.is_exported = storage_class == 2 /*IMAGE_SYM_CLASS_EXTERNAL*/;
          } else if (sec_num == 0) {
            sym.is_imported = storage_class == 2;
          }
          image.symbols.push_back(std::move(sym));
        }

        const std::uint32_t skip = std::min<std::uint32_t>(aux_count, num_symbols - 1 - i);
        i += skip;
      }
    }

    // ---- optional COFF per-section relocations ----------------------------------------------
    for (std::size_t si = 0; si < raw_secs.size(); ++si) {
      const RawSection& rs = raw_secs[si];
      if (rs.reloc_ptr == 0 || rs.num_relocs == 0) {
        continue;
      }
      if (!r.fits(rs.reloc_ptr, static_cast<std::uint64_t>(rs.num_relocs) * 10)) {
        continue;
      }
      for (std::uint16_t k = 0; k < rs.num_relocs; ++k) {
        const std::uint64_t o =
            static_cast<std::uint64_t>(rs.reloc_ptr) + static_cast<std::uint64_t>(k) * 10;
        const std::uint32_t r_va = r.u32(o);
        const std::uint32_t sym_idx = r.u32(o + 4);
        const std::uint16_t r_type = r.u16(o + 8);
        RelocationInfo rel;
        rel.offset = image.sections[si].vaddr + r_va;
        rel.symbol_index = sym_idx;
        rel.type = r_type;
        if (sym_idx < coff_sym_names.size()) {
          rel.symbol_name = coff_sym_names[sym_idx];
        }
        image.relocations.push_back(std::move(rel));
      }
    }

    return image;
  }

}  // namespace keepsync
