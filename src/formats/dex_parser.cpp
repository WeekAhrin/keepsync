#include "keepsync/formats/dex_parser.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace keepsync {
  namespace {

    constexpr std::uint64_t kStringBudgetBytes = 256ull * 1024 * 1024;
    constexpr std::uint32_t kDexAccStatic = 0x0008u;
    constexpr std::uint32_t kDexAccNative = 0x0100u;

    class Reader {
    public:
      Reader(std::span<const std::uint8_t> d, bool little) noexcept : d_(d), le_(little) {}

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

      bool readUleb32(std::size_t& pos, std::uint32_t& out) const noexcept {
        std::uint32_t result = 0;
        unsigned shift = 0;
        while (true) {
          if (pos >= d_.size()) {
            return false;
          }
          const std::uint8_t byte = d_[pos++];
          const std::uint32_t low = byte & 0x7fu;
          if (shift == 28 && (low > 0x0fu || (byte & 0x80u) != 0)) {
            return false;
          }
          result |= (low << shift);
          if ((byte & 0x80u) == 0) {
            out = result;
            return true;
          }
          if (shift >= 28) {
            return false;
          }
          shift += 7;
        }
      }

      std::string readMutf8(std::size_t pos, std::uint64_t& budget, bool& valid) const {
        valid = false;
        std::uint32_t utf16_len = 0;
        if (!readUleb32(pos, utf16_len)) {
          return {};
        }
        std::string out;
        while (pos < d_.size()) {
          const std::uint8_t b = d_[pos++];
          if (b == 0x00) {
            valid = true;
            return out;
          }
          if (budget == 0) {
            return {};
          }
          if (b == 0xc0 && pos < d_.size() && d_[pos] == 0x80) {
            // MUTF-8 encoding of embedded NUL (U+0000).
            ++pos;
            out.push_back('\0');
            --budget;
          } else {
            out.push_back(static_cast<char>(b));
            --budget;
          }
        }
        return {};  // Missing NUL terminator.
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

    struct ProtoId {
      std::uint32_t return_type_idx = 0;
      std::uint32_t parameters_off = 0;
    };

    struct FieldId {
      std::uint16_t class_idx = 0;
      std::uint16_t type_idx = 0;
      std::uint32_t name_idx = 0;
    };

    struct MethodId {
      std::uint16_t class_idx = 0;
      std::uint16_t proto_idx = 0;
      std::uint32_t name_idx = 0;
    };

    std::string_view trim(std::string_view s) noexcept {
      while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
      }
      while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
      }
      return s;
    }

    bool allDigits(std::string_view s) noexcept {
      if (s.empty()) {
        return false;
      }
      for (char ch : s) {
        if (ch < '0' || ch > '9') {
          return false;
        }
      }
      return true;
    }

    // Strips leading ProGuard line range (`12:34:`) and trailing source range (`:42` or `:42:50`).
    std::string_view stripLineRanges(std::string_view s) noexcept {
      // Leading digits:digits:
      std::size_t c1 = s.find(':');
      if (c1 != std::string_view::npos && allDigits(s.substr(0, c1))) {
        std::size_t c2 = s.find(':', c1 + 1);
        if (c2 != std::string_view::npos && allDigits(s.substr(c1 + 1, c2 - c1 - 1))) {
          s.remove_prefix(c2 + 1);
        } else {
          s.remove_prefix(c1 + 1);
        }
      }
      // Trailing :digits (up to twice, e.g. :10:20)
      for (int k = 0; k < 2; ++k) {
        const std::size_t colon = s.rfind(':');
        if (colon != std::string_view::npos && allDigits(s.substr(colon + 1))) {
          s = s.substr(0, colon);
        } else {
          break;
        }
      }
      return trim(s);
    }

  }  // namespace

  Result<DexImage> parseDex(std::span<const std::uint8_t> data, std::string_view path) {
    if (data.size() < 0x70) {
      return makeError(ErrorCode::Truncated, "DEX: file shorter than 112-byte header");
    }
    if (data[0] != 'd' || data[1] != 'e' || data[2] != 'x' || data[3] != '\n' || data[4] != '0' ||
        data[7] != '\0') {
      return makeError(ErrorCode::FormatError, "DEX: bad magic");
    }
    if (data[5] < '0' || data[5] > '9' || data[6] < '0' || data[6] > '9') {
      return makeError(ErrorCode::FormatError, "DEX: invalid version digits");
    }
    const std::uint32_t version =
        static_cast<std::uint32_t>((data[5] - '0') * 10 + (data[6] - '0'));
    if (version < 35 || version > 41) {
      return makeError(ErrorCode::UnsupportedFormat,
                       "DEX: unsupported version 0" + std::to_string(version));
    }

    // Detect endian_tag at offset 0x28.
    const std::uint32_t tag_le = static_cast<std::uint32_t>(data[0x28]) |
                                 (static_cast<std::uint32_t>(data[0x29]) << 8) |
                                 (static_cast<std::uint32_t>(data[0x2a]) << 16) |
                                 (static_cast<std::uint32_t>(data[0x2b]) << 24);
    bool little = true;
    if (tag_le == 0x12345678u) {
      little = true;
    } else if (tag_le == 0x78563412u) {
      little = false;
    } else {
      return makeError(ErrorCode::FormatError, "DEX: invalid endian tag");
    }

    Reader hdr(data, little);
    const std::uint32_t file_size = hdr.u32(0x20);
    const std::uint32_t header_size = hdr.u32(0x24);
    if (header_size < 0x70 || file_size < header_size || file_size > data.size()) {
      return makeError(ErrorCode::Truncated, "DEX: invalid header_size or file_size");
    }

    const std::span<const std::uint8_t> bounded = data.subspan(0, file_size);
    Reader r(bounded, little);

    const std::uint32_t string_ids_size = r.u32(0x38);
    const std::uint32_t string_ids_off = r.u32(0x3c);
    const std::uint32_t type_ids_size = r.u32(0x40);
    const std::uint32_t type_ids_off = r.u32(0x44);
    const std::uint32_t proto_ids_size = r.u32(0x48);
    const std::uint32_t proto_ids_off = r.u32(0x4c);
    const std::uint32_t field_ids_size = r.u32(0x50);
    const std::uint32_t field_ids_off = r.u32(0x54);
    const std::uint32_t method_ids_size = r.u32(0x58);
    const std::uint32_t method_ids_off = r.u32(0x5c);
    const std::uint32_t class_defs_size = r.u32(0x60);
    const std::uint32_t class_defs_off = r.u32(0x64);

    if (!r.fits(string_ids_off, static_cast<std::uint64_t>(string_ids_size) * 4) ||
        !r.fits(type_ids_off, static_cast<std::uint64_t>(type_ids_size) * 4) ||
        !r.fits(proto_ids_off, static_cast<std::uint64_t>(proto_ids_size) * 12) ||
        !r.fits(field_ids_off, static_cast<std::uint64_t>(field_ids_size) * 8) ||
        !r.fits(method_ids_off, static_cast<std::uint64_t>(method_ids_size) * 8) ||
        !r.fits(class_defs_off, static_cast<std::uint64_t>(class_defs_size) * 32)) {
      return makeError(ErrorCode::Truncated, "DEX: ID table extends past file_size");
    }

    DexImage dex;
    dex.path = std::string(path);
    dex.version = version;

    std::uint64_t budget = kStringBudgetBytes;

    // ---- string_ids -------------------------------------------------------------------------
    dex.strings.reserve(string_ids_size);
    for (std::uint32_t i = 0; i < string_ids_size; ++i) {
      const std::uint32_t data_off = r.u32(string_ids_off + static_cast<std::uint64_t>(i) * 4);
      if (data_off >= bounded.size()) {
        return makeError(ErrorCode::Truncated, "DEX: string_data_off out of bounds");
      }
      bool ok = false;
      std::string s = r.readMutf8(data_off, budget, ok);
      if (!ok) {
        return makeError(ErrorCode::ParseError, "DEX: invalid MUTF-8 string entry");
      }
      dex.strings.push_back(std::move(s));
    }

    auto getStr = [&](std::uint32_t idx) -> const std::string& {
      static const std::string kEmpty;
      return idx < dex.strings.size() ? dex.strings[idx] : kEmpty;
    };

    // ---- type_ids ---------------------------------------------------------------------------
    std::vector<std::uint32_t> type_ids;
    type_ids.reserve(type_ids_size);
    for (std::uint32_t i = 0; i < type_ids_size; ++i) {
      const std::uint32_t desc_idx = r.u32(type_ids_off + static_cast<std::uint64_t>(i) * 4);
      if (desc_idx >= dex.strings.size()) {
        return makeError(ErrorCode::ParseError, "DEX: type_id descriptor index out of range");
      }
      type_ids.push_back(desc_idx);
    }

    auto getTypeDesc = [&](std::uint32_t type_idx) -> const std::string& {
      static const std::string kEmpty;
      return type_idx < type_ids.size() ? getStr(type_ids[type_idx]) : kEmpty;
    };

    // ---- proto_ids --------------------------------------------------------------------------
    std::vector<ProtoId> protos;
    protos.reserve(proto_ids_size);
    for (std::uint32_t i = 0; i < proto_ids_size; ++i) {
      const std::uint64_t o = proto_ids_off + static_cast<std::uint64_t>(i) * 12;
      ProtoId p;
      p.return_type_idx = r.u32(o + 4);
      p.parameters_off = r.u32(o + 8);
      if (p.return_type_idx >= type_ids.size()) {
        return makeError(ErrorCode::ParseError, "DEX: proto return_type_idx out of range");
      }
      protos.push_back(p);
    }

    auto readTypeList = [&](std::uint32_t off, std::vector<std::string>& out) -> bool {
      if (off == 0) {
        return true;
      }
      if (!r.fits(off, 4)) {
        return false;
      }
      const std::uint32_t count = r.u32(off);
      if (!r.fits(static_cast<std::uint64_t>(off) + 4, static_cast<std::uint64_t>(count) * 2)) {
        return false;
      }
      out.reserve(out.size() + count);
      for (std::uint32_t k = 0; k < count; ++k) {
        const std::uint16_t tidx = r.u16(static_cast<std::uint64_t>(off) + 4 + k * 2);
        if (tidx >= type_ids.size()) {
          return false;
        }
        out.push_back(getTypeDesc(tidx));
      }
      return true;
    };

    // ---- field_ids --------------------------------------------------------------------------
    std::vector<FieldId> fields;
    fields.reserve(field_ids_size);
    for (std::uint32_t i = 0; i < field_ids_size; ++i) {
      const std::uint64_t o = field_ids_off + static_cast<std::uint64_t>(i) * 8;
      FieldId f;
      f.class_idx = r.u16(o);
      f.type_idx = r.u16(o + 2);
      f.name_idx = r.u32(o + 4);
      fields.push_back(f);
    }

    // ---- method_ids -------------------------------------------------------------------------
    std::vector<MethodId> methods;
    methods.reserve(method_ids_size);
    for (std::uint32_t i = 0; i < method_ids_size; ++i) {
      const std::uint64_t o = method_ids_off + static_cast<std::uint64_t>(i) * 8;
      MethodId m;
      m.class_idx = r.u16(o);
      m.proto_idx = r.u16(o + 2);
      m.name_idx = r.u32(o + 4);
      methods.push_back(m);
    }

    // ---- class_defs -------------------------------------------------------------------------
    dex.classes.reserve(class_defs_size);
    for (std::uint32_t i = 0; i < class_defs_size; ++i) {
      const std::uint64_t o = class_defs_off + static_cast<std::uint64_t>(i) * 32;
      const std::uint32_t class_idx = r.u32(o);
      const std::uint32_t access_flags = r.u32(o + 4);
      const std::uint32_t super_idx = r.u32(o + 8);
      const std::uint32_t ifaces_off = r.u32(o + 12);
      const std::uint32_t class_data_off = r.u32(o + 24);

      if (class_idx >= type_ids.size()) {
        return makeError(ErrorCode::ParseError, "DEX: class_idx out of range");
      }

      DexClassInfo cls;
      cls.descriptor = getTypeDesc(class_idx);
      cls.access_flags = access_flags;
      if (super_idx != 0xffffffffu && super_idx < type_ids.size()) {
        cls.super_descriptor = getTypeDesc(super_idx);
      }
      if (!readTypeList(ifaces_off, cls.interfaces)) {
        return makeError(ErrorCode::Truncated, "DEX: invalid interfaces type_list");
      }

      if (class_data_off != 0) {
        if (class_data_off >= bounded.size()) {
          return makeError(ErrorCode::Truncated, "DEX: class_data_off out of bounds");
        }
        std::size_t pos = class_data_off;
        std::uint32_t n_sfields = 0, n_ifields = 0, n_dmethods = 0, n_vmethods = 0;
        if (!r.readUleb32(pos, n_sfields) || !r.readUleb32(pos, n_ifields) ||
            !r.readUleb32(pos, n_dmethods) || !r.readUleb32(pos, n_vmethods)) {
          return makeError(ErrorCode::Truncated, "DEX: truncated class_data_item header");
        }

        auto readFields = [&](std::uint32_t count) -> bool {
          std::uint32_t idx = 0;
          for (std::uint32_t k = 0; k < count; ++k) {
            std::uint32_t diff = 0, flags = 0;
            if (!r.readUleb32(pos, diff) || !r.readUleb32(pos, flags)) {
              return false;
            }
            if (diff > std::numeric_limits<std::uint32_t>::max() - idx) {
              return false;
            }
            idx += diff;
            if (idx >= fields.size()) {
              return false;
            }
            cls.fields.push_back(getStr(fields[idx].name_idx));
          }
          return true;
        };

        auto readMethods = [&](std::uint32_t count, bool is_direct) -> bool {
          std::uint32_t idx = 0;
          for (std::uint32_t k = 0; k < count; ++k) {
            std::uint32_t diff = 0, flags = 0, code_off = 0;
            if (!r.readUleb32(pos, diff) || !r.readUleb32(pos, flags) ||
                !r.readUleb32(pos, code_off)) {
              return false;
            }
            if (diff > std::numeric_limits<std::uint32_t>::max() - idx) {
              return false;
            }
            idx += diff;
            if (idx >= methods.size()) {
              return false;
            }
            const MethodId& mid = methods[idx];
            if (mid.proto_idx >= protos.size()) {
              return false;
            }
            const ProtoId& proto = protos[mid.proto_idx];

            DexMethodInfo dm;
            dm.name = getStr(mid.name_idx);
            dm.return_type = getTypeDesc(proto.return_type_idx);
            if (!readTypeList(proto.parameters_off, dm.param_types)) {
              return false;
            }
            dm.descriptor = "(";
            for (const std::string& pt : dm.param_types) {
              dm.descriptor += pt;
            }
            dm.descriptor += ")";
            dm.descriptor += dm.return_type;
            dm.access_flags = flags;
            dm.is_native = (flags & kDexAccNative) != 0;
            dm.is_static = (flags & kDexAccStatic) != 0;
            dm.is_direct = is_direct;
            cls.methods.push_back(std::move(dm));
          }
          return true;
        };

        if (!readFields(n_sfields) || !readFields(n_ifields) || !readMethods(n_dmethods, true) ||
            !readMethods(n_vmethods, false)) {
          return makeError(ErrorCode::ParseError, "DEX: invalid class_data_item member list");
        }
      }

      dex.classes.push_back(std::move(cls));
    }

    return dex;
  }

  Result<ProguardMapping> parseProguardMapping(std::string_view text) {
    ProguardMapping mapping;
    ProguardClassMapping* current = nullptr;

    std::size_t pos = 0;
    while (pos <= text.size()) {
      const std::size_t nl = text.find('\n', pos);
      std::string_view line =
          (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }

      if (!line.empty()) {
        const bool indented = (line.front() == ' ' || line.front() == '\t');
        const std::string_view trimmed = trim(line);
        if (!trimmed.empty() && trimmed.front() != '#') {
          const std::size_t arrow = trimmed.find(" -> ");
          if (!indented) {
            if (arrow == std::string_view::npos) {
              return makeError(ErrorCode::ParseError,
                               "ProGuard mapping: malformed class line: " + std::string(trimmed));
            }
            const std::string_view orig = trim(trimmed.substr(0, arrow));
            std::string_view obf = trim(trimmed.substr(arrow + 4));
            if (!obf.empty() && obf.back() == ':') {
              obf.remove_suffix(1);
              obf = trim(obf);
            }
            if (orig.empty() || obf.empty()) {
              return makeError(
                  ErrorCode::ParseError,
                  "ProGuard mapping: empty class name in line: " + std::string(trimmed));
            }
            ProguardClassMapping cls;
            cls.original_name = std::string(orig);
            cls.obfuscated_name = std::string(obf);
            auto [it, inserted] =
                mapping.classes_by_original.insert_or_assign(cls.original_name, std::move(cls));
            mapping.original_by_obfuscated[it->second.obfuscated_name] = it->second.original_name;
            current = &it->second;
          } else if (current != nullptr && arrow != std::string_view::npos) {
            std::string_view lhs = stripLineRanges(trim(trimmed.substr(0, arrow)));
            const std::string_view rhs = trim(trimmed.substr(arrow + 4));
            if (!lhs.empty() && !rhs.empty()) {
              const std::size_t lparen = lhs.find('(');
              if (lparen != std::string_view::npos &&
                  lhs.find(')', lparen) != std::string_view::npos) {
                // Method mapping: extract `name(params)` after return type space.
                const std::size_t sp = lhs.rfind(' ', lparen);
                const std::string_view sig =
                    (sp == std::string_view::npos) ? lhs : lhs.substr(sp + 1);
                current->method_map[std::string(sig)] = std::string(rhs);
              } else {
                // Field mapping: extract field name after type space.
                const std::size_t sp = lhs.rfind(' ');
                const std::string_view field_name =
                    (sp == std::string_view::npos) ? lhs : lhs.substr(sp + 1);
                current->field_map[std::string(field_name)] = std::string(rhs);
              }
            }
          }
        }
      }

      if (nl == std::string_view::npos) {
        break;
      }
      pos = nl + 1;
    }

    return mapping;
  }

}  // namespace keepsync
