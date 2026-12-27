#include "keepsync/formats/wasm_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace keepsync {
  namespace {

    constexpr std::uint64_t kNameBudgetBytes = 256ull * 1024 * 1024;

    class Cursor {
    public:
      Cursor(std::span<const std::uint8_t> d, std::size_t pos, std::size_t end) noexcept
          : d_(d), pos_(pos), end_(end) {}

      [[nodiscard]] std::size_t pos() const noexcept { return pos_; }
      [[nodiscard]] std::size_t end() const noexcept { return end_; }
      [[nodiscard]] std::size_t remaining() const noexcept { return end_ - pos_; }
      [[nodiscard]] bool eof() const noexcept { return pos_ >= end_; }

      bool readU8(std::uint8_t& out) noexcept {
        if (pos_ >= end_) {
          return false;
        }
        out = d_[pos_++];
        return true;
      }

      bool readU32LE(std::uint32_t& out) noexcept {
        if (remaining() < 4) {
          return false;
        }
        out = static_cast<std::uint32_t>(d_[pos_]) |
              (static_cast<std::uint32_t>(d_[pos_ + 1]) << 8) |
              (static_cast<std::uint32_t>(d_[pos_ + 2]) << 16) |
              (static_cast<std::uint32_t>(d_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
      }

      bool skip(std::uint64_t n) noexcept {
        if (n > remaining()) {
          return false;
        }
        pos_ += static_cast<std::size_t>(n);
        return true;
      }

      bool readUleb32(std::uint32_t& out) noexcept {
        std::uint32_t result = 0;
        unsigned shift = 0;
        while (true) {
          std::uint8_t byte = 0;
          if (!readU8(byte)) {
            return false;
          }
          const std::uint32_t low = byte & 0x7fu;
          if (shift == 28) {
            // Only the lowest 4 bits fit in a uint32_t, and continuation bit must be clear.
            if (low > 0x0fu || (byte & 0x80u) != 0) {
              return false;
            }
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

      bool readSleb64(std::int64_t& out) noexcept {
        std::uint64_t result = 0;
        unsigned shift = 0;
        std::uint8_t byte = 0;
        while (true) {
          if (!readU8(byte)) {
            return false;
          }
          const std::uint64_t low = byte & 0x7fu;
          if (shift == 63) {
            // On the 10th byte, only 0x00 (non-negative) or 0x7f (negative) is valid.
            if ((byte & 0x80u) != 0 || (byte != 0x00u && byte != 0x7fu)) {
              return false;
            }
            result |= (low << 63);
            out = static_cast<std::int64_t>(result);
            return true;
          }
          result |= (low << shift);
          shift += 7;
          if ((byte & 0x80u) == 0) {
            if ((byte & 0x40u) != 0) {
              result |= (~std::uint64_t{0} << shift);
            }
            out = static_cast<std::int64_t>(result);
            return true;
          }
        }
      }

      bool readSleb32(std::int32_t& out) noexcept {
        std::int64_t val = 0;
        if (!readSleb64(val)) {
          return false;
        }
        if (val < static_cast<std::int64_t>(INT32_MIN) ||
            val > static_cast<std::int64_t>(INT32_MAX)) {
          return false;
        }
        out = static_cast<std::int32_t>(val);
        return true;
      }

      bool readName(std::string& out, std::uint64_t& budget) {
        std::uint32_t len = 0;
        if (!readUleb32(len) || len > remaining() || len > budget) {
          return false;
        }
        out.assign(reinterpret_cast<const char*>(d_.data() + pos_), len);
        pos_ += len;
        budget -= len;
        return true;
      }

      bool skipLimits() noexcept {
        std::uint8_t flags = 0;
        if (!readU8(flags)) {
          return false;
        }
        const bool has_max = (flags & 0x01u) != 0;
        const bool is_mem64 = (flags & 0x04u) != 0;
        auto skipBound = [&]() -> bool {
          if (!is_mem64) {
            std::uint32_t v = 0;
            return readUleb32(v);
          }
          // ULEB64
          unsigned shift = 0;
          while (true) {
            std::uint8_t b = 0;
            if (!readU8(b)) {
              return false;
            }
            if (shift == 63 && ((b & 0x80u) != 0 || (b & 0x7fu) > 0x01u)) {
              return false;
            }
            if ((b & 0x80u) == 0) {
              return true;
            }
            if (shift >= 63) {
              return false;
            }
            shift += 7;
          }
        };
        if (!skipBound()) {
          return false;
        }
        if (has_max && !skipBound()) {
          return false;
        }
        return true;
      }

      // Skips a WebAssembly constant initializer expression ending in 0x0b (`end`).
      // Sets `const_offset` when the expression is a single i32.const or i64.const.
      bool skipInitExpr(std::uint64_t& const_offset) noexcept {
        const_offset = 0;
        bool single_const = true;
        bool have_const = false;
        while (true) {
          std::uint8_t op = 0;
          if (!readU8(op)) {
            return false;
          }
          if (op == 0x0b) {
            return true;
          }
          switch (op) {
            case 0x41: {  // i32.const
              std::int32_t v = 0;
              if (!readSleb32(v)) {
                return false;
              }
              if (!have_const && single_const) {
                const_offset = static_cast<std::uint64_t>(static_cast<std::uint32_t>(v));
                have_const = true;
              } else {
                single_const = false;
              }
              break;
            }
            case 0x42: {  // i64.const
              std::int64_t v = 0;
              if (!readSleb64(v)) {
                return false;
              }
              if (!have_const && single_const) {
                const_offset = static_cast<std::uint64_t>(v);
                have_const = true;
              } else {
                single_const = false;
              }
              break;
            }
            case 0x43:  // f32.const
              single_const = false;
              if (!skip(4)) {
                return false;
              }
              break;
            case 0x44:  // f64.const
              single_const = false;
              if (!skip(8)) {
                return false;
              }
              break;
            case 0x23: {  // global.get
              single_const = false;
              std::uint32_t idx = 0;
              if (!readUleb32(idx)) {
                return false;
              }
              break;
            }
            case 0xd0:  // ref.null
              single_const = false;
              if (!skip(1)) {
                return false;
              }
              break;
            case 0xd2: {  // ref.func
              single_const = false;
              std::uint32_t idx = 0;
              if (!readUleb32(idx)) {
                return false;
              }
              break;
            }
            case 0x6a:  // i32.add
            case 0x6b:  // i32.sub
            case 0x6c:  // i32.mul
            case 0x7c:  // i64.add
            case 0x7d:  // i64.sub
            case 0x7e:  // i64.mul
              single_const = false;
              break;
            default:
              return false;
          }
        }
      }

    private:
      std::span<const std::uint8_t> d_;
      std::size_t pos_;
      std::size_t end_;
    };

  }  // namespace

  Result<BinaryImage> parseWasm(std::span<const std::uint8_t> data, std::string_view path) {
    if (data.size() < 8) {
      return makeError(ErrorCode::Truncated, "Wasm: file shorter than 8-byte header");
    }
    if (data[0] != 0x00 || data[1] != 'a' || data[2] != 's' || data[3] != 'm') {
      return makeError(ErrorCode::FormatError, "Wasm: bad magic");
    }
    Cursor c(data, 4, data.size());
    std::uint32_t version = 0;
    if (!c.readU32LE(version) || version != 1) {
      return makeError(ErrorCode::UnsupportedFormat, "Wasm: unsupported binary version");
    }

    BinaryImage image;
    image.format = BinaryFormat::Wasm;
    image.path = std::string(path);
    image.arch = "wasm32";
    image.is_little_endian = true;
    image.is_64bit = false;

    std::uint64_t budget = kNameBudgetBytes;

    while (!c.eof()) {
      std::uint8_t section_id = 0;
      std::uint32_t section_size = 0;
      if (!c.readU8(section_id) || !c.readUleb32(section_size)) {
        return makeError(ErrorCode::Truncated, "Wasm: truncated section header");
      }
      if (section_size > c.remaining()) {
        return makeError(ErrorCode::Truncated, "Wasm: section exceeds end of file");
      }
      const std::size_t sec_start = c.pos();
      const std::size_t sec_end = sec_start + section_size;
      Cursor sc(data, sec_start, sec_end);

      switch (section_id) {
        case 0: {  // Custom section
          std::string sec_name;
          if (!sc.readName(sec_name, budget)) {
            return makeError(ErrorCode::ParseError, "Wasm: invalid custom section name");
          }
          if (sec_name == "name") {
            while (!sc.eof()) {
              std::uint8_t sub_id = 0;
              std::uint32_t sub_size = 0;
              if (!sc.readU8(sub_id) || !sc.readUleb32(sub_size) || sub_size > sc.remaining()) {
                break;  // Tolerate malformed custom debug name subsections.
              }
              const std::size_t sub_start = sc.pos();
              const std::size_t sub_end = sub_start + sub_size;
              if (sub_id == 1) {  // function names subsection
                Cursor nc(data, sub_start, sub_end);
                std::uint32_t count = 0;
                if (nc.readUleb32(count)) {
                  for (std::uint32_t i = 0; i < count; ++i) {
                    std::uint32_t func_idx = 0;
                    std::string fn_name;
                    if (!nc.readUleb32(func_idx) || !nc.readName(fn_name, budget)) {
                      break;
                    }
                    SymbolInfo sym;
                    sym.name = std::move(fn_name);
                    sym.vaddr = func_idx;
                    sym.is_defined = true;
                    sym.is_function = true;
                    image.symbols.push_back(std::move(sym));
                  }
                }
              }
              (void)sc.skip(sub_size);
            }
          }
          break;
        }
        case 2: {  // Import section
          std::uint32_t count = 0;
          if (!sc.readUleb32(count)) {
            return makeError(ErrorCode::ParseError, "Wasm: invalid import count");
          }
          for (std::uint32_t i = 0; i < count; ++i) {
            std::string mod_name;
            std::string field_name;
            std::uint8_t kind = 0;
            if (!sc.readName(mod_name, budget) || !sc.readName(field_name, budget) ||
                !sc.readU8(kind)) {
              return makeError(ErrorCode::Truncated, "Wasm: truncated import entry");
            }
            switch (kind) {
              case 0: {  // function
                std::uint32_t type_idx = 0;
                if (!sc.readUleb32(type_idx)) {
                  return makeError(ErrorCode::ParseError, "Wasm: invalid import function type");
                }
                SymbolInfo sym;
                sym.name = mod_name + "." + field_name;
                sym.is_imported = true;
                sym.is_function = true;
                image.symbols.push_back(std::move(sym));
                break;
              }
              case 1: {  // table
                std::uint8_t reftype = 0;
                if (!sc.readU8(reftype) || !sc.skipLimits()) {
                  return makeError(ErrorCode::ParseError, "Wasm: invalid import table");
                }
                break;
              }
              case 2: {  // memory
                if (!sc.skipLimits()) {
                  return makeError(ErrorCode::ParseError, "Wasm: invalid import memory");
                }
                break;
              }
              case 3: {  // global
                std::uint8_t valtype = 0;
                std::uint8_t mut = 0;
                if (!sc.readU8(valtype) || !sc.readU8(mut)) {
                  return makeError(ErrorCode::ParseError, "Wasm: invalid import global");
                }
                break;
              }
              case 4: {  // tag
                std::uint8_t attr = 0;
                std::uint32_t type_idx = 0;
                if (!sc.readU8(attr) || !sc.readUleb32(type_idx)) {
                  return makeError(ErrorCode::ParseError, "Wasm: invalid import tag");
                }
                break;
              }
              default:
                return makeError(ErrorCode::FormatError, "Wasm: unknown import kind");
            }
            ImportInfo imp;
            imp.library = std::move(mod_name);
            imp.name = std::move(field_name);
            image.imports.push_back(std::move(imp));
          }
          break;
        }
        case 7: {  // Export section
          std::uint32_t count = 0;
          if (!sc.readUleb32(count)) {
            return makeError(ErrorCode::ParseError, "Wasm: invalid export count");
          }
          for (std::uint32_t i = 0; i < count; ++i) {
            std::string exp_name;
            std::uint8_t kind = 0;
            std::uint32_t idx = 0;
            if (!sc.readName(exp_name, budget) || !sc.readU8(kind) || !sc.readUleb32(idx)) {
              return makeError(ErrorCode::Truncated, "Wasm: truncated export entry");
            }
            image.exports.push_back(exp_name);
            SymbolInfo sym;
            sym.name = std::move(exp_name);
            sym.vaddr = idx;
            sym.is_defined = true;
            sym.is_exported = true;
            sym.is_function = (kind == 0);
            image.symbols.push_back(std::move(sym));
          }
          break;
        }
        case 11: {  // Data section
          std::uint32_t count = 0;
          if (!sc.readUleb32(count)) {
            return makeError(ErrorCode::ParseError, "Wasm: invalid data segment count");
          }
          for (std::uint32_t i = 0; i < count; ++i) {
            std::uint32_t flags = 0;
            if (!sc.readUleb32(flags)) {
              return makeError(ErrorCode::Truncated, "Wasm: truncated data segment flags");
            }
            std::uint64_t offset_val = 0;
            bool is_active = false;
            if (flags == 0) {
              is_active = true;
              if (!sc.skipInitExpr(offset_val)) {
                return makeError(ErrorCode::ParseError, "Wasm: invalid data segment init expr");
              }
            } else if (flags == 1) {
              is_active = false;
            } else if (flags == 2) {
              is_active = true;
              std::uint32_t mem_idx = 0;
              if (!sc.readUleb32(mem_idx) || !sc.skipInitExpr(offset_val)) {
                return makeError(ErrorCode::ParseError, "Wasm: invalid data segment init expr");
              }
            } else {
              return makeError(ErrorCode::FormatError, "Wasm: unsupported data segment flags");
            }
            std::uint32_t data_len = 0;
            if (!sc.readUleb32(data_len) || data_len > sc.remaining()) {
              return makeError(ErrorCode::Truncated, "Wasm: data segment payload out of bounds");
            }
            SectionInfo si;
            si.name = "wasm.data." + std::to_string(i);
            si.segment = "data";
            si.file_offset = sc.pos();
            si.file_size = data_len;
            si.vaddr = offset_val;
            si.vaddr_size = data_len;
            si.flags = flags;
            si.is_alloc = is_active;
            si.is_writable = true;
            image.sections.push_back(std::move(si));
            (void)sc.skip(data_len);
          }
          break;
        }
        default:
          break;
      }

      if (!c.skip(section_size)) {
        return makeError(ErrorCode::Truncated, "Wasm: section skip overflow");
      }
    }

    return image;
  }

}  // namespace keepsync
