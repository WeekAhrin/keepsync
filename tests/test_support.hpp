// Shared, header-only helpers for the keepsync GoogleTest suite.
//
// Everything here is dependency-free (standard library only) and 100%
// cross-platform: temp files go through std::filesystem::temp_directory_path(),
// and every synthetic binary (ELF / Mach-O / PE / Wasm / DEX) is built byte by
// byte so the tests never depend on an installed toolchain.
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace keepsync::testing_support {

  namespace fs = std::filesystem;

  using Bytes = std::vector<std::uint8_t>;

  // ---------------------------------------------------------------------------
  // Byte builder (little / big endian)
  // ---------------------------------------------------------------------------
  class ByteBuf {
  public:
    explicit ByteBuf(bool big_endian = false) : big_endian_(big_endian) {}

    ByteBuf& put(std::uint64_t value, unsigned nbytes) {
      for (unsigned i = 0; i < nbytes; ++i) {
        const unsigned shift = big_endian_ ? (nbytes - 1 - i) * 8 : i * 8;
        data_.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFFu));
      }
      return *this;
    }
    ByteBuf& u8(std::uint64_t v) { return put(v, 1); }
    ByteBuf& u16(std::uint64_t v) { return put(v, 2); }
    ByteBuf& u32(std::uint64_t v) { return put(v, 4); }
    ByteBuf& u64(std::uint64_t v) { return put(v, 8); }
    // Word of the ELF class (4 or 8 bytes).
    ByteBuf& word(std::uint64_t v, bool is64) { return put(v, is64 ? 8u : 4u); }

    ByteBuf& bytes(std::span<const std::uint8_t> v) {
      data_.insert(data_.end(), v.begin(), v.end());
      return *this;
    }
    ByteBuf& str(std::string_view s) {
      for (const char c : s) {
        data_.push_back(static_cast<std::uint8_t>(c));
      }
      return *this;
    }
    ByteBuf& cstr(std::string_view s) {
      str(s);
      data_.push_back(0);
      return *this;
    }
    ByteBuf& fixedStr(std::string_view s, std::size_t width) {
      for (std::size_t i = 0; i < width; ++i) {
        data_.push_back(i < s.size() ? static_cast<std::uint8_t>(s[i]) : std::uint8_t{0});
      }
      return *this;
    }
    ByteBuf& uleb(std::uint64_t v) {
      do {
        std::uint8_t byte = static_cast<std::uint8_t>(v & 0x7Fu);
        v >>= 7;
        if (v != 0) {
          byte |= 0x80u;
        }
        data_.push_back(byte);
      } while (v != 0);
      return *this;
    }
    ByteBuf& zeros(std::size_t n) {
      data_.insert(data_.end(), n, std::uint8_t{0});
      return *this;
    }
    ByteBuf& alignTo(std::size_t alignment) {
      while (alignment != 0 && data_.size() % alignment != 0) {
        data_.push_back(0);
      }
      return *this;
    }
    ByteBuf& padTo(std::size_t size) {
      if (data_.size() < size) {
        data_.resize(size, 0);
      }
      return *this;
    }
    void patch(std::size_t offset, std::uint64_t value, unsigned nbytes) {
      for (unsigned i = 0; i < nbytes; ++i) {
        const unsigned shift = big_endian_ ? (nbytes - 1 - i) * 8 : i * 8;
        data_.at(offset + i) = static_cast<std::uint8_t>((value >> shift) & 0xFFu);
      }
    }

    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] const Bytes& data() const noexcept { return data_; }
    [[nodiscard]] Bytes take() { return std::move(data_); }

  private:
    bool big_endian_ = false;
    Bytes data_;
  };

  [[nodiscard]] inline Bytes toBytes(std::string_view s) {
    return Bytes(s.begin(), s.end());
  }

  [[nodiscard]] inline std::span<const std::uint8_t> span(const Bytes& b) {
    return {b.data(), b.size()};
  }

  // ---------------------------------------------------------------------------
  // Marker byte records
  // ---------------------------------------------------------------------------
  // "KSYN1\0" domain "\0" target "\0" symbol "\0" meta "\0"
  [[nodiscard]] inline std::string ksyn1(std::string_view domain,
                                         std::string_view target,
                                         std::string_view symbol,
                                         std::string_view meta = {}) {
    std::string out("KSYN1");
    out.push_back('\0');
    for (const std::string_view field : {domain, target, symbol, meta}) {
      out.append(field);
      out.push_back('\0');
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // Temp directory / file helpers (std::filesystem only)
  // ---------------------------------------------------------------------------
  class TempDir {
  public:
    TempDir() {
      static std::atomic<std::uint64_t> counter{0};
      std::random_device rd;
      const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
      std::ostringstream name;
      name << "keepsync_test_" << std::hex << stamp << '_' << rd() << '_' << counter.fetch_add(1);
      path_ = fs::temp_directory_path() / name.str();
      std::error_code ec;
      fs::create_directories(path_, ec);
    }
    ~TempDir() {
      std::error_code ec;
      fs::remove_all(path_, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    [[nodiscard]] const fs::path& path() const noexcept { return path_; }
    [[nodiscard]] fs::path operator/(std::string_view name) const {
      return path_ / std::string(name);
    }

  private:
    fs::path path_;
  };

  inline bool writeBytes(const fs::path& path, std::span<const std::uint8_t> data) {
    std::error_code ec;
    if (path.has_parent_path()) {
      fs::create_directories(path.parent_path(), ec);
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
      return false;
    }
    if (!data.empty()) {
      out.write(reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size()));
    }
    return static_cast<bool>(out);
  }

  inline bool writeText(const fs::path& path, std::string_view text) {
    return writeBytes(path, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
  }

  [[nodiscard]] inline std::string readText(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  }

  [[nodiscard]] inline Bytes readBytes(const fs::path& path) {
    const std::string text = readText(path);
    return Bytes(text.begin(), text.end());
  }

  [[nodiscard]] inline std::size_t countOccurrences(std::string_view haystack,
                                                    std::string_view needle) {
    if (needle.empty()) {
      return 0;
    }
    std::size_t count = 0;
    for (std::size_t pos = haystack.find(needle); pos != std::string_view::npos;
         pos = haystack.find(needle, pos + 1)) {
      ++count;
    }
    return count;
  }

  [[nodiscard]] inline bool contains(std::string_view haystack, std::string_view needle) {
    return haystack.find(needle) != std::string_view::npos;
  }

  // ---------------------------------------------------------------------------
  // Synthetic binaries
  // ---------------------------------------------------------------------------
  struct SyntheticBinary {
    Bytes bytes;
    std::uint64_t payload_offset = 0;  // file offset of the first payload byte
    std::uint64_t payload_vaddr = 0;   // virtual address of the first payload byte
    std::string payload_section;       // section name holding the payload
  };

  // ----- ELF -----------------------------------------------------------------
  struct ElfSpec {
    bool is64 = true;
    bool big_endian = false;
    std::uint16_t machine = 62;  // EM_X86_64
    bool with_symtab = true;
    bool with_rela = true;
    Bytes rodata;  // payload placed at the start of .rodata
  };

  inline constexpr std::uint64_t kElfTextAddr = 0x1000;
  inline constexpr std::uint64_t kElfRodataAddr = 0x2000;
  inline constexpr std::uint64_t kElfCallerOffset = 0x8;  // reloc site inside live_fn

  [[nodiscard]] inline SyntheticBinary buildElf(const ElfSpec& spec) {
    struct Sec {
      std::string name;
      std::uint32_t type = 0;
      std::uint64_t flags = 0;
      std::uint64_t addr = 0;
      Bytes data;
      std::uint32_t link = 0;
      std::uint32_t info = 0;
      std::uint64_t align = 1;
      std::uint64_t entsize = 0;
      std::uint64_t offset = 0;
    };
    const bool is64 = spec.is64;
    const bool be = spec.big_endian;

    Bytes text(64, 0x90);
    Bytes rodata = spec.rodata;
    if (rodata.empty()) {
      rodata.push_back(0);
    }

    std::vector<Sec> secs(1);  // index 0: SHT_NULL
    secs.push_back({.name = ".text",
                    .type = 1,
                    .flags = 0x6,
                    .addr = kElfTextAddr,
                    .data = text,
                    .align = 16});
    secs.push_back({.name = ".rodata",
                    .type = 1,
                    .flags = 0x2,
                    .addr = kElfRodataAddr,
                    .data = rodata,
                    .align = 16});

    constexpr std::uint32_t kTextIdx = 1;
    constexpr std::uint32_t kRodataIdx = 2;

    if (spec.with_symtab) {
      // .strtab
      ByteBuf strtab(be);
      strtab.u8(0);
      const auto add_name = [&](std::string_view n) {
        const auto off = static_cast<std::uint32_t>(strtab.size());
        strtab.cstr(n);
        return off;
      };
      const std::uint32_t marker_name = add_name("marker_obj");
      const std::uint32_t live_name = add_name("live_fn");
      const std::uint32_t ext_name = add_name("external_helper");

      ByteBuf symtab(be);
      const auto sym = [&](std::uint32_t name, std::uint8_t info, std::uint16_t shndx,
                           std::uint64_t value, std::uint64_t size) {
        if (is64) {
          symtab.u32(name).u8(info).u8(0).u16(shndx).u64(value).u64(size);
        } else {
          symtab.u32(name).u32(value).u32(size).u8(info).u8(0).u16(shndx);
        }
      };
      sym(0, 0, 0, 0, 0);                                                                  // null
      sym(marker_name, 0x01 /*LOCAL|OBJECT*/, kRodataIdx, kElfRodataAddr, rodata.size());  // 1
      sym(live_name, 0x12 /*GLOBAL|FUNC*/, kTextIdx, kElfTextAddr, 32);                    // 2
      sym(ext_name, 0x10 /*GLOBAL|NOTYPE*/, 0, 0, 0);  // 3 (undefined)

      const auto symtab_idx = static_cast<std::uint32_t>(secs.size());
      const auto strtab_idx = symtab_idx + 1;
      secs.push_back({.name = ".symtab",
                      .type = 2,
                      .data = symtab.take(),
                      .link = strtab_idx,
                      .info = 2 /*first non-local*/,
                      .align = 8,
                      .entsize = is64 ? 24u : 16u});
      secs.push_back({.name = ".strtab", .type = 3, .data = strtab.take()});

      if (spec.with_rela) {
        ByteBuf rela(be);
        const std::uint64_t r_offset = kElfTextAddr + kElfCallerOffset;
        const std::uint64_t sym_idx = 1;  // marker_obj
        const std::uint64_t type = 2;     // R_*_PC32
        if (is64) {
          rela.u64(r_offset).u64((sym_idx << 32) | type).u64(static_cast<std::uint64_t>(-4));
        } else {
          rela.u32(r_offset).u32((sym_idx << 8) | type).u32(static_cast<std::uint32_t>(-4));
        }
        secs.push_back({.name = ".rela.text",
                        .type = 4,
                        .flags = 0x40 /*INFO_LINK*/,
                        .data = rela.take(),
                        .link = symtab_idx,
                        .info = kTextIdx,
                        .align = 8,
                        .entsize = is64 ? 24u : 12u});
      }
    }

    // .shstrtab
    ByteBuf shstr(be);
    shstr.u8(0);
    std::vector<std::uint32_t> name_offsets(secs.size() + 1, 0);
    for (std::size_t i = 1; i < secs.size(); ++i) {
      name_offsets[i] = static_cast<std::uint32_t>(shstr.size());
      shstr.cstr(secs[i].name);
    }
    name_offsets[secs.size()] = static_cast<std::uint32_t>(shstr.size());
    shstr.cstr(".shstrtab");
    const auto shstrndx = static_cast<std::uint16_t>(secs.size());
    secs.push_back({.name = ".shstrtab", .type = 3, .data = shstr.take()});

    // Layout.
    const std::size_t ehsize = is64 ? 64 : 52;
    const std::size_t shentsize = is64 ? 64 : 40;
    ByteBuf out(be);
    out.zeros(ehsize);
    SyntheticBinary result;
    for (std::size_t i = 1; i < secs.size(); ++i) {
      out.alignTo(static_cast<std::size_t>(std::max<std::uint64_t>(secs[i].align, 1)));
      secs[i].offset = out.size();
      out.bytes(secs[i].data);
      if (secs[i].name == ".rodata") {
        result.payload_offset = secs[i].offset;
        result.payload_vaddr = secs[i].addr;
        result.payload_section = ".rodata";
      }
    }
    out.alignTo(8);
    const std::uint64_t shoff = out.size();
    for (std::size_t i = 0; i < secs.size(); ++i) {
      const Sec& s = secs[i];
      out.u32(i == 0 ? 0 : name_offsets[i])
          .u32(s.type)
          .word(s.flags, is64)
          .word(s.addr, is64)
          .word(s.offset, is64)
          .word(s.data.size(), is64)
          .u32(s.link)
          .u32(s.info)
          .word(s.align, is64)
          .word(s.entsize, is64);
    }

    // ELF header.
    ByteBuf hdr(be);
    hdr.u8(0x7F).u8('E').u8('L').u8('F').u8(is64 ? 2 : 1).u8(be ? 2 : 1).u8(1).u8(0).zeros(8);
    hdr.u16(2 /*ET_EXEC*/)
        .u16(spec.machine)
        .u32(1)
        .word(kElfTextAddr, is64)
        .word(0, is64)
        .word(shoff, is64)
        .u32(0)
        .u16(ehsize)
        .u16(is64 ? 56 : 32)
        .u16(0)
        .u16(shentsize)
        .u16(secs.size())
        .u16(shstrndx);
    Bytes final_bytes = out.take();
    std::copy(hdr.data().begin(), hdr.data().end(), final_bytes.begin());
    result.bytes = std::move(final_bytes);
    return result;
  }

  [[nodiscard]] inline SyntheticBinary buildElf64WithPayload(std::string_view payload) {
    ElfSpec spec;
    spec.rodata = toBytes(payload);
    return buildElf(spec);
  }

  // ----- Mach-O --------------------------------------------------------------
  struct MachOSpec {
    std::uint32_t cputype = 0x0100000C;  // CPU_TYPE_ARM64
    Bytes const_payload;                 // placed in __TEXT,__const
    Bytes keepsync_payload;              // placed in __DATA,__keepsync
    bool with_symtab = true;
  };

  [[nodiscard]] inline SyntheticBinary buildMachO64(const MachOSpec& spec) {
    Bytes text_code(32, 0x1F);
    Bytes const_bytes = spec.const_payload.empty() ? Bytes{0} : spec.const_payload;
    Bytes keep_bytes = spec.keepsync_payload.empty() ? Bytes{0} : spec.keepsync_payload;

    constexpr std::size_t kSeg = 72;
    constexpr std::size_t kSect = 80;
    const std::size_t sizeofcmds =
        (kSeg + 2 * kSect) + (kSeg + kSect) + (spec.with_symtab ? 24 : 0);
    const std::size_t ncmds = 2 + (spec.with_symtab ? 1 : 0);

    // Data region begins at 0x1000 (page aligned).
    const std::size_t text_off = 0x1000;
    const std::size_t const_off = text_off + 0x40;
    const std::size_t keep_off = 0x2000;
    const std::size_t symoff = 0x3000;
    const std::size_t stroff = symoff + 2 * 16;
    const std::string strtab_bytes =
        std::string(1, '\0') + "_main" + std::string(1, '\0') + "_ks_marker" + std::string(1, '\0');

    ByteBuf b(false);
    b.u32(0xFEEDFACF)
        .u32(spec.cputype)
        .u32(0)
        .u32(2 /*MH_EXECUTE*/)
        .u32(ncmds)
        .u32(sizeofcmds)
        .u32(0)
        .u32(0);
    // __TEXT segment with __text + __const
    b.u32(0x19)
        .u32(kSeg + 2 * kSect)
        .fixedStr("__TEXT", 16)
        .u64(0x100000000ULL)
        .u64(0x1000)
        .u64(text_off)
        .u64(0x1000)
        .u32(5)
        .u32(5)
        .u32(2)
        .u32(0);
    b.fixedStr("__text", 16)
        .fixedStr("__TEXT", 16)
        .u64(0x100001000ULL)
        .u64(text_code.size())
        .u32(text_off)
        .u32(4)
        .u32(0)
        .u32(0)
        .u32(0x80000400)
        .u32(0)
        .u32(0)
        .u32(0);
    b.fixedStr("__const", 16)
        .fixedStr("__TEXT", 16)
        .u64(0x100001040ULL)
        .u64(const_bytes.size())
        .u32(const_off)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0);
    // __DATA segment with __keepsync
    b.u32(0x19)
        .u32(kSeg + kSect)
        .fixedStr("__DATA", 16)
        .u64(0x100002000ULL)
        .u64(0x1000)
        .u64(keep_off)
        .u64(0x1000)
        .u32(3)
        .u32(3)
        .u32(1)
        .u32(0);
    b.fixedStr("__keepsync", 16)
        .fixedStr("__DATA", 16)
        .u64(0x100002000ULL)
        .u64(keep_bytes.size())
        .u32(keep_off)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(0);
    if (spec.with_symtab) {
      b.u32(0x2).u32(24).u32(symoff).u32(2).u32(stroff).u32(strtab_bytes.size());
    }
    b.padTo(text_off);
    b.bytes(text_code);
    b.padTo(const_off);
    b.bytes(const_bytes);
    b.padTo(keep_off);
    b.bytes(keep_bytes);
    if (spec.with_symtab) {
      b.padTo(symoff);
      // nlist_64: n_strx, n_type(N_SECT|N_EXT=0x0F), n_sect, n_desc, n_value
      b.u32(1).u8(0x0F).u8(1).u16(0).u64(0x100001000ULL);
      b.u32(7).u8(0x0F).u8(2).u16(0).u64(0x100001040ULL);
      b.str(strtab_bytes);
    }
    SyntheticBinary r;
    r.bytes = b.take();
    r.payload_offset = const_off;
    r.payload_vaddr = 0x100001040ULL;
    r.payload_section = "__const";
    return r;
  }

  // Wraps slices into a Fat/Universal container (big-endian fat header).
  [[nodiscard]] inline Bytes buildMachOFat(
      const std::vector<std::pair<std::uint32_t, Bytes>>& slices) {
    ByteBuf b(true);
    b.u32(0xCAFEBABE).u32(slices.size());
    std::size_t offset = 0x1000;
    std::vector<std::size_t> offsets;
    for (const auto& [cpu, data] : slices) {
      offsets.push_back(offset);
      b.u32(cpu).u32(0).u32(offset).u32(data.size()).u32(12);
      offset += (data.size() + 0xFFF) & ~static_cast<std::size_t>(0xFFF);
    }
    for (std::size_t i = 0; i < slices.size(); ++i) {
      b.padTo(offsets[i]);
      b.bytes(slices[i].second);
    }
    return b.take();
  }

  // ----- PE ------------------------------------------------------------------
  inline constexpr std::uint32_t kPeTextRva = 0x1000;
  inline constexpr std::uint32_t kPeRdataRva = 0x2000;
  inline constexpr std::uint32_t kPeTextRaw = 0x400;
  inline constexpr std::uint32_t kPeRdataRaw = 0x600;
  inline constexpr std::uint32_t kPeRdataSize = 0x400;

  [[nodiscard]] inline SyntheticBinary buildPe(bool pe32plus, const Bytes& payload) {
    const std::size_t opt_size = pe32plus ? 240 : 224;
    const std::size_t thunk = pe32plus ? 8 : 4;
    ByteBuf b(false);
    // DOS header
    b.u8('M').u8('Z').padTo(0x3C);
    b.u32(0x80);
    b.padTo(0x80);
    b.u8('P').u8('E').u8(0).u8(0);
    // COFF file header
    b.u16(pe32plus ? 0x8664 : 0x014C)
        .u16(2)
        .u32(0)
        .u32(0)
        .u32(0)
        .u16(opt_size)
        .u16(pe32plus ? 0x2022 : 0x2102);
    // Optional header
    const std::size_t opt_start = b.size();
    b.u16(pe32plus ? 0x20B : 0x10B)
        .u8(14)
        .u8(0)
        .u32(0x200)
        .u32(kPeRdataSize)
        .u32(0)
        .u32(kPeTextRva)
        .u32(kPeTextRva);
    if (pe32plus) {
      b.u64(0x140000000ULL);
    } else {
      b.u32(kPeRdataRva).u32(0x400000);
    }
    b.u32(0x1000)
        .u32(0x200)
        .u16(6)
        .u16(0)
        .u16(0)
        .u16(0)
        .u16(6)
        .u16(0)
        .u32(0)
        .u32(0x3000)
        .u32(0x400)
        .u32(0)
        .u16(3)
        .u16(0x8160);
    if (pe32plus) {
      b.u64(0x100000).u64(0x1000).u64(0x100000).u64(0x1000);
    } else {
      b.u32(0x100000).u32(0x1000).u32(0x100000).u32(0x1000);
    }
    b.u32(0).u32(16);
    // Data directories: [0] export, [1] import
    const std::uint32_t export_rva = kPeRdataRva + 0x100;
    const std::uint32_t import_rva = kPeRdataRva + 0x200;
    b.u32(export_rva).u32(0x60);
    b.u32(import_rva).u32(0x28);
    b.zeros(14 * 8);
    b.padTo(opt_start + opt_size);
    // Section headers
    b.fixedStr(".text", 8)
        .u32(0x200)
        .u32(kPeTextRva)
        .u32(0x200)
        .u32(kPeTextRaw)
        .u32(0)
        .u32(0)
        .u16(0)
        .u16(0)
        .u32(0x60000020);
    b.fixedStr(".rdata", 8)
        .u32(kPeRdataSize)
        .u32(kPeRdataRva)
        .u32(kPeRdataSize)
        .u32(kPeRdataRaw)
        .u32(0)
        .u32(0)
        .u16(0)
        .u16(0)
        .u32(0x40000040);
    b.padTo(kPeTextRaw);
    b.bytes(Bytes(0x200, 0xCC));

    // .rdata blob
    ByteBuf rd(false);
    rd.bytes(payload.size() <= 0x100 ? payload : Bytes(payload.begin(), payload.begin() + 0x100));
    rd.padTo(0x100);
    // Export directory @ +0x100
    rd.u32(0)
        .u32(0)
        .u16(0)
        .u16(0)
        .u32(kPeRdataRva + 0x130)
        .u32(1)
        .u32(1)
        .u32(1)
        .u32(kPeRdataRva + 0x150)
        .u32(kPeRdataRva + 0x154)
        .u32(kPeRdataRva + 0x158);
    rd.padTo(0x130);
    rd.cstr("keepsync_test.dll");
    rd.padTo(0x150);
    rd.u32(kPeTextRva);           // AddressOfFunctions[0]
    rd.u32(kPeRdataRva + 0x160);  // AddressOfNames[0]
    rd.u16(0);                    // AddressOfNameOrdinals[0]
    rd.padTo(0x160);
    rd.cstr("KeepSyncExported");
    // Import directory @ +0x200
    rd.padTo(0x200);
    rd.u32(kPeRdataRva + 0x228).u32(0).u32(0).u32(kPeRdataRva + 0x260).u32(kPeRdataRva + 0x238);
    rd.zeros(20);
    rd.padTo(0x228);
    rd.put(kPeRdataRva + 0x250, static_cast<unsigned>(thunk)).put(0, static_cast<unsigned>(thunk));
    rd.padTo(0x238);
    rd.put(kPeRdataRva + 0x250, static_cast<unsigned>(thunk)).put(0, static_cast<unsigned>(thunk));
    rd.padTo(0x250);
    rd.u16(0).cstr("LoadLibraryA");
    rd.padTo(0x260);
    rd.cstr("KERNEL32.dll");
    rd.padTo(kPeRdataSize);

    b.padTo(kPeRdataRaw);
    b.bytes(rd.data());
    SyntheticBinary r;
    r.bytes = b.take();
    r.payload_offset = kPeRdataRaw;
    r.payload_vaddr = kPeRdataRva;
    r.payload_section = ".rdata";
    return r;
  }

  // ----- WebAssembly ---------------------------------------------------------
  [[nodiscard]] inline Bytes wasmSection(std::uint8_t id, const Bytes& body) {
    ByteBuf b;
    b.u8(id).uleb(body.size()).bytes(body);
    return b.take();
  }

  [[nodiscard]] inline Bytes wasmName(std::string_view s) {
    ByteBuf b;
    b.uleb(s.size()).str(s);
    return b.take();
  }

  struct WasmSpec {
    Bytes data_payload;  // active data segment @ 1024
    bool with_name_section = true;
    bool with_import = true;
    bool with_export = true;
  };

  [[nodiscard]] inline SyntheticBinary buildWasm(const WasmSpec& spec) {
    ByteBuf mod;
    mod.u8(0).u8('a').u8('s').u8('m').u32(1);
    // Type section: one () -> () type
    mod.bytes(wasmSection(1, Bytes{0x01, 0x60, 0x00, 0x00}));
    if (spec.with_import) {
      ByteBuf imp;
      imp.uleb(1).bytes(wasmName("env")).bytes(wasmName("imp_fn")).u8(0).uleb(0);
      mod.bytes(wasmSection(2, imp.data()));
    }
    // Function section: one defined function of type 0
    mod.bytes(wasmSection(3, Bytes{0x01, 0x00}));
    // Memory section: min 1 page
    mod.bytes(wasmSection(5, Bytes{0x01, 0x00, 0x01}));
    if (spec.with_export) {
      ByteBuf exp;
      exp.uleb(2)
          .bytes(wasmName("run"))
          .u8(0)
          .uleb(spec.with_import ? 1 : 0)
          .bytes(wasmName("memory"))
          .u8(2)
          .uleb(0);
      mod.bytes(wasmSection(7, exp.data()));
    }
    // Code section: one empty body
    mod.bytes(wasmSection(10, Bytes{0x01, 0x02, 0x00, 0x0B}));
    // Data section (id 11): one active segment @ i32.const 1024
    ByteBuf seg;
    seg.uleb(1).u8(0x00).u8(0x41);
    // i32.const 1024 as signed LEB128 = 0x80 0x08
    seg.u8(0x80).u8(0x08).u8(0x0B);
    seg.uleb(spec.data_payload.size()).bytes(spec.data_payload);
    const Bytes seg_bytes = seg.data();
    // Payload offset: section header (id + size LEB) + segment prefix (count, flags, op, 2 leb,
    // end, len LEB)
    const std::size_t data_section_start = mod.size();
    mod.bytes(wasmSection(11, seg_bytes));
    SyntheticBinary r;
    {
      ByteBuf len_probe;
      len_probe.uleb(seg_bytes.size());
      const std::size_t hdr = 1 + len_probe.size();
      ByteBuf plen;
      plen.uleb(spec.data_payload.size());
      r.payload_offset = data_section_start + hdr + 1 + 1 + 1 + 2 + 1 + plen.size();
    }
    r.payload_vaddr = 1024;
    r.payload_section = "wasm.data.0";
    if (spec.with_name_section) {
      ByteBuf funcs;
      funcs.uleb(2).uleb(0).bytes(wasmName("imp_fn")).uleb(1).bytes(wasmName("run"));
      ByteBuf custom;
      custom.bytes(wasmName("name")).u8(1).uleb(funcs.size()).bytes(funcs.data());
      mod.bytes(wasmSection(0, custom.data()));
    }
    r.bytes = mod.take();
    return r;
  }

  // ----- DEX -----------------------------------------------------------------
  struct DexMethodSpec {
    std::string name;
    std::string ret = "V";            // JVM type descriptor
    std::vector<std::string> params;  // JVM type descriptors
    std::uint32_t access = 0x0001;    // ACC_PUBLIC
  };

  struct DexClassSpec {
    std::string descriptor;  // e.g. Lcom/example/Foo;
    std::string super = "Ljava/lang/Object;";
    std::uint32_t access = 0x0001;
    std::vector<DexMethodSpec> methods;
  };

  inline constexpr std::uint32_t kAccStatic = 0x0008;
  inline constexpr std::uint32_t kAccNative = 0x0100;

  [[nodiscard]] inline std::uint32_t adler32(std::span<const std::uint8_t> data) {
    std::uint32_t a = 1;
    std::uint32_t b = 0;
    for (const std::uint8_t byte : data) {
      a = (a + byte) % 65521u;
      b = (b + a) % 65521u;
    }
    return (b << 16) | a;
  }

  [[nodiscard]] inline Bytes buildDex(const std::vector<DexClassSpec>& classes,
                                      std::string_view version = "035") {
    // 1. Collect strings.
    std::set<std::string> string_set;
    const auto shorty_of = [](const DexMethodSpec& m) {
      std::string s;
      const auto code = [](const std::string& t) {
        return (t[0] == 'L' || t[0] == '[') ? 'L' : t[0];
      };
      s.push_back(code(m.ret));
      for (const auto& p : m.params) {
        s.push_back(code(p));
      }
      return s;
    };
    for (const auto& c : classes) {
      string_set.insert(c.descriptor);
      string_set.insert(c.super);
      for (const auto& m : c.methods) {
        string_set.insert(m.name);
        string_set.insert(m.ret);
        for (const auto& p : m.params) {
          string_set.insert(p);
        }
        string_set.insert(shorty_of(m));
      }
    }
    const std::vector<std::string> strings(string_set.begin(), string_set.end());
    std::map<std::string, std::uint32_t> string_idx;
    for (std::uint32_t i = 0; i < strings.size(); ++i) {
      string_idx[strings[i]] = i;
    }

    // 2. Types: every string that is used as a type descriptor.
    std::set<std::string> type_set;
    for (const auto& c : classes) {
      type_set.insert(c.descriptor);
      type_set.insert(c.super);
      for (const auto& m : c.methods) {
        type_set.insert(m.ret);
        type_set.insert(m.params.begin(), m.params.end());
      }
    }
    std::vector<std::string> types(type_set.begin(), type_set.end());
    std::sort(types.begin(), types.end(), [&](const std::string& l, const std::string& r) {
      return string_idx[l] < string_idx[r];
    });
    std::map<std::string, std::uint32_t> type_idx;
    for (std::uint32_t i = 0; i < types.size(); ++i) {
      type_idx[types[i]] = i;
    }

    // 3. Protos (unique by shorty+ret+params).
    struct Proto {
      std::string shorty;
      std::string ret;
      std::vector<std::string> params;
      std::uint32_t params_off = 0;
    };
    std::vector<Proto> protos;
    const auto proto_key = [](const Proto& p) {
      std::string k = p.ret;
      for (const auto& x : p.params) {
        k += "|" + x;
      }
      return k;
    };
    std::map<std::string, std::size_t> proto_seen;
    for (const auto& c : classes) {
      for (const auto& m : c.methods) {
        Proto p{shorty_of(m), m.ret, m.params, 0};
        if (proto_seen.emplace(proto_key(p), 0).second) {
          protos.push_back(std::move(p));
        }
      }
    }
    std::sort(protos.begin(), protos.end(), [&](const Proto& l, const Proto& r) {
      if (l.ret != r.ret) {
        return type_idx[l.ret] < type_idx[r.ret];
      }
      return l.params < r.params;
    });
    std::map<std::string, std::uint32_t> proto_idx;
    for (std::uint32_t i = 0; i < protos.size(); ++i) {
      proto_idx[proto_key(protos[i])] = i;
    }

    // 4. Method ids (sorted by class, name, proto).
    struct MethodId {
      std::uint32_t cls;
      std::uint32_t name;
      std::uint32_t proto;
      std::size_t class_pos;
      std::size_t method_pos;
    };
    std::vector<MethodId> method_ids;
    for (std::size_t ci = 0; ci < classes.size(); ++ci) {
      for (std::size_t mi = 0; mi < classes[ci].methods.size(); ++mi) {
        const auto& m = classes[ci].methods[mi];
        Proto p{shorty_of(m), m.ret, m.params, 0};
        method_ids.push_back({type_idx[classes[ci].descriptor], string_idx[m.name],
                              proto_idx[proto_key(p)], ci, mi});
      }
    }
    std::sort(method_ids.begin(), method_ids.end(), [](const MethodId& l, const MethodId& r) {
      return std::tie(l.cls, l.name, l.proto) < std::tie(r.cls, r.name, r.proto);
    });

    // Layout.
    constexpr std::size_t kHeaderSize = 0x70;
    const std::size_t string_ids_off = kHeaderSize;
    const std::size_t type_ids_off = string_ids_off + strings.size() * 4;
    const std::size_t proto_ids_off = type_ids_off + types.size() * 4;
    const std::size_t method_ids_off = proto_ids_off + protos.size() * 12;
    const std::size_t class_defs_off = method_ids_off + method_ids.size() * 8;
    const std::size_t data_off = class_defs_off + classes.size() * 32;

    ByteBuf data;  // data section (offsets relative to file start = data_off + data.size())
    std::vector<std::uint32_t> string_offs;
    for (const auto& s : strings) {
      string_offs.push_back(static_cast<std::uint32_t>(data_off + data.size()));
      data.uleb(s.size()).str(s).u8(0);  // ASCII: utf16 length == byte length
    }
    data.alignTo(4);
    for (auto& p : protos) {
      if (!p.params.empty()) {
        p.params_off = static_cast<std::uint32_t>(data_off + data.size());
        data.u32(p.params.size());
        for (const auto& t : p.params) {
          data.u16(type_idx[t]);
        }
        data.alignTo(4);
      }
    }
    std::vector<std::uint32_t> class_data_offs(classes.size(), 0);
    for (std::size_t ci = 0; ci < classes.size(); ++ci) {
      if (classes[ci].methods.empty()) {
        continue;
      }
      std::vector<std::pair<std::uint32_t, const DexMethodSpec*>> direct;
      std::vector<std::pair<std::uint32_t, const DexMethodSpec*>> virt;
      for (std::uint32_t mid = 0; mid < method_ids.size(); ++mid) {
        if (method_ids[mid].class_pos != ci) {
          continue;
        }
        const auto* m = &classes[ci].methods[method_ids[mid].method_pos];
        const bool is_direct =
            (m->access & kAccStatic) != 0 || m->name == "<init>" || (m->access & 0x0002) != 0;
        (is_direct ? direct : virt).emplace_back(mid, m);
      }
      class_data_offs[ci] = static_cast<std::uint32_t>(data_off + data.size());
      data.uleb(0).uleb(0).uleb(direct.size()).uleb(virt.size());
      for (const auto* group : {&direct, &virt}) {
        std::uint32_t prev = 0;
        for (const auto& [mid, m] : *group) {
          data.uleb(mid - prev).uleb(m->access);
          // native/abstract methods have no code item; others would need one, but the tests only
          // exercise structure, so code_off stays 0 for every method.
          data.uleb(0);
          prev = mid;
        }
      }
    }
    data.alignTo(4);

    ByteBuf f(false);
    f.zeros(kHeaderSize);
    for (const auto off : string_offs) {
      f.u32(off);
    }
    for (const auto& t : types) {
      f.u32(string_idx[t]);
    }
    for (const auto& p : protos) {
      f.u32(string_idx[p.shorty]).u32(type_idx[p.ret]).u32(p.params_off);
    }
    for (const auto& m : method_ids) {
      f.u16(m.cls).u16(m.proto).u32(m.name);
    }
    for (std::size_t ci = 0; ci < classes.size(); ++ci) {
      f.u32(type_idx[classes[ci].descriptor])
          .u32(classes[ci].access)
          .u32(type_idx[classes[ci].super])
          .u32(0)
          .u32(0xFFFFFFFFu)
          .u32(0)
          .u32(class_data_offs[ci])
          .u32(0);
    }
    f.bytes(data.data());
    const std::size_t file_size = f.size();

    // Header.
    f.patch(0, 'd', 1);
    f.patch(1, 'e', 1);
    f.patch(2, 'x', 1);
    f.patch(3, '\n', 1);
    for (std::size_t i = 0; i < 3 && i < version.size(); ++i) {
      f.patch(4 + i, static_cast<std::uint8_t>(version[i]), 1);
    }
    f.patch(7, 0, 1);
    f.patch(32, file_size, 4);
    f.patch(36, kHeaderSize, 4);
    f.patch(40, 0x12345678, 4);
    // link_size/off (44,48) = 0, map_off (52) = 0
    f.patch(56, strings.size(), 4);
    f.patch(60, strings.empty() ? 0 : string_ids_off, 4);
    f.patch(64, types.size(), 4);
    f.patch(68, types.empty() ? 0 : type_ids_off, 4);
    f.patch(72, protos.size(), 4);
    f.patch(76, protos.empty() ? 0 : proto_ids_off, 4);
    f.patch(80, 0, 4);  // field_ids_size
    f.patch(84, 0, 4);
    f.patch(88, method_ids.size(), 4);
    f.patch(92, method_ids.empty() ? 0 : method_ids_off, 4);
    f.patch(96, classes.size(), 4);
    f.patch(100, classes.empty() ? 0 : class_defs_off, 4);
    f.patch(104, file_size - data_off, 4);
    f.patch(108, data_off, 4);
    Bytes out = f.take();
    const std::uint32_t checksum = adler32(std::span<const std::uint8_t>(out).subspan(12));
    for (unsigned i = 0; i < 4; ++i) {
      out[8 + i] = static_cast<std::uint8_t>((checksum >> (8 * i)) & 0xFFu);
    }
    return out;
  }

  // Convenience: the "com/example/app/MainActivity" JNI class used throughout the tests.
  [[nodiscard]] inline DexClassSpec exampleActivityClass() {
    DexClassSpec c;
    c.descriptor = "Lcom/example/app/MainActivity;";
    c.super = "Landroid/app/Activity;";
    c.methods.push_back({.name = "nativeInit",
                         .ret = "Z",
                         .params = {"I", "Ljava/lang/String;", "[Ljava/lang/String;", "Z"},
                         .access = 0x0001 | kAccNative});
    c.methods.push_back({.name = "nativeRender",
                         .ret = "V",
                         .params = {"I", "F"},
                         .access = 0x0001 | kAccStatic | kAccNative});
    c.methods.push_back(
        {.name = "onCreate", .ret = "V", .params = {"Landroid/os/Bundle;"}, .access = 0x0001});
    return c;
  }

}  // namespace keepsync::testing_support
