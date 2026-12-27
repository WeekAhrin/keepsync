#include "keepsync/formats/format_detector.hpp"

#include <cstddef>
#include <cstdint>

#include "keepsync/formats/elf_parser.hpp"
#include "keepsync/formats/macho_parser.hpp"
#include "keepsync/formats/pe_parser.hpp"
#include "keepsync/formats/wasm_parser.hpp"

namespace keepsync {
  namespace {

    std::uint32_t readU32BE(std::span<const std::uint8_t> d, std::size_t off) noexcept {
      return (static_cast<std::uint32_t>(d[off]) << 24) |
             (static_cast<std::uint32_t>(d[off + 1]) << 16) |
             (static_cast<std::uint32_t>(d[off + 2]) << 8) | static_cast<std::uint32_t>(d[off + 3]);
    }

    std::uint32_t readU32LE(std::span<const std::uint8_t> d, std::size_t off) noexcept {
      return static_cast<std::uint32_t>(d[off]) | (static_cast<std::uint32_t>(d[off + 1]) << 8) |
             (static_cast<std::uint32_t>(d[off + 2]) << 16) |
             (static_cast<std::uint32_t>(d[off + 3]) << 24);
    }

    std::uint16_t readU16LE(std::span<const std::uint8_t> d, std::size_t off) noexcept {
      return static_cast<std::uint16_t>(d[off] | (static_cast<std::uint16_t>(d[off + 1]) << 8));
    }

  }  // namespace

  BinaryFormat detectFormat(std::span<const std::uint8_t> data) noexcept {
    if (data.size() < 4) {
      return BinaryFormat::Unknown;
    }

    // ELF: \x7fELF + EI_CLASS
    if (data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
      if (data.size() >= 6) {
        if (data[4] == 1) {
          return BinaryFormat::Elf32;
        }
        if (data[4] == 2) {
          return BinaryFormat::Elf64;
        }
      }
      return BinaryFormat::Unknown;
    }

    // WebAssembly: \0asm + version 1
    if (data.size() >= 8 && data[0] == 0x00 && data[1] == 'a' && data[2] == 's' && data[3] == 'm' &&
        readU32LE(data, 4) == 1) {
      return BinaryFormat::Wasm;
    }

    // DEX: dex\n035\0 .. dex\n041\0
    if (data.size() >= 8 && data[0] == 'd' && data[1] == 'e' && data[2] == 'x' && data[3] == '\n' &&
        data[4] == '0' && data[7] == '\0' && data[5] >= '0' && data[5] <= '9' && data[6] >= '0' &&
        data[6] <= '9') {
      const unsigned ver = static_cast<unsigned>((data[5] - '0') * 10 + (data[6] - '0'));
      if (ver >= 35 && ver <= 41) {
        return BinaryFormat::Dex;
      }
    }

    const std::uint32_t be = readU32BE(data, 0);

    // Thin Mach-O 64-bit (LE/BE)
    if (be == 0xcffaedfeu || be == 0xfeedfacfu) {
      return BinaryFormat::MachO64;
    }

    // Fat/Universal Mach-O (32/64, BE/LE) — guard nfat_arch against Java .class files.
    if (data.size() >= 8 &&
        (be == 0xcafebabeu || be == 0xcafebabfu || be == 0xbebafecau || be == 0xbfbafecau)) {
      const bool little = (be == 0xbebafecau || be == 0xbfbafecau);
      const std::uint32_t nfat = little ? readU32LE(data, 4) : readU32BE(data, 4);
      if (nfat >= 1 && nfat <= 64) {
        return BinaryFormat::MachOFat;
      }
    }

    // PE32 / PE32+: MZ -> e_lfanew -> PE\0\0 -> COFF(20) -> OptionalHeader magic
    if (data.size() >= 64 && data[0] == 'M' && data[1] == 'Z') {
      const std::uint32_t lfanew = readU32LE(data, 60);
      if (lfanew <= data.size() && data.size() - lfanew >= 26) {
        if (data[lfanew] == 'P' && data[lfanew + 1] == 'E' && data[lfanew + 2] == 0 &&
            data[lfanew + 3] == 0) {
          const std::uint16_t opt_magic = readU16LE(data, static_cast<std::size_t>(lfanew) + 24);
          if (opt_magic == 0x010bu) {
            return BinaryFormat::Pe32;
          }
          if (opt_magic == 0x020bu) {
            return BinaryFormat::Pe32Plus;
          }
        }
      }
    }

    return BinaryFormat::Unknown;
  }

  std::string_view formatName(BinaryFormat fmt) noexcept {
    return binaryFormatName(fmt);
  }

  Result<BinaryImage> parseBinary(std::span<const std::uint8_t> data, std::string_view path) {
    const BinaryFormat fmt = detectFormat(data);
    switch (fmt) {
      case BinaryFormat::Elf32:
      case BinaryFormat::Elf64:
        return parseElf(data, path);
      case BinaryFormat::MachO64:
      case BinaryFormat::MachOFat:
        return parseMachO(data, path);
      case BinaryFormat::Pe32:
      case BinaryFormat::Pe32Plus:
        return parsePe(data, path);
      case BinaryFormat::Wasm:
        return parseWasm(data, path);
      case BinaryFormat::Dex:
        return makeError(ErrorCode::UnsupportedFormat, "DEX files must be parsed with parseDex()");
      case BinaryFormat::Unknown:
        return makeError(ErrorCode::UnsupportedFormat, "Unrecognized binary format");
    }
    return makeError(ErrorCode::UnsupportedFormat, "Unrecognized binary format");
  }

}  // namespace keepsync
