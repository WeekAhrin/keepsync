// Binary format parser tests (ELF32/64, Mach-O 64 & Fat, PE32/PE32+, Wasm)
// plus 30+ truncated, corrupt, and integer-overflow fuzz buffers asserting
// clean Error returns with zero UB/crash.
#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/formats/elf_parser.hpp"
#include "keepsync/formats/format_detector.hpp"
#include "keepsync/formats/macho_parser.hpp"
#include "keepsync/formats/pe_parser.hpp"
#include "keepsync/formats/wasm_parser.hpp"
#include "test_support.hpp"

namespace {

  using namespace keepsync::testing_support;

  bool hasSymbol(const keepsync::BinaryImage& img, std::string_view name) {
    for (const auto& s : img.symbols) {
      if (s.name == name) {
        return true;
      }
    }
    return false;
  }

  bool hasExport(const keepsync::BinaryImage& img, std::string_view name) {
    for (const auto& e : img.exports) {
      if (e == name) {
        return true;
      }
    }
    return false;
  }

  bool hasImport(const keepsync::BinaryImage& img,
                 std::string_view name,
                 std::string_view lib = {}) {
    for (const auto& imp : img.imports) {
      if (imp.name == name && (lib.empty() || imp.library == lib)) {
        return true;
      }
    }
    return false;
  }

  TEST(FormatDetector, ClassifiesAllSupportedFormatsAndUnknown) {
    const std::string payload = ksyn1("jni", "a/B", "m");
    const auto elf64 = buildElf64WithPayload(payload);
    EXPECT_EQ(keepsync::detectFormat(span(elf64.bytes)), keepsync::BinaryFormat::Elf64);

    ElfSpec e32;
    e32.is64 = false;
    e32.machine = 3;
    e32.rodata = toBytes(payload);
    const auto elf32 = buildElf(e32);
    EXPECT_EQ(keepsync::detectFormat(span(elf32.bytes)), keepsync::BinaryFormat::Elf32);

    const auto macho = buildMachO64({});
    EXPECT_EQ(keepsync::detectFormat(span(macho.bytes)), keepsync::BinaryFormat::MachO64);

    const auto fat = buildMachOFat({{0x0100000C, macho.bytes}});
    EXPECT_EQ(keepsync::detectFormat(span(fat)), keepsync::BinaryFormat::MachOFat);

    const auto pe64 = buildPe(true, toBytes(payload));
    EXPECT_EQ(keepsync::detectFormat(span(pe64.bytes)), keepsync::BinaryFormat::Pe32Plus);

    const auto pe32 = buildPe(false, toBytes(payload));
    EXPECT_EQ(keepsync::detectFormat(span(pe32.bytes)), keepsync::BinaryFormat::Pe32);

    const auto wasm = buildWasm({.data_payload = toBytes(payload)});
    EXPECT_EQ(keepsync::detectFormat(span(wasm.bytes)), keepsync::BinaryFormat::Wasm);

    const auto dex = buildDex({exampleActivityClass()}, "035");
    EXPECT_EQ(keepsync::detectFormat(span(dex)), keepsync::BinaryFormat::Dex);
    EXPECT_FALSE(keepsync::parseBinary(span(dex)).has_value());

    EXPECT_EQ(keepsync::detectFormat(span(toBytes("hello world"))),
              keepsync::BinaryFormat::Unknown);
    EXPECT_EQ(keepsync::detectFormat(std::span<const std::uint8_t>{}),
              keepsync::BinaryFormat::Unknown);
    EXPECT_FALSE(keepsync::parseBinary(span(toBytes("hello world"))).has_value());
  }

  TEST(ElfParser, ParsesElf64WithSymtabAndRelaText) {
    const std::string payload = ksyn1("shader", "fs_sdf_shapes", "ANIM_BANDS");
    const auto elf = buildElf64WithPayload(payload);

    std::vector<keepsync::ElfRelocationRef> refs;
    auto img = keepsync::parseElf(span(elf.bytes), "test.elf", &refs);
    ASSERT_TRUE(img.has_value()) << img.error().message;
    EXPECT_EQ(img->format, keepsync::BinaryFormat::Elf64);
    EXPECT_TRUE(img->is_64bit);
    EXPECT_TRUE(img->is_little_endian);

    const auto* rodata = img->findSectionByName(".rodata");
    ASSERT_NE(rodata, nullptr);
    EXPECT_EQ(rodata->file_offset, elf.payload_offset);
    EXPECT_EQ(rodata->vaddr, elf.payload_vaddr);
    EXPECT_EQ(img->fileOffsetToVaddr(elf.payload_offset), elf.payload_vaddr);
    EXPECT_EQ(img->vaddrToFileOffset(elf.payload_vaddr), elf.payload_offset);

    EXPECT_TRUE(hasSymbol(*img, "marker_obj"));
    EXPECT_TRUE(hasSymbol(*img, "live_fn"));
    EXPECT_TRUE(hasSymbol(*img, "external_helper"));

    ASSERT_EQ(img->relocations.size(), 1u);
    EXPECT_EQ(img->relocations[0].symbol_name, "marker_obj");
    ASSERT_EQ(refs.size(), 1u);
    EXPECT_EQ(refs[0].referencing_symbol, "live_fn");
  }

  TEST(ElfParser, ParsesElf32AndBigEndianElf64) {
    ElfSpec e32;
    e32.is64 = false;
    e32.machine = 3;  // EM_386
    e32.rodata = toBytes(ksyn1("jni", "a/B", "c"));
    const auto elf32 = buildElf(e32);
    auto r32 = keepsync::parseBinary(span(elf32.bytes), "e32.elf");
    ASSERT_TRUE(r32.has_value()) << r32.error().message;
    EXPECT_EQ(r32->format, keepsync::BinaryFormat::Elf32);
    EXPECT_FALSE(r32->is_64bit);
    EXPECT_NE(r32->findSectionByName(".rodata"), nullptr);

    ElfSpec be64;
    be64.is64 = true;
    be64.big_endian = true;
    be64.machine = 21;  // EM_PPC64
    be64.rodata = toBytes(ksyn1("asset", "ui", "logo"));
    const auto elfbe = buildElf(be64);
    auto rbe = keepsync::parseBinary(span(elfbe.bytes), "be64.elf");
    ASSERT_TRUE(rbe.has_value()) << rbe.error().message;
    EXPECT_EQ(rbe->format, keepsync::BinaryFormat::Elf64);
    EXPECT_FALSE(rbe->is_little_endian);
    EXPECT_NE(rbe->findSectionByName(".rodata"), nullptr);
  }

  TEST(MachOParser, ParsesThin64AndFatUniversal) {
    MachOSpec spec;
    spec.const_payload = toBytes(ksyn1("swift", "Bridge", "start"));
    spec.keepsync_payload = toBytes(ksyn1("shader", "fs_sdf_shapes", "BLUR"));
    const auto thin = buildMachO64(spec);

    std::vector<keepsync::MachOSlice> slices;
    auto img = keepsync::parseMachO(span(thin.bytes), "libtest.dylib", &slices);
    ASSERT_TRUE(img.has_value()) << img.error().message;
    EXPECT_EQ(img->format, keepsync::BinaryFormat::MachO64);
    EXPECT_TRUE(img->is_64bit);
    EXPECT_NE(img->findSectionByName("__TEXT,__const"), nullptr);
    EXPECT_NE(img->findSectionByName("__DATA,__keepsync"), nullptr);
    EXPECT_TRUE(hasSymbol(*img, "_main"));
    EXPECT_TRUE(hasSymbol(*img, "_ks_marker"));

    const auto fat = buildMachOFat({
        {0x01000007 /*x86_64*/, thin.bytes},
        {0x0100000C /*arm64*/, thin.bytes},
    });
    std::vector<keepsync::MachOSlice> fat_slices;
    auto fat_img = keepsync::parseMachO(span(fat), "universal.dylib", &fat_slices, 0x0100000Cu);
    ASSERT_TRUE(fat_img.has_value()) << fat_img.error().message;
    EXPECT_EQ(fat_img->format, keepsync::BinaryFormat::MachOFat);
    ASSERT_EQ(fat_slices.size(), 2u);
    EXPECT_NE(fat_img->findSectionByName("__TEXT,__const"), nullptr);
  }

  TEST(PeParser, ParsesPe32PlusAndPe32SectionsExportsImports) {
    const Bytes payload = toBytes(ksyn1("jni", "dev/app/Win", "init"));
    const auto pe64 = buildPe(true, payload);
    auto img64 = keepsync::parsePe(span(pe64.bytes), "app.dll");
    ASSERT_TRUE(img64.has_value()) << img64.error().message;
    EXPECT_EQ(img64->format, keepsync::BinaryFormat::Pe32Plus);
    EXPECT_TRUE(img64->is_64bit);
    EXPECT_NE(img64->findSectionByName(".text"), nullptr);
    EXPECT_NE(img64->findSectionByName(".rdata"), nullptr);
    EXPECT_TRUE(hasExport(*img64, "KeepSyncExported"));
    EXPECT_TRUE(hasImport(*img64, "LoadLibraryA", "KERNEL32.dll"));

    const auto pe32 = buildPe(false, payload);
    auto img32 = keepsync::parsePe(span(pe32.bytes), "app32.dll");
    ASSERT_TRUE(img32.has_value()) << img32.error().message;
    EXPECT_EQ(img32->format, keepsync::BinaryFormat::Pe32);
    EXPECT_FALSE(img32->is_64bit);
    EXPECT_TRUE(hasExport(*img32, "KeepSyncExported"));
  }

  TEST(WasmParser, ParsesImportsExportsDataAndNameSection) {
    const Bytes payload = toBytes(ksyn1("wasm", "", "run"));
    const auto wasm = buildWasm({.data_payload = payload, .with_name_section = true});
    auto img = keepsync::parseWasm(span(wasm.bytes), "mod.wasm");
    ASSERT_TRUE(img.has_value()) << img.error().message;
    EXPECT_EQ(img->format, keepsync::BinaryFormat::Wasm);

    const auto* data0 = img->findSectionByName("wasm.data.0");
    ASSERT_NE(data0, nullptr);
    EXPECT_EQ(data0->file_size, payload.size());
    EXPECT_EQ(data0->vaddr, 1024u);

    EXPECT_TRUE(hasImport(*img, "imp_fn", "env"));
    EXPECT_TRUE(hasExport(*img, "run"));
    EXPECT_TRUE(hasSymbol(*img, "run"));
    EXPECT_TRUE(hasSymbol(*img, "imp_fn"));
  }

  // ---------------------------------------------------------------------------
  // 30+ truncated, corrupt, and integer-overflow fuzz buffers
  // ---------------------------------------------------------------------------
  TEST(FormatFuzz, CorruptTruncatedAndOverflowBuffersReturnCleanErrors) {
    const auto valid_elf = buildElf64WithPayload(ksyn1("jni", "a/B", "c")).bytes;
    const auto valid_macho = buildMachO64({}).bytes;
    const auto valid_pe = buildPe(true, {}).bytes;
    const auto valid_wasm = buildWasm({.data_payload = toBytes("abc")}).bytes;

    std::vector<Bytes> bad_buffers;

    // 1..4: Empty & tiny inputs
    bad_buffers.push_back({});
    bad_buffers.push_back({0x7F});
    bad_buffers.push_back({0x7F, 'E', 'L', 'F'});
    bad_buffers.push_back({'M', 'Z'});

    // 5..10: Truncated ELF64
    for (std::size_t cut : {std::size_t{16}, std::size_t{40}, std::size_t{63}, std::size_t{64},
                            valid_elf.size() / 2, valid_elf.size() - 1}) {
      bad_buffers.emplace_back(valid_elf.begin(),
                               valid_elf.begin() + static_cast<std::ptrdiff_t>(cut));
    }

    // 11..13: ELF64 header overflows (e_shoff, e_shnum, e_shstrndx)
    {
      Bytes b = valid_elf;
      // e_shoff = 0xFFFFFFFFFFFFFFFF
      for (int i = 0; i < 8; ++i)
        b[40 + i] = 0xFF;
      bad_buffers.push_back(b);
    }
    {
      Bytes b = valid_elf;
      // e_shnum = 0xFFFF
      b[60] = 0xFF;
      b[61] = 0xFF;
      bad_buffers.push_back(b);
    }
    {
      Bytes b = valid_elf;
      // e_shstrndx = 0x1234 (out of bounds)
      b[62] = 0x34;
      b[63] = 0x12;
      bad_buffers.push_back(b);
    }
    {
      Bytes b = valid_elf;
      b[4] = 99;  // invalid ELF class
      bad_buffers.push_back(b);
    }

    // 15..19: Truncated & overflowing Mach-O 64
    for (std::size_t cut : {std::size_t{4}, std::size_t{16}, std::size_t{31}}) {
      bad_buffers.emplace_back(valid_macho.begin(),
                               valid_macho.begin() + static_cast<std::ptrdiff_t>(cut));
    }
    {
      Bytes b = valid_macho;
      // ncmds = 0xFFFFFFFF
      b[16] = 0xFF;
      b[17] = 0xFF;
      b[18] = 0xFF;
      b[19] = 0xFF;
      bad_buffers.push_back(b);
    }
    {
      Bytes b = valid_macho;
      // sizeofcmds = 0x7FFFFFFF
      b[20] = 0xFF;
      b[21] = 0xFF;
      b[22] = 0xFF;
      b[23] = 0x7F;
      bad_buffers.push_back(b);
    }
    // 20: Fat Mach-O with huge nfat_arch
    {
      ByteBuf fat(true);
      fat.u32(0xCAFEBABE).u32(0x7FFFFFFFu);
      bad_buffers.push_back(fat.take());
    }

    // 21..25: Truncated & overflowing PE32+
    for (std::size_t cut : {std::size_t{0x3D}, std::size_t{0x80}, std::size_t{0x90}}) {
      bad_buffers.emplace_back(valid_pe.begin(),
                               valid_pe.begin() + static_cast<std::ptrdiff_t>(cut));
    }
    {
      Bytes b = valid_pe;
      // e_lfanew = 0xFFFFFF00
      b[0x3C] = 0x00;
      b[0x3D] = 0xFF;
      b[0x3E] = 0xFF;
      b[0x3F] = 0xFF;
      bad_buffers.push_back(b);
    }
    {
      Bytes b = valid_pe;
      // NumberOfSections = 0xFFFF
      b[0x86] = 0xFF;
      b[0x87] = 0xFF;
      bad_buffers.push_back(b);
    }
    {
      Bytes b = valid_pe;
      // Corrupt PE signature
      b[0x80] = 'X';
      bad_buffers.push_back(b);
    }

    // 27..32: Corrupt / overflowing Wasm
    bad_buffers.push_back({0x00, 'a', 's', 'm', 2, 0, 0, 0});  // bad version
    bad_buffers.push_back({0x00, 'a', 's', 'm', 1, 0, 0});     // truncated header
    bad_buffers.push_back({0x00, 'a', 's', 'm', 1, 0, 0, 0, 11, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                           0xFF, 0xFF, 0xFF, 0xFF});  // ULEB128 overflow
    bad_buffers.push_back(
        {0x00, 'a', 's', 'm', 1, 0, 0, 0, 11, 0x7F});  // section size > remaining bytes
    bad_buffers.emplace_back(valid_wasm.begin(), valid_wasm.begin() + static_cast<std::ptrdiff_t>(
                                                                          valid_wasm.size() - 3));
    bad_buffers.push_back(
        {0x00, 'a', 's', 'm', 1, 0, 0, 0, 2, 2, 0x7F, 0});  // corrupt import section

    // 33: Random non-binary garbage
    bad_buffers.push_back(Bytes(256, 0xFF));

    ASSERT_GE(bad_buffers.size(), 25u);
    for (std::size_t i = 0; i < bad_buffers.size(); ++i) {
      const auto& buf = bad_buffers[i];
      const auto res = keepsync::parseBinary(span(buf), "fuzz.bin");
      EXPECT_FALSE(res.has_value())
          << "fuzz buffer #" << i << " (size=" << buf.size() << ") unexpectedly parsed";
      // Also directly exercise individual parsers on the magic-matching ones without crashing.
      (void)keepsync::parseElf(span(buf));
      (void)keepsync::parseMachO(span(buf));
      (void)keepsync::parsePe(span(buf));
      (void)keepsync::parseWasm(span(buf));
    }
  }

}  // namespace
