#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace keepsync {

  enum class BinaryFormat : std::uint8_t {
    Unknown = 0,
    Elf32,
    Elf64,
    MachO64,
    MachOFat,
    Pe32,
    Pe32Plus,
    Wasm,
    Dex,
  };

  constexpr std::string_view binaryFormatName(BinaryFormat format) noexcept {
    switch (format) {
      case BinaryFormat::Unknown:
        return "unknown";
      case BinaryFormat::Elf32:
        return "elf32";
      case BinaryFormat::Elf64:
        return "elf64";
      case BinaryFormat::MachO64:
        return "macho64";
      case BinaryFormat::MachOFat:
        return "macho_fat";
      case BinaryFormat::Pe32:
        return "pe32";
      case BinaryFormat::Pe32Plus:
        return "pe32plus";
      case BinaryFormat::Wasm:
        return "wasm";
      case BinaryFormat::Dex:
        return "dex";
    }
    return "unknown";
  }

  struct SectionInfo {
    std::string name;
    std::string segment;
    std::uint64_t file_offset = 0;
    std::uint64_t file_size = 0;
    std::uint64_t vaddr = 0;
    std::uint64_t vaddr_size = 0;
    std::uint64_t flags = 0;
    bool is_exec = false;
    bool is_alloc = false;
    bool is_writable = false;

    [[nodiscard]] bool containsFileOffset(std::uint64_t off) const noexcept {
      return off >= file_offset && (off - file_offset) < file_size;
    }

    [[nodiscard]] bool containsVaddr(std::uint64_t va) const noexcept {
      return is_alloc && va >= vaddr && (va - vaddr) < vaddr_size;
    }

    [[nodiscard]] std::optional<std::uint64_t> fileOffsetToVaddr(std::uint64_t off) const noexcept {
      if (!is_alloc || !containsFileOffset(off)) {
        return std::nullopt;
      }
      return vaddr + (off - file_offset);
    }

    [[nodiscard]] std::optional<std::uint64_t> vaddrToFileOffset(std::uint64_t va) const noexcept {
      if (!containsVaddr(va)) {
        return std::nullopt;
      }
      const std::uint64_t delta = va - vaddr;
      if (delta >= file_size) {
        return std::nullopt;
      }
      return file_offset + delta;
    }
  };

  struct SymbolInfo {
    std::string name;
    std::uint64_t vaddr = 0;
    std::uint64_t size = 0;
    std::uint32_t section_index = 0;
    bool is_defined = false;
    bool is_exported = false;
    bool is_imported = false;
    bool is_function = false;
    bool is_weak = false;
  };

  struct RelocationInfo {
    std::uint64_t offset = 0;
    std::uint32_t type = 0;
    std::uint32_t symbol_index = 0;
    std::int64_t addend = 0;
    std::string symbol_name;
  };

  struct ImportInfo {
    std::string name;
    std::string library;
    std::uint64_t vaddr = 0;
    std::uint32_t ordinal = 0;
    bool is_by_ordinal = false;
  };

  struct BinaryImage {
    BinaryFormat format = BinaryFormat::Unknown;
    std::string path;
    std::string arch;
    bool is_little_endian = true;
    bool is_64bit = false;
    std::uint64_t entry_point = 0;
    std::vector<SectionInfo> sections;
    std::vector<SymbolInfo> symbols;
    std::vector<RelocationInfo> relocations;
    std::vector<ImportInfo> imports;
    std::vector<std::string> dependencies;
    std::vector<std::string> exports;

    [[nodiscard]] const SectionInfo* findSectionByName(std::string_view name) const noexcept {
      for (const auto& sec : sections) {
        if (sec.name == name) {
          return &sec;
        }
      }
      return nullptr;
    }

    [[nodiscard]] const SectionInfo* findSectionByFileOffset(std::uint64_t off) const noexcept {
      for (const auto& sec : sections) {
        if (sec.containsFileOffset(off)) {
          return &sec;
        }
      }
      return nullptr;
    }

    [[nodiscard]] const SectionInfo* findSectionByVaddr(std::uint64_t va) const noexcept {
      for (const auto& sec : sections) {
        if (sec.containsVaddr(va)) {
          return &sec;
        }
      }
      return nullptr;
    }

    [[nodiscard]] std::optional<std::uint64_t> fileOffsetToVaddr(std::uint64_t off) const noexcept {
      if (const SectionInfo* sec = findSectionByFileOffset(off); sec != nullptr) {
        return sec->fileOffsetToVaddr(off);
      }
      return std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t> vaddrToFileOffset(std::uint64_t va) const noexcept {
      if (const SectionInfo* sec = findSectionByVaddr(va); sec != nullptr) {
        return sec->vaddrToFileOffset(va);
      }
      return std::nullopt;
    }
  };

  struct DexMethodInfo {
    std::string name;
    std::string descriptor;
    std::string return_type;
    std::vector<std::string> param_types;
    std::uint32_t access_flags = 0;
    bool is_native = false;
    bool is_static = false;
    bool is_direct = false;
  };

  struct DexClassInfo {
    std::string descriptor;
    std::string super_descriptor;
    std::vector<std::string> interfaces;
    std::uint32_t access_flags = 0;
    std::vector<std::string> fields;
    std::vector<DexMethodInfo> methods;

    [[nodiscard]] std::string javaName() const {
      if (descriptor.size() >= 2 && descriptor.front() == 'L' && descriptor.back() == ';') {
        std::string out = descriptor.substr(1, descriptor.size() - 2);
        std::replace(out.begin(), out.end(), '/', '.');
        return out;
      }
      return descriptor;
    }
  };

  struct DexImage {
    std::string path;
    std::uint32_t version = 0;
    std::vector<std::string> strings;
    std::vector<DexClassInfo> classes;
  };

  struct ProguardClassMapping {
    std::string original_name;
    std::string obfuscated_name;
    std::unordered_map<std::string, std::string> field_map;
    std::unordered_map<std::string, std::string> method_map;
  };

  struct ProguardMapping {
    std::unordered_map<std::string, ProguardClassMapping> classes_by_original;
    std::unordered_map<std::string, std::string> original_by_obfuscated;

    [[nodiscard]] std::string mapClassToObfuscated(std::string_view original) const {
      if (auto it = classes_by_original.find(std::string(original));
          it != classes_by_original.end()) {
        return it->second.obfuscated_name;
      }
      return std::string(original);
    }

    [[nodiscard]] std::string mapClassToOriginal(std::string_view obfuscated) const {
      if (auto it = original_by_obfuscated.find(std::string(obfuscated));
          it != original_by_obfuscated.end()) {
        return it->second;
      }
      return std::string(obfuscated);
    }
  };

}  // namespace keepsync
