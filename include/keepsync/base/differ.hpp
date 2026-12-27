#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/marker.hpp"
#include "keepsync/base/scanner.hpp"

namespace keepsync {

  struct SectionDelta {
    std::string name;
    std::uint64_t old_size = 0;
    std::uint64_t new_size = 0;
    std::int64_t delta = 0;  // new - old
    bool added = false;
    bool removed = false;
  };

  struct SymbolDelta {
    std::string name;
    std::uint64_t old_size = 0;
    std::uint64_t new_size = 0;
    std::int64_t delta = 0;
  };

  struct DexDelta {
    bool present = false;
    std::uint64_t old_file_bytes = 0;
    std::uint64_t new_file_bytes = 0;
    std::size_t old_class_count = 0;
    std::size_t new_class_count = 0;
    std::size_t old_method_count = 0;
    std::size_t new_method_count = 0;
    std::vector<std::string> added_classes;
    std::vector<std::string> removed_classes;
    // "Lpkg/Cls;->name(desc)" form
    std::vector<std::string> added_methods;
    std::vector<std::string> removed_methods;
  };

  struct DiffOptions {
    std::size_t top_n = 15;  // rows kept in grown/shrunk symbol tables
    // Ignore size changes below this many bytes in tables (0 = show all non-zero).
    std::uint64_t min_delta_bytes = 0;
  };

  struct DiffResult {
    std::string old_path;
    std::string new_path;
    std::uint64_t old_file_bytes = 0;
    std::uint64_t new_file_bytes = 0;
    std::int64_t file_delta = 0;

    // Changed / added / removed sections, ordered by |delta| descending.
    std::vector<SectionDelta> sections;
    std::vector<SymbolDelta> grown_symbols;    // delta > 0, descending
    std::vector<SymbolDelta> shrunk_symbols;   // delta < 0, most negative first
    std::vector<SymbolDelta> added_symbols;    // present only in new (by size desc)
    std::vector<SymbolDelta> removed_symbols;  // present only in old (by size desc)
    std::size_t added_symbol_total = 0;
    std::size_t removed_symbol_total = 0;

    std::vector<MarkerRecord> added_markers;
    std::vector<MarkerRecord> removed_markers;
    std::size_t unchanged_markers = 0;

    DexDelta dex;
  };

  // Section size used everywhere (diff/budget/report): max(file_size, vaddr_size) so NOBITS
  // sections (.bss) and non-alloc sections (.symtab) are both measured.
  [[nodiscard]] inline std::uint64_t sectionBytes(const SectionInfo& s) noexcept {
    return std::max(s.file_size, s.vaddr_size);
  }

  [[nodiscard]] DiffResult diffBinaries(const BinaryImage& old_image,
                                        const ScanResult& old_scan,
                                        const BinaryImage& new_image,
                                        const ScanResult& new_scan,
                                        const DexImage* old_dex = nullptr,
                                        const DexImage* new_dex = nullptr,
                                        const DiffOptions& options = {});

  // Human-readable terminal rendering; ANSI color when `color` is true.
  [[nodiscard]] std::string formatDiffCli(const DiffResult& diff, bool color);

  // GitHub-flavoured Markdown (tables) suitable for PR comments.
  [[nodiscard]] std::string formatDiffMarkdown(const DiffResult& diff);

  // "+1.2 KiB", "-340 B", "0 B"
  [[nodiscard]] std::string formatSignedBytes(std::int64_t bytes);
  // "1.2 KiB"
  [[nodiscard]] std::string formatBytes(std::uint64_t bytes);

}  // namespace keepsync
