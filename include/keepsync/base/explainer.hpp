#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"
#include "keepsync/base/scanner.hpp"

namespace keepsync {

  // One thing that references a marker: a function / data symbol, found through relocations
  // (or, as a fallback, the symbol that owns the marker's bytes).
  struct ExplainReferrer {
    std::string symbol;        // caller / owner symbol ("" when unresolved)
    std::string source_file;   // binary or object (`libfoo.a(bar.o)`) the reference lives in
    std::string section;       // section containing the reference (best effort)
    std::uint64_t offset = 0;  // relocation offset / symbol address
    std::string kind;          // "relocation" | "owner" | "object-relocation"
  };

  struct ExplainEntry {
    MarkerRecord marker;
    MarkerProvenance location;  // where the marker bytes live (file:section+offset)
    std::vector<ExplainReferrer> referrers;
    // "caller -> marker -> file:section+0xoffset" (one line per referrer, '\n'-joined).
    std::string chain;
  };

  struct ExplainResult {
    std::string query;
    std::vector<ExplainEntry> entries;
    std::vector<std::string> notes;
  };

  struct ExplainOptions {
    // Optional directory (searched recursively) of `.o` / `.obj` / `.a` / `.lib` files used to
    // trace code references that are already resolved in the linked binary.
    std::filesystem::path objects_dir;
    std::size_t max_referrers = 32;
    std::size_t max_entries = 64;
  };

  // Finds markers whose domain/target/symbol/meta contains `query` (case-sensitive) and traces
  // their referrers.
  [[nodiscard]] Result<ExplainResult> explainMarkers(const BinaryImage& image,
                                                     const ScanResult& scan,
                                                     std::string_view query,
                                                     const ExplainOptions& options = {});

  [[nodiscard]] std::string formatExplain(const ExplainResult& result, bool color);

}  // namespace keepsync
