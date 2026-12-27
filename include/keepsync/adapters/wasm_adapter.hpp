#pragma once

#include <filesystem>
#include <span>
#include <string>
#include <vector>

#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"

namespace keepsync {

  struct WasmAdapterOptions {
    // Emscripten `-sEXPORTED_FUNCTIONS` expects a leading '_' for C symbols.
    bool prepend_underscore = true;
    // Extra exported C symbols always kept.
    std::vector<std::string> extra_exports;
    // Extra JS/ES module symbols kept from tree-shaking.
    std::vector<std::string> extra_es_exports;
  };

  struct WasmExportManifest {
    // Sorted, deduplicated C symbols formatted for Emscripten (`_foo`).
    std::vector<std::string> exported_functions;
    // Unprefixed names for ES module tree-shaking manifests (`foo`).
    std::vector<std::string> es_exports;
    struct Entry {
      std::string module;         // MarkerRecord::target (optional)
      std::string symbol;         // unprefixed symbol
      std::string exported_name;  // prefixed for Emscripten
      std::string meta;
    };
    std::vector<Entry> entries;
  };

  // Builds Emscripten + ES module keep manifest from `MarkerDomain::Wasm` markers.
  [[nodiscard]] WasmExportManifest buildWasmExportManifest(std::span<const MarkerRecord> markers,
                                                           const WasmAdapterOptions& options = {});

  // Deterministic Emscripten response file (`-sEXPORTED_FUNCTIONS=[...]`).
  [[nodiscard]] std::string renderWasmExportRsp(const WasmExportManifest& manifest);

  // Deterministic ES module tree-shake manifest JSON.
  [[nodiscard]] std::string renderWasmManifestJson(const WasmExportManifest& manifest);

  struct WasmEmitPaths {
    std::filesystem::path rsp_out;       // Emscripten .rsp file
    std::filesystem::path manifest_out;  // ES module manifest JSON
  };

  // Writes non-empty paths using write-only-if-changed semantics.
  [[nodiscard]] Result<std::size_t> emitWasmFiles(std::span<const MarkerRecord> markers,
                                                  const WasmEmitPaths& paths,
                                                  const WasmAdapterOptions& options = {});

}  // namespace keepsync
