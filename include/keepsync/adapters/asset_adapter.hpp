#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <vector>

#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"

namespace keepsync {

  struct AssetAdapterOptions {
    // Optional full universe of known asset IDs per group. Known assets with no
    // live marker are listed under `prune` in the emitted manifest.
    std::map<std::string, std::vector<std::string>> known_assets;
    // Extra codepoints always preserved in the font subset list.
    std::vector<std::uint32_t> extra_codepoints;
    // Optional map from icon/glyph asset ID -> Unicode codepoint.
    std::map<std::string, std::uint32_t> glyph_map;
  };

  struct AssetManifest {
    // group -> sorted list of active asset IDs.
    std::map<std::string, std::vector<std::string>> keep_by_group;
    // group -> sorted list of known but inactive asset IDs.
    std::map<std::string, std::vector<std::string>> prune_by_group;
    // Flat sorted unique lists for convenience.
    std::vector<std::string> keep;
    std::vector<std::string> prune;
    // Sorted unique Unicode codepoints (ready for pyftsubset / hb-subset).
    std::vector<std::uint32_t> codepoints;
  };

  // Builds active asset keep/prune manifest and sorted codepoint subset list
  // from `MarkerDomain::Asset` markers.
  //
  // Codepoints are extracted from:
  // - markers whose target is "codepoint", "unicode", "glyph", "icon", or "font"
  //   (or any asset whose symbol matches `U+XXXX`, `0xXXXX`, or `&#xXXXX;`)
  // - `options.glyph_map` lookups
  // - `options.extra_codepoints`
  [[nodiscard]] AssetManifest buildAssetManifest(std::span<const MarkerRecord> markers,
                                                 const AssetAdapterOptions& options = {});

  // Deterministic JSON manifest with `keep`, `prune`, `groups`, and `codepoints`.
  [[nodiscard]] std::string renderAssetManifestJson(const AssetManifest& manifest);

  // Sorted comma-separated list: `U+E5C4,U+E8B8,...` (ready for pyftsubset/hb-subset).
  [[nodiscard]] std::string renderCodepointSubsetList(std::span<const std::uint32_t> codepoints);

  struct AssetEmitPaths {
    std::filesystem::path manifest_out;    // keep/prune manifest JSON
    std::filesystem::path codepoints_out;  // U+XXXX,U+YYYY,... subset list
  };

  // Writes non-empty paths using write-only-if-changed semantics.
  [[nodiscard]] Result<std::size_t> emitAssetFiles(std::span<const MarkerRecord> markers,
                                                   const AssetEmitPaths& paths,
                                                   const AssetAdapterOptions& options = {});

}  // namespace keepsync
