#include "keepsync/adapters/asset_adapter.hpp"

#include <cstdio>
#include <optional>
#include <set>

#include <nlohmann/json.hpp>

#include "keepsync/adapters/adapter_util.hpp"

namespace keepsync {

  namespace {

    std::optional<std::uint32_t> parseCodepoint(std::string_view text) {
      std::string s = trimAscii(text);
      if (s.empty()) {
        return std::nullopt;
      }
      if (s.starts_with("U+") || s.starts_with("u+") || s.starts_with("0x") ||
          s.starts_with("0X")) {
        s.erase(0, 2);
      } else if (s.starts_with("&#x") || s.starts_with("&#X")) {
        s.erase(0, 3);
        if (!s.empty() && s.back() == ';') {
          s.pop_back();
        }
      } else {
        return std::nullopt;
      }
      if (s.empty() || s.size() > 8) {
        return std::nullopt;
      }
      std::uint32_t value = 0;
      for (char c : s) {
        value <<= 4;
        if (c >= '0' && c <= '9') {
          value |= static_cast<std::uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
          value |= static_cast<std::uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
          value |= static_cast<std::uint32_t>(c - 'A' + 10);
        } else {
          return std::nullopt;
        }
      }
      if (value > 0x10FFFFu) {
        return std::nullopt;
      }
      return value;
    }

    std::string formatCodepoint(std::uint32_t cp) {
      char buf[16];
      if (cp <= 0xFFFFu) {
        std::snprintf(buf, sizeof(buf), "U+%04X", static_cast<unsigned>(cp));
      } else {
        std::snprintf(buf, sizeof(buf), "U+%06X", static_cast<unsigned>(cp));
      }
      return buf;
    }

    std::string qualifyAssetId(const std::string& group, const std::string& id) {
      return group.empty() ? id : (group + ":" + id);
    }

  }  // namespace

  AssetManifest buildAssetManifest(std::span<const MarkerRecord> markers,
                                   const AssetAdapterOptions& options) {
    std::map<std::string, std::set<std::string>> keep_sets;
    std::map<std::string, std::set<std::string>> known_sets;
    std::set<std::uint32_t> codepoints(options.extra_codepoints.begin(),
                                       options.extra_codepoints.end());

    for (const auto& [group, ids] : options.known_assets) {
      auto& set = known_sets[group];
      for (const std::string& id : ids) {
        const std::string trimmed = trimAscii(id);
        if (!trimmed.empty()) {
          set.insert(trimmed);
        }
      }
    }

    for (const MarkerRecord& m : markers) {
      if (m.domain != MarkerDomain::Asset) {
        continue;
      }
      const std::string group = trimAscii(m.target);
      const std::string sym = trimAscii(m.symbol);
      if (sym.empty()) {
        continue;
      }
      keep_sets[group].insert(sym);

      if (auto cp = parseCodepoint(sym)) {
        codepoints.insert(*cp);
      } else if (auto cp_meta = parseCodepoint(m.meta)) {
        codepoints.insert(*cp_meta);
      }
      if (auto it = options.glyph_map.find(sym); it != options.glyph_map.end()) {
        codepoints.insert(it->second);
      }
      const std::string qualified = qualifyAssetId(group, sym);
      if (auto it = options.glyph_map.find(qualified); it != options.glyph_map.end()) {
        codepoints.insert(it->second);
      }
    }

    AssetManifest manifest;
    std::set<std::string> keep_flat;
    std::set<std::string> prune_flat;

    for (const auto& [group, ids] : keep_sets) {
      manifest.keep_by_group[group].assign(ids.begin(), ids.end());
      for (const std::string& id : ids) {
        keep_flat.insert(qualifyAssetId(group, id));
      }
    }
    for (const auto& [group, known] : known_sets) {
      const auto keep_it = keep_sets.find(group);
      std::vector<std::string> pruned;
      for (const std::string& id : known) {
        if (keep_it == keep_sets.end() || !keep_it->second.contains(id)) {
          pruned.push_back(id);
          prune_flat.insert(qualifyAssetId(group, id));
        }
      }
      if (!pruned.empty()) {
        manifest.prune_by_group[group] = std::move(pruned);
      }
    }

    manifest.keep.assign(keep_flat.begin(), keep_flat.end());
    manifest.prune.assign(prune_flat.begin(), prune_flat.end());
    manifest.codepoints.assign(codepoints.begin(), codepoints.end());
    return manifest;
  }

  std::string renderCodepointSubsetList(std::span<const std::uint32_t> codepoints) {
    std::set<std::uint32_t> sorted(codepoints.begin(), codepoints.end());
    std::string out;
    bool first = true;
    for (std::uint32_t cp : sorted) {
      if (!first) {
        out.push_back(',');
      }
      out += formatCodepoint(cp);
      first = false;
    }
    if (!out.empty()) {
      out.push_back('\n');
    }
    return out;
  }

  std::string renderAssetManifestJson(const AssetManifest& manifest) {
    using nlohmann::json;
    json root;
    root["schema"] = "keepsync.assets/1";
    root["keep"] = manifest.keep;
    root["prune"] = manifest.prune;

    json groups = json::object();
    for (const auto& [group, ids] : manifest.keep_by_group) {
      groups[group]["keep"] = ids;
      if (auto it = manifest.prune_by_group.find(group); it != manifest.prune_by_group.end()) {
        groups[group]["prune"] = it->second;
      } else {
        groups[group]["prune"] = json::array();
      }
    }
    for (const auto& [group, ids] : manifest.prune_by_group) {
      if (!groups.contains(group)) {
        groups[group]["keep"] = json::array();
        groups[group]["prune"] = ids;
      }
    }
    root["groups"] = std::move(groups);

    json cps = json::array();
    for (std::uint32_t cp : manifest.codepoints) {
      cps.push_back(formatCodepoint(cp));
    }
    root["codepoints"] = std::move(cps);
    return root.dump(2) + "\n";
  }

  Result<std::size_t> emitAssetFiles(std::span<const MarkerRecord> markers,
                                     const AssetEmitPaths& paths,
                                     const AssetAdapterOptions& options) {
    const AssetManifest manifest = buildAssetManifest(markers, options);
    std::size_t written = 0;
    if (!paths.manifest_out.empty()) {
      auto r = writeFileIfChanged(paths.manifest_out, renderAssetManifestJson(manifest));
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }
    if (!paths.codepoints_out.empty()) {
      auto r =
          writeFileIfChanged(paths.codepoints_out, renderCodepointSubsetList(manifest.codepoints));
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }
    return written;
  }

}  // namespace keepsync
