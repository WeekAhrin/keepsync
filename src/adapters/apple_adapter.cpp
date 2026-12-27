#include "keepsync/adapters/apple_adapter.hpp"

#include <algorithm>
#include <set>

#include <nlohmann/json.hpp>

#include "keepsync/adapters/adapter_util.hpp"

namespace keepsync {

  namespace {

    std::string formatMachoSymbol(std::string_view symbol, bool prepend_underscore) {
      std::string out(symbol);
      if (prepend_underscore && !out.empty() && out.front() != '_') {
        out.insert(out.begin(), '_');
      }
      return out;
    }

  }  // namespace

  AppleExportManifest buildAppleExportManifest(std::span<const MarkerRecord> markers,
                                               const AppleAdapterOptions& options) {
    AppleExportManifest manifest;
    std::set<std::string> exports;
    struct BridgeKey {
      std::string type;
      std::string symbol;
      std::string meta;
      auto operator<=>(const BridgeKey&) const = default;
    };
    std::set<BridgeKey> bridges;

    for (const std::string& extra : options.extra_symbols) {
      const std::string trimmed = trimAscii(extra);
      if (!trimmed.empty()) {
        exports.insert(formatMachoSymbol(trimmed, options.prepend_underscore));
      }
    }

    for (const MarkerRecord& m : markers) {
      if (m.domain != MarkerDomain::Swift) {
        continue;
      }
      const std::string sym = trimAscii(m.symbol);
      if (sym.empty()) {
        continue;
      }
      const std::string target = trimAscii(m.target);
      const std::string meta = trimAscii(m.meta);
      exports.insert(formatMachoSymbol(sym, options.prepend_underscore));
      bridges.insert(BridgeKey{target, sym, meta});
    }

    manifest.exported_symbols.assign(exports.begin(), exports.end());
    manifest.bridge_entries.reserve(bridges.size());
    for (const BridgeKey& key : bridges) {
      manifest.bridge_entries.push_back(AppleExportManifest::BridgeEntry{
          .type = key.type,
          .symbol = key.symbol,
          .meta = key.meta,
          .macho_symbol = formatMachoSymbol(key.symbol, options.prepend_underscore),
      });
    }
    return manifest;
  }

  std::string renderAppleExportList(const AppleExportManifest& manifest,
                                    const AppleAdapterOptions& options) {
    std::string out;
    if (!options.banner.empty()) {
      out += "# " + options.banner + "\n";
    }
    out += "# Apple ld64 -exported_symbols_list\n";
    for (const std::string& sym : manifest.exported_symbols) {
      out += sym;
      out.push_back('\n');
    }
    return out;
  }

  std::string renderAppleBridgeManifestJson(const AppleExportManifest& manifest) {
    using nlohmann::json;
    json root;
    root["schema"] = "keepsync.apple-bridge/1";
    root["exported_symbols"] = manifest.exported_symbols;
    json entries = json::array();
    for (const auto& entry : manifest.bridge_entries) {
      json je;
      je["type"] = entry.type;
      je["symbol"] = entry.symbol;
      je["macho_symbol"] = entry.macho_symbol;
      if (!entry.meta.empty()) {
        je["meta"] = entry.meta;
      }
      entries.push_back(std::move(je));
    }
    root["bridge_entries"] = std::move(entries);
    return root.dump(2) + "\n";
  }

  Result<std::size_t> emitAppleFiles(std::span<const MarkerRecord> markers,
                                     const AppleEmitPaths& paths,
                                     const AppleAdapterOptions& options) {
    const AppleExportManifest manifest = buildAppleExportManifest(markers, options);
    std::size_t written = 0;
    if (!paths.exp_out.empty()) {
      auto r = writeFileIfChanged(paths.exp_out, renderAppleExportList(manifest, options));
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }
    if (!paths.manifest_out.empty()) {
      auto r = writeFileIfChanged(paths.manifest_out, renderAppleBridgeManifestJson(manifest));
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }
    return written;
  }

}  // namespace keepsync
