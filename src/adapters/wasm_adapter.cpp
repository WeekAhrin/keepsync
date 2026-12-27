#include "keepsync/adapters/wasm_adapter.hpp"

#include <set>

#include <nlohmann/json.hpp>

#include "keepsync/adapters/adapter_util.hpp"

namespace keepsync {

  namespace {

    std::string formatEmscriptenSymbol(std::string_view symbol, bool prepend_underscore) {
      std::string out(symbol);
      if (prepend_underscore && !out.empty() && out.front() != '_') {
        out.insert(out.begin(), '_');
      }
      return out;
    }

    std::string stripLeadingUnderscore(std::string_view symbol) {
      if (symbol.size() > 1 && symbol.front() == '_') {
        return std::string(symbol.substr(1));
      }
      return std::string(symbol);
    }

  }  // namespace

  WasmExportManifest buildWasmExportManifest(std::span<const MarkerRecord> markers,
                                             const WasmAdapterOptions& options) {
    WasmExportManifest manifest;
    std::set<std::string> exported;
    std::set<std::string> es;

    struct EntryKey {
      std::string module;
      std::string symbol;
      std::string meta;
      auto operator<=>(const EntryKey&) const = default;
    };
    std::set<EntryKey> entries;

    for (const std::string& extra : options.extra_exports) {
      const std::string t = trimAscii(extra);
      if (!t.empty()) {
        exported.insert(formatEmscriptenSymbol(t, options.prepend_underscore));
        es.insert(stripLeadingUnderscore(t));
      }
    }
    for (const std::string& extra : options.extra_es_exports) {
      const std::string t = trimAscii(extra);
      if (!t.empty()) {
        es.insert(t);
      }
    }

    for (const MarkerRecord& m : markers) {
      if (m.domain != MarkerDomain::Wasm) {
        continue;
      }
      const std::string sym = trimAscii(m.symbol);
      if (sym.empty()) {
        continue;
      }
      const std::string mod = trimAscii(m.target);
      const std::string meta = trimAscii(m.meta);
      exported.insert(formatEmscriptenSymbol(sym, options.prepend_underscore));
      es.insert(stripLeadingUnderscore(sym));
      entries.insert(EntryKey{mod, sym, meta});
    }

    manifest.exported_functions.assign(exported.begin(), exported.end());
    manifest.es_exports.assign(es.begin(), es.end());
    manifest.entries.reserve(entries.size());
    for (const EntryKey& k : entries) {
      manifest.entries.push_back(WasmExportManifest::Entry{
          .module = k.module,
          .symbol = k.symbol,
          .exported_name = formatEmscriptenSymbol(k.symbol, options.prepend_underscore),
          .meta = k.meta,
      });
    }
    return manifest;
  }

  std::string renderWasmExportRsp(const WasmExportManifest& manifest) {
    // Emscripten accepts -sEXPORTED_FUNCTIONS=["_a","_b"] in a response file.
    nlohmann::json arr = manifest.exported_functions;
    return "-sEXPORTED_FUNCTIONS=" + arr.dump() + "\n";
  }

  std::string renderWasmManifestJson(const WasmExportManifest& manifest) {
    using nlohmann::json;
    json root;
    root["schema"] = "keepsync.wasm-exports/1";
    root["exported_functions"] = manifest.exported_functions;
    root["es_exports"] = manifest.es_exports;
    json entries = json::array();
    for (const auto& e : manifest.entries) {
      json je;
      if (!e.module.empty()) {
        je["module"] = e.module;
      }
      je["symbol"] = e.symbol;
      je["exported_name"] = e.exported_name;
      if (!e.meta.empty()) {
        je["meta"] = e.meta;
      }
      entries.push_back(std::move(je));
    }
    root["entries"] = std::move(entries);
    return root.dump(2) + "\n";
  }

  Result<std::size_t> emitWasmFiles(std::span<const MarkerRecord> markers,
                                    const WasmEmitPaths& paths,
                                    const WasmAdapterOptions& options) {
    const WasmExportManifest manifest = buildWasmExportManifest(markers, options);
    std::size_t written = 0;
    if (!paths.rsp_out.empty()) {
      auto r = writeFileIfChanged(paths.rsp_out, renderWasmExportRsp(manifest));
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }
    if (!paths.manifest_out.empty()) {
      auto r = writeFileIfChanged(paths.manifest_out, renderWasmManifestJson(manifest));
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }
    return written;
  }

}  // namespace keepsync
