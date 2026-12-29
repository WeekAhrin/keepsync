#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#include "keepsync/adapters/adapter_util.hpp"
#include "keepsync/adapters/apple_adapter.hpp"
#include "keepsync/adapters/asset_adapter.hpp"
#include "keepsync/adapters/gpu_shader_adapter.hpp"
#include "keepsync/adapters/jvm_r8_adapter.hpp"
#include "keepsync/adapters/wasm_adapter.hpp"
#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/budget.hpp"
#include "keepsync/base/config.hpp"
#include "keepsync/base/differ.hpp"
#include "keepsync/base/error.hpp"
#include "keepsync/base/explainer.hpp"
#include "keepsync/base/marker.hpp"
#include "keepsync/base/report.hpp"
#include "keepsync/base/scanner.hpp"
#include "keepsync/base/verifier.hpp"
#include "keepsync/formats/dex_parser.hpp"
#include "keepsync/io/mapped_file.hpp"

#ifndef KEEPSYNC_VERSION
#define KEEPSYNC_VERSION "0.2.0"
#endif

namespace {

  constexpr std::string_view kVersion = KEEPSYNC_VERSION;

  constexpr int kExitOk = 0;
  constexpr int kExitCheckFail = 1;
  constexpr int kExitUsageOrIo = 2;

  namespace fs = std::filesystem;

  bool stdoutIsTty() noexcept {
#if defined(_WIN32)
    return _isatty(_fileno(stdout)) != 0;
#else
    return isatty(fileno(stdout)) != 0;
#endif
  }

  std::vector<fs::path> toPaths(const std::vector<std::string>& raw) {
    std::vector<fs::path> out;
    out.reserve(raw.size());
    for (const std::string& s : raw) {
      out.emplace_back(s);
    }
    return out;
  }

  std::vector<std::string> splitCsv(std::string_view text) {
    std::vector<std::string> out;
    while (!text.empty()) {
      const std::size_t comma = text.find(',');
      std::string_view part = text.substr(0, comma);
      const std::string trimmed = keepsync::trimAscii(part);
      if (!trimmed.empty()) {
        out.push_back(trimmed);
      }
      if (comma == std::string_view::npos) {
        break;
      }
      text.remove_prefix(comma + 1);
    }
    return out;
  }

  std::optional<keepsync::MarkerSchema> parseSchemaToken(std::string_view raw) {
    const std::string s = keepsync::toLowerAscii(keepsync::trimAscii(raw));
    if (s == "ksyn1") {
      return keepsync::MarkerSchema::Ksyn1;
    }
    return std::nullopt;
  }

  keepsync::Result<keepsync::ScanOptions> buildScanOptions(
      const std::string& schema_csv,
      std::uint32_t threads,
      const std::string& jni_class = {},
      const keepsync::Config* config = nullptr) {
    keepsync::ScanOptions opts =
        config != nullptr ? keepsync::scanOptionsFromConfig(*config) : keepsync::ScanOptions{};
    if (!schema_csv.empty()) {
      opts.schemas.clear();
      for (const std::string& tok : splitCsv(schema_csv)) {
        auto parsed = parseSchemaToken(tok);
        if (!parsed) {
          return keepsync::makeError(
              keepsync::ErrorCode::InvalidArgument,
              "unknown schema '" + tok +
                  "' (expected ksyn1; configure custom formats via --config and "
                  "[[scan.custom_schemas]])");
        }
        opts.schemas.push_back(*parsed);
      }
    }
    if (threads != 0) {
      opts.threads = threads;
    }
    if (!jni_class.empty()) {
      opts.jni_target_class = jni_class;
    }
    return opts;
  }

  keepsync::Result<std::optional<keepsync::DexImage>> loadOptionalDex(const fs::path& dex_path) {
    if (dex_path.empty()) {
      return std::optional<keepsync::DexImage>{std::nullopt};
    }
    auto mapped = keepsync::MappedFile::open(dex_path);
    if (!mapped) {
      return std::unexpected(mapped.error());
    }
    auto dex = keepsync::parseDex(mapped->bytes(), dex_path.string());
    if (!dex) {
      return std::unexpected(dex.error());
    }
    return std::optional<keepsync::DexImage>{std::move(*dex)};
  }

  keepsync::Result<std::optional<keepsync::ProguardMapping>> loadOptionalMapping(
      const fs::path& mapping_path) {
    if (mapping_path.empty()) {
      return std::optional<keepsync::ProguardMapping>{std::nullopt};
    }
    auto text = keepsync::readFileToString(mapping_path);
    if (!text) {
      return std::unexpected(text.error());
    }
    auto map = keepsync::parseProguardMapping(*text);
    if (!map) {
      return std::unexpected(map.error());
    }
    return std::optional<keepsync::ProguardMapping>{std::move(*map)};
  }

  void printError(std::string_view context, const keepsync::Error& err) {
    std::cerr << "keepsync: error";
    if (!context.empty()) {
      std::cerr << " (" << context << ")";
    }
    std::cerr << " [" << keepsync::errorCodeName(err.code) << "]: " << err.message << "\n";
  }

  void printScanSummary(const keepsync::ScanResult& scan) {
    std::cout << "keepsync scan: " << scan.markers.size() << " unique marker(s) across "
              << scan.files.size() << " file(s) [" << scan.simd_target << ", " << scan.elapsed_ms
              << " ms, " << scan.throughput_gbps << " GB/s]\n";
    for (const auto& m : scan.markers) {
      std::cout << "  [" << m.domainString() << "] " << m.target;
      if (!m.symbol.empty()) {
        std::cout << " :: " << m.symbol;
      }
      if (!m.meta.empty()) {
        std::cout << " (" << m.meta << ")";
      }
      if (!m.provenance.file.empty()) {
        std::cout << "  @ " << m.provenance.file;
        if (!m.provenance.section.empty()) {
          std::cout << ":" << m.provenance.section;
        }
        std::cout << "+0x" << std::hex << m.provenance.file_offset << std::dec;
      }
      std::cout << "\n";
    }
    for (const auto& w : scan.warnings) {
      std::cerr << "keepsync: warning: " << w << "\n";
    }
    for (const auto& f : scan.files) {
      if (!f.error.empty()) {
        std::cerr << "keepsync: error: " << f.path << ": " << f.error << "\n";
      }
    }
  }

  std::unordered_map<std::string, std::vector<std::string>> toUnorderedShaderFeatures(
      const std::map<std::string, std::vector<std::string>>& features) {
    std::unordered_map<std::string, std::vector<std::string>> out;
    for (const auto& [k, v] : features) {
      out.emplace(k, v);
    }
    return out;
  }

  keepsync::ShaderAdapterOptions makeShaderAdapterOptions(const keepsync::Config* config,
                                                          std::string_view define_prefix_override,
                                                          bool cmake_cache_force_override,
                                                          bool allow_empty_override) {
    keepsync::ShaderAdapterOptions s_opts;
    if (config != nullptr) {
      s_opts.known_features = config->shaders.features;
      s_opts.feature_aliases = config->shaders.feature_aliases;
      if (!config->shaders.aliases.empty()) {
        for (const auto& [k, v] : config->shaders.aliases) {
          s_opts.aliases[k] = v;
        }
      }
      if (!config->shaders.define_prefix.empty()) {
        s_opts.define_prefix = config->shaders.define_prefix;
      }
      if (!config->shaders.strip_feature_prefixes.empty()) {
        s_opts.strip_feature_prefixes = config->shaders.strip_feature_prefixes;
      }
      s_opts.cmake_cache_force = config->shaders.cmake_cache_force;
      s_opts.allow_empty_markers = config->shaders.allow_empty_markers;
    }
    if (!define_prefix_override.empty()) {
      s_opts.define_prefix = std::string(define_prefix_override);
    }
    if (cmake_cache_force_override) {
      s_opts.cmake_cache_force = true;
    }
    if (allow_empty_override) {
      s_opts.allow_empty_markers = true;
    }
    return s_opts;
  }

  keepsync::Result<std::size_t> emitAllFromPaths(const keepsync::ScanResult& scan,
                                                 const fs::path& r8_out,
                                                 const std::string& jni_class,
                                                 const fs::path& cmake_out,
                                                 const fs::path& header_out,
                                                 const fs::path& spec_out,
                                                 const fs::path& apple_exp,
                                                 const fs::path& apple_manifest,
                                                 const fs::path& wasm_rsp,
                                                 const fs::path& wasm_manifest,
                                                 const fs::path& assets_out,
                                                 const fs::path& codepoints_out,
                                                 const keepsync::Config* config,
                                                 std::string_view define_prefix_override = {},
                                                 bool cmake_cache_force_override = false,
                                                 bool allow_empty_override = false) {
    std::size_t written = 0;

    if (!r8_out.empty()) {
      keepsync::JvmR8Options opts;
      if (config != nullptr) {
        opts.base_keep_rules = config->jni.base_keep_rules;
      }
      if (!jni_class.empty()) {
        opts.only_classes.push_back(jni_class);
      }
      auto r = keepsync::emitR8Rules(r8_out, scan.markers, opts);
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
    }

    if (!cmake_out.empty() || !header_out.empty() || !spec_out.empty()) {
      const keepsync::ShaderAdapterOptions s_opts = makeShaderAdapterOptions(
          config, define_prefix_override, cmake_cache_force_override, allow_empty_override);
      const keepsync::ShaderFeatureModel model =
          keepsync::buildShaderFeatureModel(scan.markers, s_opts);
      const keepsync::ShaderEmitPaths paths{
          .cmake_out = cmake_out,
          .header_out = header_out,
          .spec_out = spec_out,
      };
      auto r = keepsync::emitShaderFeatureFiles(model, paths, s_opts);
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r;
    }

    if (!apple_exp.empty() || !apple_manifest.empty()) {
      const keepsync::AppleEmitPaths paths{
          .exp_out = apple_exp,
          .manifest_out = apple_manifest,
      };
      auto r = keepsync::emitAppleFiles(scan.markers, paths);
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r;
    }

    if (!wasm_rsp.empty() || !wasm_manifest.empty()) {
      const keepsync::WasmEmitPaths paths{
          .rsp_out = wasm_rsp,
          .manifest_out = wasm_manifest,
      };
      auto r = keepsync::emitWasmFiles(scan.markers, paths);
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r;
    }

    if (!assets_out.empty() || !codepoints_out.empty()) {
      keepsync::AssetAdapterOptions a_opts;
      if (config != nullptr && !config->assets.known_assets.empty()) {
        a_opts.known_assets[""] = config->assets.known_assets;
      }
      const keepsync::AssetEmitPaths paths{
          .manifest_out = assets_out,
          .codepoints_out = codepoints_out,
      };
      auto r = keepsync::emitAssetFiles(scan.markers, paths, a_opts);
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r;
    }

    return written;
  }

  std::vector<fs::path> collectBinariesFromArgsOrError(const std::vector<std::string>& raw) {
    return toPaths(raw);
  }

  std::string_view defaultPresetName(std::string_view preset) {
    if (preset == "android" || preset == "generic-cpp") {
      return preset;
    }
    return "generic-cpp";
  }

}  // namespace

int main(int argc, char** argv) {
  CLI::App app{"KeepSync: linker-GC-safe cross-binary keep-marker scanner and rule synthesizer",
               "keepsync"};
  app.set_version_flag("--version", std::string(kVersion));
  app.require_subcommand(1);

  // ---- scan -----------------------------------------------------------------
  auto* cmd_scan = app.add_subcommand("scan", "Scan binaries for live keep markers");
  std::vector<std::string> scan_bins;
  std::string scan_config_path;
  std::string scan_schema;
  bool scan_json = false;
  std::uint32_t scan_threads = 0;
  cmd_scan->add_option("binaries", scan_bins, "Input binaries")->required();
  cmd_scan->add_option("--config", scan_config_path, "Optional keepsync.toml (custom schemas)");
  cmd_scan->add_option("--schema", scan_schema, "Comma-separated built-in schemas (ksyn1)");
  cmd_scan->add_flag("--json", scan_json, "Emit JSON report to stdout");
  cmd_scan->add_option("--threads", scan_threads, "Worker thread count (0 = auto)");

  // ---- emit -----------------------------------------------------------------
  auto* cmd_emit = app.add_subcommand("emit", "Emit downstream keep rules and manifests");
  std::vector<std::string> emit_bins;
  std::string emit_config_path;
  std::string emit_schema;
  std::string emit_r8_out;
  std::string emit_jni_class;
  std::string emit_cmake_out;
  std::string emit_header_out;
  std::string emit_spec_out;
  std::string emit_apple_exp;
  std::string emit_apple_manifest;
  std::string emit_wasm_rsp;
  std::string emit_wasm_manifest;
  std::string emit_assets_out;
  std::string emit_codepoints_out;
  std::string emit_define_prefix;
  bool emit_cmake_cache_force = false;
  bool emit_allow_empty_markers = false;
  cmd_emit->add_option("binaries", emit_bins, "Input binaries")->required();
  cmd_emit->add_option("--config", emit_config_path,
                       "Optional keepsync.toml (custom schemas & adapter settings)");
  cmd_emit->add_option("--schema", emit_schema, "Comma-separated built-in schemas (ksyn1)");
  cmd_emit->add_option("--r8-out", emit_r8_out, "Write ProGuard/R8 keep rules (.pro)");
  cmd_emit->add_option("--jni-class", emit_jni_class, "Target/filter JVM class");
  cmd_emit->add_option("--cmake-out", emit_cmake_out, "Write CMake shader features file");
  cmd_emit->add_option("--header-out", emit_header_out, "Write C/C++ shader features header");
  cmd_emit->add_option("--spec-out", emit_spec_out, "Write SPIR-V spec-constant JSON manifest");
  cmd_emit->add_option("--define-prefix", emit_define_prefix,
                       "Override shader define/CMake prefix");
  cmd_emit->add_flag("--cmake-cache-force", emit_cmake_cache_force,
                     "Emit global CMake shader flags as CACHE BOOL ... FORCE");
  cmd_emit->add_flag("--allow-empty-markers", emit_allow_empty_markers,
                     "Treat zero shader markers as all features OFF");
  cmd_emit->add_option("--apple-exp", emit_apple_exp,
                       "Write Apple ld64 -exported_symbols_list (.exp)");
  cmd_emit->add_option("--apple-manifest", emit_apple_manifest, "Write Apple bridge manifest JSON");
  cmd_emit->add_option("--wasm-rsp", emit_wasm_rsp,
                       "Write Emscripten EXPORTED_FUNCTIONS response file");
  cmd_emit->add_option("--wasm-manifest", emit_wasm_manifest, "Write Wasm ES module manifest JSON");
  cmd_emit->add_option("--assets-out", emit_assets_out, "Write asset keep/prune manifest JSON");
  cmd_emit->add_option("--codepoints-out", emit_codepoints_out, "Write sorted Unicode subset list");

  // ---- sync -----------------------------------------------------------------
  auto* cmd_sync =
      app.add_subcommand("sync", "Run full scan + emit + optional verify/prune from keepsync.toml");
  std::string sync_config_path = "keepsync.toml";
  std::vector<std::string> sync_bins;
  bool sync_prune_shaders = false;
  std::string sync_verify_dex;
  std::string sync_mapping;
  std::string sync_cmake_out_override;
  std::string sync_define_prefix;
  bool sync_cmake_cache_force = false;
  bool sync_allow_empty_markers = false;
  std::vector<std::string> sync_shader_include_dirs;
  std::string sync_shader_varying_def;
  std::string sync_shader_out_dir;
  std::string sync_shader_compiler;
  cmd_sync->add_option("--config", sync_config_path, "Path to keepsync.toml")->required();
  cmd_sync->add_option("binaries", sync_bins, "Input binaries");
  cmd_sync->add_flag("--prune-shaders", sync_prune_shaders,
                     "Prune dead shader outputs and rebuild live ones");
  cmd_sync->add_option("--verify-dex", sync_verify_dex, "Verify JNI markers against classes.dex");
  cmd_sync->add_option("--mapping", sync_mapping, "R8/ProGuard mapping.txt for obfuscated DEX");
  cmd_sync->add_option("--cmake-out", sync_cmake_out_override, "Override [shaders].cmake_out path");
  cmd_sync->add_option("--define-prefix", sync_define_prefix,
                       "Override shader define/CMake prefix");
  cmd_sync->add_flag("--cmake-cache-force", sync_cmake_cache_force,
                     "Emit global CMake shader flags as CACHE BOOL ... FORCE");
  cmd_sync->add_flag("--allow-empty-markers", sync_allow_empty_markers,
                     "Treat zero shader markers as all features OFF");
  cmd_sync->add_option("--shader-include-dir", sync_shader_include_dirs,
                       "Extra shader include directory (repeatable)");
  cmd_sync->add_option("--shader-varying-def", sync_shader_varying_def,
                       "Override [shaders].varying_def path");
  cmd_sync->add_option("--shader-out-dir", sync_shader_out_dir,
                       "Override [shaders].output_dir path");
  cmd_sync->add_option("--shader-compiler", sync_shader_compiler,
                       "Override [shaders].shaderc compiler executable");

  // ---- verify ---------------------------------------------------------------
  auto* cmd_verify =
      app.add_subcommand("verify", "Bidirectionally verify JNI/shader markers against DEX");
  std::vector<std::string> verify_bins;
  std::string verify_config_path;
  std::string verify_dex;
  std::string verify_mapping;
  bool verify_strict = false;
  cmd_verify->add_option("binaries", verify_bins, "Input binaries")->required();
  cmd_verify->add_option("--config", verify_config_path,
                         "Optional keepsync.toml (custom schemas & shader aliases)");
  cmd_verify->add_option("--dex", verify_dex, "Path to classes.dex")->required();
  cmd_verify->add_option("--mapping", verify_mapping, "Optional R8/ProGuard mapping.txt");
  cmd_verify->add_flag("--strict", verify_strict, "Treat warnings as errors");

  // ---- explain --------------------------------------------------------------
  auto* cmd_explain = app.add_subcommand("explain", "Trace why a marker is live in a binary");
  std::string explain_bin;
  std::string explain_query;
  std::string explain_objects;
  cmd_explain->add_option("binary", explain_bin, "Input binary")->required();
  cmd_explain->add_option("query", explain_query, "Substring matching domain/target/symbol/meta")
      ->required();
  cmd_explain->add_option("--objects", explain_objects, "Directory of .o/.obj/.a/.lib files");

  // ---- diff -----------------------------------------------------------------
  auto* cmd_diff = app.add_subcommand(
      "diff", "Compare sections, symbols, markers, and optional DEX between two builds");
  std::string diff_old_bin;
  std::string diff_new_bin;
  std::string diff_old_dex;
  std::string diff_new_dex;
  bool diff_markdown = false;
  cmd_diff->add_option("old_bin", diff_old_bin, "Baseline binary")->required();
  cmd_diff->add_option("new_bin", diff_new_bin, "New binary")->required();
  cmd_diff->add_option("--old-dex", diff_old_dex, "Baseline classes.dex");
  cmd_diff->add_option("--new-dex", diff_new_dex, "New classes.dex");
  cmd_diff->add_flag("--markdown", diff_markdown, "Render Markdown tables");

  // ---- check ----------------------------------------------------------------
  auto* cmd_check =
      app.add_subcommand("check", "Evaluate size/symbol/marker budgets from keepsync.toml");
  std::vector<std::string> check_bins;
  std::string check_config_path;
  std::string check_dex;
  cmd_check->add_option("binaries", check_bins, "Input binaries")->required();
  cmd_check->add_option("--config", check_config_path, "Path to keepsync.toml")->required();
  cmd_check->add_option("--dex", check_dex, "Optional classes.dex");

  // ---- report ---------------------------------------------------------------
  auto* cmd_report =
      app.add_subcommand("report", "Generate self-contained HTML/JSON dashboard report");
  std::vector<std::string> report_bins;
  std::string report_html;
  std::string report_json;
  std::string report_dex;
  std::string report_config_path;
  cmd_report->add_option("binaries", report_bins, "Input binaries")->required();
  cmd_report->add_option("--html", report_html, "Output HTML dashboard path")->required();
  cmd_report->add_option("--json", report_json, "Optional JSON report output path");
  cmd_report->add_option("--dex", report_dex, "Optional classes.dex");
  cmd_report->add_option("--config", report_config_path, "Optional keepsync.toml for budgets");

  // ---- init -----------------------------------------------------------------
  auto* cmd_init = app.add_subcommand("init", "Generate a starter keepsync.toml");
  std::string init_preset = "generic-cpp";
  std::string init_out = "keepsync.toml";
  cmd_init->add_option("--preset", init_preset, "Template preset: android or generic-cpp");
  cmd_init->add_option("--out", init_out, "Output TOML path");

  try {
    app.parse(argc, argv);
  } catch (const CLI::CallForHelp& e) {
    return app.exit(e);
  } catch (const CLI::CallForVersion& e) {
    return app.exit(e);
  } catch (const CLI::ParseError& e) {
    (void)app.exit(e);
    return kExitUsageOrIo;
  }

  const bool use_color = stdoutIsTty();

  // ---- dispatch: scan -------------------------------------------------------
  if (*cmd_scan) {
    std::optional<keepsync::Config> cfg;
    if (!scan_config_path.empty()) {
      auto loaded = keepsync::loadConfig(scan_config_path);
      if (!loaded) {
        printError("scan", loaded.error());
        return kExitUsageOrIo;
      }
      cfg = std::move(*loaded);
    }
    auto opts = buildScanOptions(scan_schema, scan_threads, "", cfg ? &*cfg : nullptr);
    if (!opts) {
      printError("scan", opts.error());
      return kExitUsageOrIo;
    }
    auto scan = keepsync::scanBinaries(toPaths(scan_bins), *opts);
    if (!scan) {
      printError("scan", scan.error());
      return kExitUsageOrIo;
    }
    if (scan_json) {
      std::cout << keepsync::renderJsonReport(*scan, scan->primaryImage(), nullptr, nullptr);
    } else {
      printScanSummary(*scan);
    }
    return kExitOk;
  }

  // ---- dispatch: emit -------------------------------------------------------
  if (*cmd_emit) {
    std::optional<keepsync::Config> cfg;
    if (!emit_config_path.empty()) {
      auto loaded = keepsync::loadConfig(emit_config_path);
      if (!loaded) {
        printError("emit", loaded.error());
        return kExitUsageOrIo;
      }
      cfg = std::move(*loaded);
    }
    auto opts = buildScanOptions(emit_schema, 0, emit_jni_class, cfg ? &*cfg : nullptr);
    if (!opts) {
      printError("emit", opts.error());
      return kExitUsageOrIo;
    }
    auto scan = keepsync::scanBinaries(toPaths(emit_bins), *opts);
    if (!scan) {
      printError("emit", scan.error());
      return kExitUsageOrIo;
    }
    auto written = emitAllFromPaths(
        *scan, emit_r8_out, emit_jni_class, emit_cmake_out, emit_header_out, emit_spec_out,
        emit_apple_exp, emit_apple_manifest, emit_wasm_rsp, emit_wasm_manifest, emit_assets_out,
        emit_codepoints_out, cfg ? &*cfg : nullptr, emit_define_prefix, emit_cmake_cache_force,
        emit_allow_empty_markers);
    if (!written) {
      printError("emit", written.error());
      return kExitUsageOrIo;
    }
    std::cout << "keepsync emit: " << scan->markers.size() << " marker(s), " << *written
              << " file(s) updated\n";
    return kExitOk;
  }

  // ---- dispatch: sync -------------------------------------------------------
  if (*cmd_sync) {
    auto cfg = keepsync::loadConfig(sync_config_path);
    if (!cfg) {
      printError("sync", cfg.error());
      return kExitUsageOrIo;
    }
    if (sync_bins.empty()) {
      printError("sync", keepsync::Error::make(keepsync::ErrorCode::InvalidArgument,
                                               "at least one input binary is required"));
      return kExitUsageOrIo;
    }
    auto opts = buildScanOptions("", 0, "", &*cfg);
    if (!opts) {
      printError("sync", opts.error());
      return kExitUsageOrIo;
    }
    auto scan = keepsync::scanBinaries(collectBinariesFromArgsOrError(sync_bins), *opts);
    if (!scan) {
      printError("sync", scan.error());
      return kExitUsageOrIo;
    }
    auto resolveOrEmpty = [&](const std::string& p) -> fs::path {
      return p.empty() ? fs::path{} : cfg->resolve(p);
    };
    const fs::path r8_out = resolveOrEmpty(cfg->jni.r8_out);
    const fs::path cmake_out = !sync_cmake_out_override.empty()
                                   ? fs::path(sync_cmake_out_override)
                                   : resolveOrEmpty(cfg->shaders.cmake_out);
    const fs::path header_out = resolveOrEmpty(cfg->shaders.header_out);
    const fs::path spec_out = resolveOrEmpty(cfg->shaders.spec_out);
    const fs::path apple_exp = resolveOrEmpty(cfg->apple.exp_out);
    const fs::path apple_manifest = resolveOrEmpty(cfg->apple.manifest_out);
    const fs::path wasm_rsp = resolveOrEmpty(cfg->wasm.rsp_out);
    const fs::path wasm_manifest = resolveOrEmpty(cfg->wasm.manifest_out);
    const fs::path assets_out = resolveOrEmpty(cfg->assets.manifest_out);
    const fs::path codepoints_out = resolveOrEmpty(cfg->assets.codepoints_out);

    auto written =
        emitAllFromPaths(*scan, r8_out, "", cmake_out, header_out, spec_out, apple_exp,
                         apple_manifest, wasm_rsp, wasm_manifest, assets_out, codepoints_out, &*cfg,
                         sync_define_prefix, sync_cmake_cache_force, sync_allow_empty_markers);
    if (!written) {
      printError("sync", written.error());
      return kExitUsageOrIo;
    }
    std::cout << "keepsync sync: " << scan->markers.size() << " marker(s), " << *written
              << " file(s) updated\n";

    bool failed = false;

    if (sync_prune_shaders) {
      if (cfg->shaders.shader_dir.empty() || cfg->shaders.cache_dir.empty()) {
        printError("sync", keepsync::Error::make(
                               keepsync::ErrorCode::ConfigError,
                               "--prune-shaders requires [shaders] shader_dir and cache_dir"));
        return kExitUsageOrIo;
      }
      const keepsync::ShaderAdapterOptions s_opts = makeShaderAdapterOptions(
          &*cfg, sync_define_prefix, sync_cmake_cache_force, sync_allow_empty_markers);
      const keepsync::ShaderFeatureModel model =
          keepsync::buildShaderFeatureModel(scan->markers, s_opts);
      keepsync::ShaderRebuildOptions r_opts;
      r_opts.source_dir = cfg->resolve(cfg->shaders.shader_dir);
      r_opts.cache_dir = cfg->resolve(cfg->shaders.cache_dir);
      if (!sync_shader_out_dir.empty()) {
        r_opts.output_dir = fs::path(sync_shader_out_dir);
      } else if (!cfg->shaders.output_dir.empty()) {
        r_opts.output_dir = cfg->resolve(cfg->shaders.output_dir);
      } else {
        r_opts.output_dir = !cmake_out.empty() ? cmake_out.parent_path() : r_opts.cache_dir / "out";
      }
      for (const std::string& inc : cfg->shaders.include_dirs) {
        r_opts.include_dirs.push_back(cfg->resolve(inc));
      }
      for (const std::string& inc : sync_shader_include_dirs) {
        r_opts.include_dirs.emplace_back(inc);
      }
      if (!sync_shader_varying_def.empty()) {
        r_opts.varying_def = fs::path(sync_shader_varying_def);
      } else if (!cfg->shaders.varying_def.empty()) {
        r_opts.varying_def = cfg->resolve(cfg->shaders.varying_def);
      }
      r_opts.extra_args = cfg->shaders.extra_args;
      r_opts.preprocessor_cmd = cfg->shaders.preprocessor;
      if (!sync_shader_compiler.empty()) {
        r_opts.compiler = fs::path(sync_shader_compiler);
      } else if (!cfg->shaders.shaderc.empty()) {
        r_opts.compiler = cfg->resolve(cfg->shaders.shaderc);
      }
      if (!r_opts.compiler.empty()) {
        r_opts.kind = keepsync::parseShaderCompilerKind(r_opts.compiler.stem().string());
      }
      if (!cfg->shaders.profiles.empty()) {
        r_opts.profile = cfg->shaders.profiles.front();
      }
      r_opts.prune_dead_outputs = true;
      auto rebuilt = keepsync::pruneAndRebuildShaders(model, s_opts, r_opts);
      if (!rebuilt) {
        printError("sync", rebuilt.error());
        return kExitUsageOrIo;
      }
      std::cout << "keepsync shaders: " << rebuilt->compiled << " compiled, " << rebuilt->cache_hits
                << " cache hit(s), " << rebuilt->pruned << " pruned, " << rebuilt->missing
                << " missing, " << rebuilt->failed << " failed\n";
      if (!rebuilt->ok()) {
        failed = true;
      }
    }

    const fs::path dex_path =
        !sync_verify_dex.empty() ? fs::path(sync_verify_dex) : resolveOrEmpty(cfg->jni.verify_dex);
    const fs::path map_path =
        !sync_mapping.empty() ? fs::path(sync_mapping) : resolveOrEmpty(cfg->jni.mapping);
    if (!dex_path.empty()) {
      auto dex = loadOptionalDex(dex_path);
      if (!dex) {
        printError("sync", dex.error());
        return kExitUsageOrIo;
      }
      auto map = loadOptionalMapping(map_path);
      if (!map) {
        printError("sync", map.error());
        return kExitUsageOrIo;
      }
      keepsync::VerifyOptions v_opts;
      v_opts.strict = cfg->jni.strict;
      v_opts.known_shader_features = toUnorderedShaderFeatures(cfg->shaders.features);
      v_opts.shader_aliases = cfg->shaders.aliases;
      v_opts.shader_feature_aliases = cfg->shaders.feature_aliases;
      auto report =
          keepsync::verifyMarkers(*scan, *dex ? &**dex : nullptr, *map ? &**map : nullptr, v_opts);
      std::cout << keepsync::formatVerifyReport(report, use_color);
      if (!report.passed) {
        failed = true;
      }
    }
    return failed ? kExitCheckFail : kExitOk;
  }

  // ---- dispatch: verify -----------------------------------------------------
  if (*cmd_verify) {
    std::optional<keepsync::Config> cfg;
    if (!verify_config_path.empty()) {
      auto loaded = keepsync::loadConfig(verify_config_path);
      if (!loaded) {
        printError("verify", loaded.error());
        return kExitUsageOrIo;
      }
      cfg = std::move(*loaded);
    }
    auto opts = buildScanOptions("", 0, "", cfg ? &*cfg : nullptr);
    if (!opts) {
      printError("verify", opts.error());
      return kExitUsageOrIo;
    }
    auto scan = keepsync::scanBinaries(toPaths(verify_bins), *opts);
    if (!scan) {
      printError("verify", scan.error());
      return kExitUsageOrIo;
    }
    auto dex = loadOptionalDex(verify_dex);
    if (!dex) {
      printError("verify", dex.error());
      return kExitUsageOrIo;
    }
    auto map = loadOptionalMapping(verify_mapping);
    if (!map) {
      printError("verify", map.error());
      return kExitUsageOrIo;
    }
    keepsync::VerifyOptions v_opts;
    v_opts.strict = verify_strict || (cfg && cfg->jni.strict);
    if (cfg) {
      v_opts.known_shader_features = toUnorderedShaderFeatures(cfg->shaders.features);
      v_opts.shader_aliases = cfg->shaders.aliases;
      v_opts.shader_feature_aliases = cfg->shaders.feature_aliases;
    }
    auto report =
        keepsync::verifyMarkers(*scan, *dex ? &**dex : nullptr, *map ? &**map : nullptr, v_opts);
    std::cout << keepsync::formatVerifyReport(report, use_color);
    return report.passed ? kExitOk : kExitCheckFail;
  }

  // ---- dispatch: explain ----------------------------------------------------
  if (*cmd_explain) {
    const std::vector<fs::path> bins = {fs::path(explain_bin)};
    auto scan = keepsync::scanBinaries(bins);
    if (!scan) {
      printError("explain", scan.error());
      return kExitUsageOrIo;
    }
    const keepsync::BinaryImage* img = scan->primaryImage();
    if (img == nullptr) {
      printError("explain", keepsync::Error::make(keepsync::ErrorCode::FormatError,
                                                  "failed to parse binary '" + explain_bin + "'"));
      return kExitUsageOrIo;
    }
    keepsync::ExplainOptions e_opts;
    if (!explain_objects.empty()) {
      e_opts.objects_dir = explain_objects;
    }
    auto result = keepsync::explainMarkers(*img, *scan, explain_query, e_opts);
    if (!result) {
      printError("explain", result.error());
      return kExitUsageOrIo;
    }
    std::cout << keepsync::formatExplain(*result, use_color);
    return kExitOk;
  }

  // ---- dispatch: diff -------------------------------------------------------
  if (*cmd_diff) {
    const std::vector<fs::path> old_bins = {fs::path(diff_old_bin)};
    const std::vector<fs::path> new_bins = {fs::path(diff_new_bin)};
    auto old_scan = keepsync::scanBinaries(old_bins);
    if (!old_scan) {
      printError("diff", old_scan.error());
      return kExitUsageOrIo;
    }
    auto new_scan = keepsync::scanBinaries(new_bins);
    if (!new_scan) {
      printError("diff", new_scan.error());
      return kExitUsageOrIo;
    }
    const keepsync::BinaryImage* old_img = old_scan->primaryImage();
    const keepsync::BinaryImage* new_img = new_scan->primaryImage();
    if (old_img == nullptr || new_img == nullptr) {
      printError("diff", keepsync::Error::make(keepsync::ErrorCode::FormatError,
                                               "failed to parse one or both input binaries"));
      return kExitUsageOrIo;
    }
    auto old_dex = loadOptionalDex(diff_old_dex);
    if (!old_dex) {
      printError("diff", old_dex.error());
      return kExitUsageOrIo;
    }
    auto new_dex = loadOptionalDex(diff_new_dex);
    if (!new_dex) {
      printError("diff", new_dex.error());
      return kExitUsageOrIo;
    }
    const keepsync::DiffResult diff =
        keepsync::diffBinaries(*old_img, *old_scan, *new_img, *new_scan,
                               *old_dex ? &**old_dex : nullptr, *new_dex ? &**new_dex : nullptr);
    if (diff_markdown) {
      std::cout << keepsync::formatDiffMarkdown(diff);
    } else {
      std::cout << keepsync::formatDiffCli(diff, use_color);
    }
    return kExitOk;
  }

  // ---- dispatch: check ------------------------------------------------------
  if (*cmd_check) {
    auto cfg = keepsync::loadConfig(check_config_path);
    if (!cfg) {
      printError("check", cfg.error());
      return kExitUsageOrIo;
    }
    auto opts = buildScanOptions("", 0, "", &*cfg);
    if (!opts) {
      printError("check", opts.error());
      return kExitUsageOrIo;
    }
    auto scan = keepsync::scanBinaries(toPaths(check_bins), *opts);
    if (!scan) {
      printError("check", scan.error());
      return kExitUsageOrIo;
    }
    const keepsync::BinaryImage* img = scan->primaryImage();
    if (img == nullptr) {
      printError("check", keepsync::Error::make(keepsync::ErrorCode::FormatError,
                                                "no parseable binary image found"));
      return kExitUsageOrIo;
    }
    auto dex = loadOptionalDex(check_dex);
    if (!dex) {
      printError("check", dex.error());
      return kExitUsageOrIo;
    }
    const keepsync::BudgetReport report =
        keepsync::evaluateBudgets(cfg->budgets, *img, *scan, *dex ? &**dex : nullptr);
    std::cout << keepsync::formatBudgetReport(report, use_color);
    return report.passed ? kExitOk : kExitCheckFail;
  }

  // ---- dispatch: report -----------------------------------------------------
  if (*cmd_report) {
    keepsync::ScanOptions opts;
    std::optional<keepsync::Config> cfg;
    if (!report_config_path.empty()) {
      auto loaded = keepsync::loadConfig(report_config_path);
      if (!loaded) {
        printError("report", loaded.error());
        return kExitUsageOrIo;
      }
      cfg = std::move(*loaded);
      opts = keepsync::scanOptionsFromConfig(*cfg);
    }
    auto scan = keepsync::scanBinaries(toPaths(report_bins), opts);
    if (!scan) {
      printError("report", scan.error());
      return kExitUsageOrIo;
    }
    auto dex = loadOptionalDex(report_dex);
    if (!dex) {
      printError("report", dex.error());
      return kExitUsageOrIo;
    }
    const keepsync::BinaryImage* img = scan->primaryImage();
    std::optional<keepsync::BudgetReport> budgets;
    if (cfg && img != nullptr && !cfg->budgets.empty()) {
      budgets = keepsync::evaluateBudgets(cfg->budgets, *img, *scan, *dex ? &**dex : nullptr);
    }
    const std::string html = keepsync::renderHtmlReport(*scan, img, *dex ? &**dex : nullptr,
                                                        budgets ? &*budgets : nullptr);
    if (auto w = keepsync::writeFileIfChanged(report_html, html); !w) {
      printError("report", w.error());
      return kExitUsageOrIo;
    }
    if (!report_json.empty()) {
      const std::string json = keepsync::renderJsonReport(*scan, img, *dex ? &**dex : nullptr,
                                                          budgets ? &*budgets : nullptr);
      if (auto w = keepsync::writeFileIfChanged(report_json, json); !w) {
        printError("report", w.error());
        return kExitUsageOrIo;
      }
    }
    std::cout << "keepsync report: wrote " << report_html;
    if (!report_json.empty()) {
      std::cout << " and " << report_json;
    }
    std::cout << "\n";
    return kExitOk;
  }

  // ---- dispatch: init -------------------------------------------------------
  if (*cmd_init) {
    const std::string_view preset = defaultPresetName(init_preset);
    const std::string content = keepsync::generateDefaultConfig(preset);
    auto r = keepsync::writeFileIfChanged(init_out, content);
    if (!r) {
      printError("init", r.error());
      return kExitUsageOrIo;
    }
    std::cout << "keepsync init: " << (*r ? "wrote " : "up-to-date ") << init_out
              << " (preset=" << preset << ")\n";
    return kExitOk;
  }

  return kExitOk;
}
