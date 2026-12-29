#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"

namespace keepsync {

  struct ProjectConfig {
    std::string name;
    std::string version;
  };

  struct ScanConfig {
    // Enabled built-in decoders (currently "ksyn1"). Add project-specific formats via
    // `[[scan.custom_schemas]]`.
    std::vector<std::string> schemas = {"ksyn1"};
    std::vector<CustomSchemaConfig> custom_schemas;
    // 0 = hardware concurrency.
    std::uint32_t threads = 0;
    // Scan the whole file instead of only data/rodata sections.
    bool full_file_fallback = false;
  };

  struct JniConfig {
    std::string r8_out;
    // Path to classes.dex used for bidirectional verification (empty = none).
    std::string verify_dex;
    // `verify_dex = true` (without a path) or a non-empty path enables DEX verification.
    bool verify_dex_enabled = false;
    std::string mapping;
    bool strict = false;
    std::vector<std::string> base_keep_rules;
    // Default JVM class (internal `a/b/C` or dotted `a.b.C`) used as fallback target for `jni`
    // markers and custom JNI schemas with `target_field = -1`. TOML key: `class`.
    std::string target_class;
  };

  struct ShadersConfig {
    std::string cmake_out;
    std::string header_out;
    std::string spec_out;
    std::string define_prefix;
    std::vector<std::string> strip_feature_prefixes;
    bool cmake_cache_force = false;
    bool allow_empty_markers = false;
    std::vector<std::string> profiles;
    std::string shaderc;
    std::string cache_dir;
    std::string shader_dir;
    std::vector<std::string> include_dirs;
    std::string varying_def;
    std::string output_dir;
    std::vector<std::string> extra_args;
    // Optional argv template run before hashing/compiling each shader.
    // Placeholders: {input}, {output}, {stage} (vs/fs/cs), {shader} (stem), {dir} (source dir).
    std::vector<std::string> preprocessor;
    // Short shader alias -> canonical shader stem.
    std::map<std::string, std::string> aliases;
    // Per-shader feature alias map: shader stem -> { raw -> canonical }.
    std::map<std::string, std::map<std::string, std::string>> feature_aliases;
    // shader stem -> known feature names (used by `UNKNOWN_SHADER_FEATURE`).
    std::map<std::string, std::vector<std::string>> features;
  };

  struct AppleConfig {
    std::string exp_out;
    std::string manifest_out;
  };

  struct WasmConfig {
    std::string rsp_out;
    std::string manifest_out;
  };

  struct AssetsConfig {
    std::string manifest_out;
    std::string codepoints_out;
    std::vector<std::string> known_assets;
  };

  struct BudgetsConfig {
    std::optional<std::uint64_t> max_file_bytes;
    std::optional<std::uint64_t> max_text;
    std::optional<std::uint64_t> max_rodata;
    std::optional<std::uint64_t> max_data;
    std::optional<std::uint64_t> max_bss;
    std::optional<std::uint64_t> max_eh_frame;
    std::optional<std::uint64_t> max_dynsym;
    std::optional<std::uint64_t> max_dex_bytes;
    std::optional<std::uint64_t> max_dex_methods;
    // Substring match against defined symbols; `re:<ECMAScript regex>` or `/regex/` for regex.
    std::vector<std::string> forbidden_symbols;
    // `domain:target:symbol` (any part may be `*`), or a bare substring of target/symbol/meta.
    std::vector<std::string> required_markers;

    [[nodiscard]] bool empty() const noexcept {
      return !max_file_bytes && !max_text && !max_rodata && !max_data && !max_bss &&
             !max_eh_frame && !max_dynsym && !max_dex_bytes && !max_dex_methods &&
             forbidden_symbols.empty() && required_markers.empty();
    }
  };

  struct Config {
    ProjectConfig project;
    ScanConfig scan;
    JniConfig jni;
    ShadersConfig shaders;
    AppleConfig apple;
    WasmConfig wasm;
    AssetsConfig assets;
    BudgetsConfig budgets;
    // Path the config was loaded from (empty for parseConfigToml); relative output paths in the
    // config are resolved against its parent directory by `Config::resolve`.
    std::filesystem::path source_path;

    [[nodiscard]] std::filesystem::path resolve(std::string_view relative) const;
  };

  [[nodiscard]] Result<Config> loadConfig(const std::filesystem::path& path);
  [[nodiscard]] Result<Config> parseConfigToml(std::string_view toml_text);

  // Presets: "android", "generic-cpp". Unknown presets fall back to "generic-cpp".
  [[nodiscard]] std::string generateDefaultConfig(std::string_view preset);

  // Parses "4096", "512KB", "4MiB", "1.5MiB" into bytes. Returns nullopt on malformed input.
  [[nodiscard]] std::optional<std::uint64_t> parseByteSize(std::string_view text);

}  // namespace keepsync
