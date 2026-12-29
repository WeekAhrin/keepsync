#include "keepsync/base/config.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>

#include <toml++/toml.hpp>

namespace keepsync {
  namespace {

    std::string trimAscii(std::string_view sv) {
      std::size_t start = 0;
      while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start])) != 0) {
        ++start;
      }
      std::size_t end = sv.size();
      while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1])) != 0) {
        --end;
      }
      return std::string(sv.substr(start, end - start));
    }

    std::string toLowerAscii(std::string_view sv) {
      std::string out;
      out.reserve(sv.size());
      for (char ch : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
      }
      return out;
    }

    std::string normalizeSchemaName(std::string_view raw) {
      return toLowerAscii(trimAscii(raw));
    }

    std::string unescapePrefixNul(std::string_view raw) {
      std::string out;
      out.reserve(raw.size());
      for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size() && raw[i + 1] == '0') {
          out.push_back('\0');
          ++i;
        } else {
          out.push_back(raw[i]);
        }
      }
      return out;
    }

    bool readOptionalString(const toml::table& tbl,
                            std::string_view key,
                            std::string& out,
                            Error& err,
                            std::string_view section) {
      const auto* node = tbl.get(key);
      if (!node) {
        return true;
      }
      if (auto val = node->value<std::string>()) {
        out = *val;
        return true;
      }
      err = Error::make(ErrorCode::ConfigError,
                        std::string(section) + "." + std::string(key) + " must be a string");
      return false;
    }

    bool readOptionalBool(const toml::table& tbl,
                          std::string_view key,
                          bool& out,
                          Error& err,
                          std::string_view section) {
      const auto* node = tbl.get(key);
      if (!node) {
        return true;
      }
      if (auto val = node->value<bool>()) {
        out = *val;
        return true;
      }
      err = Error::make(ErrorCode::ConfigError,
                        std::string(section) + "." + std::string(key) + " must be a boolean");
      return false;
    }

    bool readOptionalU32(const toml::table& tbl,
                         std::string_view key,
                         std::uint32_t& out,
                         Error& err,
                         std::string_view section) {
      const auto* node = tbl.get(key);
      if (!node) {
        return true;
      }
      if (auto val = node->value<std::int64_t>()) {
        if (*val < 0 ||
            static_cast<std::uint64_t>(*val) > std::numeric_limits<std::uint32_t>::max()) {
          err = Error::make(ErrorCode::ConfigError, std::string(section) + "." + std::string(key) +
                                                        " out of range for uint32");
          return false;
        }
        out = static_cast<std::uint32_t>(*val);
        return true;
      }
      err = Error::make(ErrorCode::ConfigError,
                        std::string(section) + "." + std::string(key) + " must be an integer");
      return false;
    }

    bool readOptionalU64OrSize(const toml::table& tbl,
                               std::string_view key,
                               std::optional<std::uint64_t>& out,
                               Error& err,
                               std::string_view section) {
      const auto* node = tbl.get(key);
      if (!node) {
        return true;
      }
      if (auto val = node->value<std::int64_t>()) {
        if (*val < 0) {
          err = Error::make(ErrorCode::ConfigError, std::string(section) + "." + std::string(key) +
                                                        " must be non-negative");
          return false;
        }
        out = static_cast<std::uint64_t>(*val);
        return true;
      }
      if (auto sval = node->value<std::string>()) {
        if (auto parsed = parseByteSize(*sval)) {
          out = *parsed;
          return true;
        }
        err = Error::make(ErrorCode::ConfigError, std::string(section) + "." + std::string(key) +
                                                      " invalid byte size: '" + *sval + "'");
        return false;
      }
      err = Error::make(ErrorCode::ConfigError, std::string(section) + "." + std::string(key) +
                                                    " must be an integer or byte-size string");
      return false;
    }

    bool readOptionalStringArray(const toml::table& tbl,
                                 std::string_view key,
                                 std::vector<std::string>& out,
                                 Error& err,
                                 std::string_view section) {
      const auto* node = tbl.get(key);
      if (!node) {
        return true;
      }
      const auto* arr = node->as_array();
      if (!arr) {
        err = Error::make(ErrorCode::ConfigError,
                          std::string(section) + "." + std::string(key) + " must be an array");
        return false;
      }
      out.clear();
      out.reserve(arr->size());
      for (const auto& elem : *arr) {
        auto val = elem.value<std::string>();
        if (!val) {
          err = Error::make(ErrorCode::ConfigError, std::string(section) + "." + std::string(key) +
                                                        " elements must be strings");
          return false;
        }
        out.push_back(*val);
      }
      return true;
    }

    bool parseCustomSchema(const toml::table& tbl, CustomSchemaConfig& out, Error& err) {
      if (!readOptionalString(tbl, "name", out.name, err, "scan.custom_schemas") ||
          !readOptionalString(tbl, "prefix", out.prefix, err, "scan.custom_schemas")) {
        return false;
      }
      if (out.prefix.empty()) {
        err = Error::make(ErrorCode::ConfigError, "scan.custom_schemas[].prefix must not be empty");
        return false;
      }
      out.prefix = unescapePrefixNul(out.prefix);
      std::string domain_str;
      if (!readOptionalString(tbl, "default_domain", domain_str, err, "scan.custom_schemas")) {
        return false;
      }
      if (!domain_str.empty()) {
        out.default_domain = parseMarkerDomain(toLowerAscii(domain_str));
      }
      std::string delim_str;
      if (!readOptionalString(tbl, "delimiter", delim_str, err, "scan.custom_schemas")) {
        return false;
      }
      if (!delim_str.empty()) {
        if (delim_str == "\\0") {
          out.delimiter = '\0';
        } else if (delim_str.size() == 1) {
          out.delimiter = delim_str[0];
        } else {
          err = Error::make(ErrorCode::ConfigError,
                            "scan.custom_schemas[].delimiter must be a single character or '\\0'");
          return false;
        }
      }
      if (const auto* fc = tbl.get("field_count")) {
        auto val = fc->value<std::int64_t>();
        if (!val || *val < 1 || *val > 16) {
          err = Error::make(ErrorCode::ConfigError,
                            "scan.custom_schemas[].field_count must be in [1, 16]");
          return false;
        }
        out.field_count = static_cast<std::uint8_t>(*val);
      }
      if (const auto* tf = tbl.get("target_field")) {
        auto val = tf->value<std::int64_t>();
        if (!val || *val < -1 || *val > 15) {
          err = Error::make(ErrorCode::ConfigError,
                            "scan.custom_schemas[].target_field must be in [-1, 15]");
          return false;
        }
        out.target_field = static_cast<int>(*val);
      }
      if (const auto* sf = tbl.get("symbol_field")) {
        auto val = sf->value<std::int64_t>();
        if (!val || *val < -1 || *val > 15) {
          err = Error::make(ErrorCode::ConfigError,
                            "scan.custom_schemas[].symbol_field must be in [-1, 15]");
          return false;
        }
        out.symbol_field = static_cast<int>(*val);
      }
      if (const auto* mf = tbl.get("meta_fields")) {
        const auto* arr = mf->as_array();
        if (!arr) {
          err = Error::make(ErrorCode::ConfigError,
                            "scan.custom_schemas[].meta_fields must be an array of integers");
          return false;
        }
        out.meta_fields.clear();
        for (const auto& elem : *arr) {
          auto val = elem.value<std::int64_t>();
          if (!val || *val < 0 || *val > 15) {
            err = Error::make(ErrorCode::ConfigError,
                              "scan.custom_schemas[].meta_fields entries must be in [0, 15]");
            return false;
          }
          out.meta_fields.push_back(static_cast<int>(*val));
        }
      }
      return true;
    }

  }  // namespace

  std::optional<std::uint64_t> parseByteSize(std::string_view text) {
    const std::string s = trimAscii(text);
    if (s.empty()) {
      return std::nullopt;
    }
    std::size_t idx = 0;
    while (idx < s.size() &&
           (std::isdigit(static_cast<unsigned char>(s[idx])) != 0 || s[idx] == '.')) {
      ++idx;
    }
    if (idx == 0) {
      return std::nullopt;
    }
    const std::string num_part = s.substr(0, idx);
    const std::string unit = toLowerAscii(trimAscii(s.substr(idx)));

    std::uint64_t mult = 1;
    if (unit.empty() || unit == "b") {
      mult = 1;
    } else if (unit == "k" || unit == "kb") {
      mult = 1000ULL;
    } else if (unit == "kib") {
      mult = 1024ULL;
    } else if (unit == "m" || unit == "mb") {
      mult = 1000ULL * 1000ULL;
    } else if (unit == "mib") {
      mult = 1024ULL * 1024ULL;
    } else if (unit == "g" || unit == "gb") {
      mult = 1000ULL * 1000ULL * 1000ULL;
    } else if (unit == "gib") {
      mult = 1024ULL * 1024ULL * 1024ULL;
    } else {
      return std::nullopt;
    }

    if (num_part.find('.') != std::string::npos) {
      try {
        std::size_t consumed = 0;
        const double val = std::stod(num_part, &consumed);
        if (consumed != num_part.size() || !std::isfinite(val) || val < 0.0) {
          return std::nullopt;
        }
        const long double scaled = static_cast<long double>(val) * static_cast<long double>(mult);
        if (scaled > static_cast<long double>(std::numeric_limits<std::uint64_t>::max())) {
          return std::nullopt;
        }
        return static_cast<std::uint64_t>(std::llround(scaled));
      } catch (...) {
        return std::nullopt;
      }
    }

    try {
      std::size_t consumed = 0;
      const unsigned long long val = std::stoull(num_part, &consumed);
      if (consumed != num_part.size()) {
        return std::nullopt;
      }
      if (mult > 0 && val > std::numeric_limits<std::uint64_t>::max() / mult) {
        return std::nullopt;
      }
      return static_cast<std::uint64_t>(val) * mult;
    } catch (...) {
      return std::nullopt;
    }
  }

  std::filesystem::path Config::resolve(std::string_view relative) const {
    if (relative.empty()) {
      return {};
    }
    const std::filesystem::path p(relative);
    if (p.is_absolute() || source_path.empty()) {
      return p;
    }
    return source_path.parent_path() / p;
  }

  Result<Config> parseConfigToml(std::string_view toml_text) {
    toml::table root;
    try {
      root = toml::parse(toml_text);
    } catch (const toml::parse_error& e) {
      std::ostringstream oss;
      oss << "TOML parse error at " << e.source().begin.line << ":" << e.source().begin.column
          << ": " << e.description();
      return makeError<Config>(ErrorCode::ConfigError, oss.str());
    }

    Config cfg;
    Error err;

    if (const auto* proj = root["project"].as_table()) {
      if (!readOptionalString(*proj, "name", cfg.project.name, err, "project") ||
          !readOptionalString(*proj, "version", cfg.project.version, err, "project")) {
        return std::unexpected(std::move(err));
      }
    }

    if (const auto* scan = root["scan"].as_table()) {
      if (scan->contains("schemas")) {
        std::vector<std::string> schemas;
        if (!readOptionalStringArray(*scan, "schemas", schemas, err, "scan")) {
          return std::unexpected(std::move(err));
        }
        cfg.scan.schemas.clear();
        for (const auto& s : schemas) {
          const std::string norm = normalizeSchemaName(s);
          if (norm != "ksyn1") {
            return makeError<Config>(
                ErrorCode::ConfigError,
                "unknown scan.schemas entry: '" + s +
                    "' (expected ksyn1; configure custom formats via [[scan.custom_schemas]])");
          }
          if (std::find(cfg.scan.schemas.begin(), cfg.scan.schemas.end(), norm) ==
              cfg.scan.schemas.end()) {
            cfg.scan.schemas.push_back(norm);
          }
        }
      }
      if (const auto* custom_node = scan->get("custom_schemas")) {
        const auto* arr = custom_node->as_array();
        if (!arr) {
          return makeError<Config>(ErrorCode::ConfigError,
                                   "scan.custom_schemas must be an array of tables");
        }
        for (const auto& elem : *arr) {
          const auto* ctbl = elem.as_table();
          if (!ctbl) {
            return makeError<Config>(ErrorCode::ConfigError,
                                     "scan.custom_schemas entries must be tables");
          }
          CustomSchemaConfig ccfg;
          if (!parseCustomSchema(*ctbl, ccfg, err)) {
            return std::unexpected(std::move(err));
          }
          cfg.scan.custom_schemas.push_back(std::move(ccfg));
        }
      }
      if (!readOptionalU32(*scan, "threads", cfg.scan.threads, err, "scan") ||
          !readOptionalBool(*scan, "full_file_fallback", cfg.scan.full_file_fallback, err,
                            "scan")) {
        return std::unexpected(std::move(err));
      }
    }

    if (const auto* jni = root["jni"].as_table()) {
      if (!readOptionalString(*jni, "r8_out", cfg.jni.r8_out, err, "jni") ||
          !readOptionalString(*jni, "mapping", cfg.jni.mapping, err, "jni") ||
          !readOptionalBool(*jni, "strict", cfg.jni.strict, err, "jni") ||
          !readOptionalString(*jni, "class", cfg.jni.target_class, err, "jni") ||
          !readOptionalStringArray(*jni, "base_keep_rules", cfg.jni.base_keep_rules, err, "jni")) {
        return std::unexpected(std::move(err));
      }
      if (const auto* vnode = jni->get("verify_dex")) {
        if (auto bval = vnode->value<bool>()) {
          cfg.jni.verify_dex_enabled = *bval;
        } else if (auto sval = vnode->value<std::string>()) {
          cfg.jni.verify_dex = *sval;
          cfg.jni.verify_dex_enabled = !sval->empty();
        } else {
          return makeError<Config>(ErrorCode::ConfigError,
                                   "jni.verify_dex must be a boolean or file path string");
        }
      }
    }

    if (const auto* shaders = root["shaders"].as_table()) {
      if (!readOptionalString(*shaders, "cmake_out", cfg.shaders.cmake_out, err, "shaders") ||
          !readOptionalString(*shaders, "header_out", cfg.shaders.header_out, err, "shaders") ||
          !readOptionalString(*shaders, "spec_out", cfg.shaders.spec_out, err, "shaders") ||
          !readOptionalString(*shaders, "define_prefix", cfg.shaders.define_prefix, err,
                              "shaders") ||
          !readOptionalStringArray(*shaders, "strip_feature_prefixes",
                                   cfg.shaders.strip_feature_prefixes, err, "shaders") ||
          !readOptionalBool(*shaders, "cmake_cache_force", cfg.shaders.cmake_cache_force, err,
                            "shaders") ||
          !readOptionalBool(*shaders, "allow_empty_markers", cfg.shaders.allow_empty_markers, err,
                            "shaders") ||
          !readOptionalStringArray(*shaders, "profiles", cfg.shaders.profiles, err, "shaders") ||
          !readOptionalString(*shaders, "shaderc", cfg.shaders.shaderc, err, "shaders") ||
          !readOptionalString(*shaders, "cache_dir", cfg.shaders.cache_dir, err, "shaders") ||
          !readOptionalString(*shaders, "shader_dir", cfg.shaders.shader_dir, err, "shaders") ||
          !readOptionalStringArray(*shaders, "include_dirs", cfg.shaders.include_dirs, err,
                                   "shaders") ||
          !readOptionalString(*shaders, "varying_def", cfg.shaders.varying_def, err, "shaders") ||
          !readOptionalString(*shaders, "output_dir", cfg.shaders.output_dir, err, "shaders") ||
          !readOptionalStringArray(*shaders, "extra_args", cfg.shaders.extra_args, err,
                                   "shaders") ||
          !readOptionalStringArray(*shaders, "preprocessor", cfg.shaders.preprocessor, err,
                                   "shaders")) {
        return std::unexpected(std::move(err));
      }
      if (const auto* anode = shaders->get("aliases")) {
        const auto* atbl = anode->as_table();
        if (!atbl) {
          return makeError<Config>(ErrorCode::ConfigError,
                                   "shaders.aliases must be a table of alias = stem");
        }
        for (const auto& [k, v] : *atbl) {
          auto val = v.value<std::string>();
          if (!val) {
            return makeError<Config>(
                ErrorCode::ConfigError,
                "shaders.aliases." + std::string(k.str()) + " must be a string");
          }
          cfg.shaders.aliases.emplace(std::string(k.str()), *val);
        }
      }
      if (const auto* fanode = shaders->get("feature_aliases")) {
        const auto* fatbl = fanode->as_table();
        if (!fatbl) {
          return makeError<Config>(
              ErrorCode::ConfigError,
              "shaders.feature_aliases must be a table of shader -> { raw = canonical }");
        }
        for (const auto& [sk, sv] : *fatbl) {
          const auto* inner = sv.as_table();
          if (!inner) {
            return makeError<Config>(
                ErrorCode::ConfigError,
                "shaders.feature_aliases." + std::string(sk.str()) + " must be a table");
          }
          std::map<std::string, std::string> fmap;
          for (const auto& [fk, fv] : *inner) {
            auto val = fv.value<std::string>();
            if (!val) {
              return makeError<Config>(ErrorCode::ConfigError,
                                       "shaders.feature_aliases." + std::string(sk.str()) + "." +
                                           std::string(fk.str()) + " must be a string");
            }
            fmap.emplace(std::string(fk.str()), *val);
          }
          cfg.shaders.feature_aliases.emplace(std::string(sk.str()), std::move(fmap));
        }
      }
      if (const auto* fnode = shaders->get("features")) {
        const auto* ftbl = fnode->as_table();
        if (!ftbl) {
          return makeError<Config>(ErrorCode::ConfigError,
                                   "shaders.features must be a table of shader -> [features]");
        }
        for (const auto& [k, v] : *ftbl) {
          const auto* arr = v.as_array();
          if (!arr) {
            return makeError<Config>(
                ErrorCode::ConfigError,
                "shaders.features." + std::string(k.str()) + " must be an array of strings");
          }
          std::vector<std::string> feats;
          feats.reserve(arr->size());
          for (const auto& fe : *arr) {
            auto fs = fe.value<std::string>();
            if (!fs) {
              return makeError<Config>(
                  ErrorCode::ConfigError,
                  "shaders.features." + std::string(k.str()) + " entries must be strings");
            }
            feats.push_back(*fs);
          }
          cfg.shaders.features.emplace(std::string(k.str()), std::move(feats));
        }
      }
    }

    if (const auto* apple = root["apple"].as_table()) {
      if (!readOptionalString(*apple, "exp_out", cfg.apple.exp_out, err, "apple") ||
          !readOptionalString(*apple, "manifest_out", cfg.apple.manifest_out, err, "apple")) {
        return std::unexpected(std::move(err));
      }
    }

    if (const auto* wasm = root["wasm"].as_table()) {
      if (!readOptionalString(*wasm, "rsp_out", cfg.wasm.rsp_out, err, "wasm") ||
          !readOptionalString(*wasm, "manifest_out", cfg.wasm.manifest_out, err, "wasm")) {
        return std::unexpected(std::move(err));
      }
    }

    if (const auto* assets = root["assets"].as_table()) {
      if (!readOptionalString(*assets, "manifest_out", cfg.assets.manifest_out, err, "assets") ||
          !readOptionalString(*assets, "codepoints_out", cfg.assets.codepoints_out, err,
                              "assets") ||
          !readOptionalStringArray(*assets, "known_assets", cfg.assets.known_assets, err,
                                   "assets")) {
        return std::unexpected(std::move(err));
      }
    }

    if (const auto* budgets = root["budgets"].as_table()) {
      if (!readOptionalU64OrSize(*budgets, "max_file_bytes", cfg.budgets.max_file_bytes, err,
                                 "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_text", cfg.budgets.max_text, err, "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_rodata", cfg.budgets.max_rodata, err, "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_data", cfg.budgets.max_data, err, "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_bss", cfg.budgets.max_bss, err, "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_eh_frame", cfg.budgets.max_eh_frame, err,
                                 "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_dynsym", cfg.budgets.max_dynsym, err, "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_dex_bytes", cfg.budgets.max_dex_bytes, err,
                                 "budgets") ||
          !readOptionalU64OrSize(*budgets, "max_dex_methods", cfg.budgets.max_dex_methods, err,
                                 "budgets") ||
          !readOptionalStringArray(*budgets, "forbidden_symbols", cfg.budgets.forbidden_symbols,
                                   err, "budgets") ||
          !readOptionalStringArray(*budgets, "required_markers", cfg.budgets.required_markers, err,
                                   "budgets")) {
        return std::unexpected(std::move(err));
      }
    }

    return cfg;
  }

  Result<Config> loadConfig(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
      return makeError<Config>(ErrorCode::NotFound, "failed to open config file: " + path.string());
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    if (ifs.bad()) {
      return makeError<Config>(ErrorCode::IoError, "failed to read config file: " + path.string());
    }
    auto parsed = parseConfigToml(oss.str());
    if (!parsed) {
      return parsed;
    }
    parsed->source_path = path;
    return parsed;
  }

  std::string generateDefaultConfig(std::string_view preset) {
    if (preset == "android") {
      return R"(# KeepSync configuration (preset: android)

[project]
name = "my-android-app"
version = "1.0.0"

[scan]
schemas = ["ksyn1"]
threads = 0
full_file_fallback = false

[jni]
class = "com/example/app/MainActivity"
r8_out = "app/build/generated/keepsync/keepsync-jni.pro"
verify_dex = true
mapping = ""
strict = false
base_keep_rules = [
  "-keepclassmembers class com.example.app.MainActivity { native <methods>; }",
]

[shaders]
cmake_out = "build/keepsync_shader_features.cmake"
header_out = "build/keepsync_shader_features.h"
spec_out = "build/keepsync_shader_spec.json"
profiles = ["spirv15-12"]
shaderc = ""
cache_dir = ".keepsync-cache/shaders"
shader_dir = ""
# include_dirs = ["shaders/include"]
# varying_def = "shaders/varying.def.sc"
# output_dir = "build/shaders"
# extra_args = []
# preprocessor = ["my-preproc", "--stage", "{stage}", "-i", "{input}", "-o", "{output}"]

[apple]
exp_out = ""
manifest_out = ""

[wasm]
rsp_out = ""
manifest_out = ""

[assets]
manifest_out = ""
codepoints_out = ""
known_assets = []

[budgets]
# max_file_bytes = "8MiB"
# max_text = "4MiB"
# max_rodata = "2MiB"
# max_data = "512KiB"
# max_bss = "512KiB"
# max_eh_frame = "512KiB"
# max_dynsym = 512
# max_dex_bytes = "4MiB"
# max_dex_methods = 32768
forbidden_symbols = []
required_markers = []
)";
    }

    return R"(# KeepSync configuration (preset: generic-cpp)

[project]
name = "my-app"
version = "0.1.0"

[scan]
schemas = ["ksyn1"]
threads = 0
full_file_fallback = false

[jni]
r8_out = ""
verify_dex = false
mapping = ""
strict = false
base_keep_rules = []

[shaders]
cmake_out = ""
header_out = ""
spec_out = ""
profiles = []
shaderc = ""
cache_dir = ".keepsync-cache/shaders"
shader_dir = ""
# include_dirs = ["shaders/include"]
# varying_def = "shaders/varying.def.sc"
# output_dir = "build/shaders"
# extra_args = []
# preprocessor = ["my-preproc", "--stage", "{stage}", "-i", "{input}", "-o", "{output}"]

[apple]
exp_out = ""
manifest_out = ""

[wasm]
rsp_out = ""
manifest_out = ""

[assets]
manifest_out = ""
codepoints_out = ""
known_assets = []

[budgets]
# max_file_bytes = "16MiB"
# max_text = "8MiB"
# max_rodata = "4MiB"
# max_data = "1MiB"
# max_bss = "1MiB"
# max_eh_frame = "1MiB"
# max_dynsym = 2048
forbidden_symbols = []
required_markers = []
)";
  }

}  // namespace keepsync
