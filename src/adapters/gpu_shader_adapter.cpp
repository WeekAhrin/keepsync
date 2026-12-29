#include "keepsync/adapters/gpu_shader_adapter.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <map>
#include <set>
#include <unordered_set>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include "keepsync/adapters/adapter_util.hpp"
#include "keepsync/base/hash.hpp"

namespace keepsync {

  namespace fs = std::filesystem;

  namespace {

    constexpr std::string_view kWildcard = "*";

    std::vector<std::string> toSortedVector(const std::set<std::string>& s) {
      return {s.begin(), s.end()};
    }

    std::string shaderIdent(std::string_view shader) {
      return toMacroIdent(shader);
    }

    std::vector<std::string> allFeatures(const ShaderFeatureSet& s) {
      std::set<std::string> all(s.active.begin(), s.active.end());
      all.insert(s.inactive.begin(), s.inactive.end());
      return toSortedVector(all);
    }

    bool isActive(const ShaderFeatureSet& s, const std::string& feature) {
      return std::binary_search(s.active.begin(), s.active.end(), feature);
    }

    std::string banner(const ShaderAdapterOptions& options, std::string_view comment) {
      std::string out;
      if (!options.banner.empty()) {
        out += std::string(comment) + " " + options.banner + "\n";
      }
      return out;
    }

    std::string joinList(const std::vector<std::string>& values, char sep) {
      std::string out;
      for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) {
          out.push_back(sep);
        }
        out += values[i];
      }
      return out;
    }

    // --- stage inference ------------------------------------------------------
    enum class Stage { Unknown, Vertex, Fragment, Compute };

    Stage inferStage(const fs::path& source, std::string_view stem) {
      if (stem.starts_with("vs_")) {
        return Stage::Vertex;
      }
      if (stem.starts_with("fs_")) {
        return Stage::Fragment;
      }
      if (stem.starts_with("cs_")) {
        return Stage::Compute;
      }
      const std::string ext = toLowerAscii(source.extension().string());
      if (ext == ".vert") {
        return Stage::Vertex;
      }
      if (ext == ".frag") {
        return Stage::Fragment;
      }
      if (ext == ".comp") {
        return Stage::Compute;
      }
      return Stage::Unknown;
    }

    std::string_view stageShortName(Stage stage) noexcept {
      switch (stage) {
        case Stage::Vertex:
          return "vs";
        case Stage::Fragment:
          return "fs";
        case Stage::Compute:
          return "cs";
        case Stage::Unknown:
          return "";
      }
      return "";
    }

    std::uint64_t currentProcessId() noexcept {
#if defined(_WIN32)
      return static_cast<std::uint64_t>(_getpid());
#else
      return static_cast<std::uint64_t>(getpid());
#endif
    }

    std::string expandPreprocessorToken(std::string_view token,
                                        const fs::path& input,
                                        const fs::path& output,
                                        std::string_view stage,
                                        std::string_view shader_stem) {
      std::string out;
      out.reserve(token.size());
      const std::string input_str = input.string();
      const std::string output_str = output.string();
      const std::string dir_str = input.parent_path().string();
      std::size_t pos = 0;
      while (pos < token.size()) {
        const std::string_view rem = token.substr(pos);
        if (rem.starts_with("{input}")) {
          out += input_str;
          pos += 7;
        } else if (rem.starts_with("{output}")) {
          out += output_str;
          pos += 8;
        } else if (rem.starts_with("{stage}")) {
          out += stage;
          pos += 7;
        } else if (rem.starts_with("{shader}")) {
          out += shader_stem;
          pos += 8;
        } else if (rem.starts_with("{dir}")) {
          out += dir_str;
          pos += 5;
        } else {
          out.push_back(token[pos]);
          ++pos;
        }
      }
      return out;
    }

    struct TempFileGuard {
      fs::path path;
      ~TempFileGuard() {
        if (!path.empty()) {
          std::error_code ec;
          fs::remove(path, ec);
        }
      }
    };

    std::string_view hostPlatform() {
#if defined(_WIN32)
      return "windows";
#elif defined(__APPLE__)
      return "osx";
#else
      return "linux";
#endif
    }

    std::string_view defaultCompilerExecutable(ShaderCompilerKind kind) {
      switch (kind) {
        case ShaderCompilerKind::BgfxShaderc:
          return "shaderc";
        case ShaderCompilerKind::Glslc:
          return "glslc";
        case ShaderCompilerKind::Glslang:
          return "glslangValidator";
        case ShaderCompilerKind::Dxc:
          return "dxc";
      }
      return "shaderc";
    }

    // --- include scanning (for cache-key hashing) -----------------------------
    void collectIncludes(const fs::path& file,
                         const std::vector<fs::path>& search_dirs,
                         std::set<fs::path>& visited,
                         int depth) {
      if (depth > 16) {
        return;
      }
      auto content = readFileToString(file);
      if (!content) {
        return;
      }
      std::string_view text(*content);
      while (!text.empty()) {
        const std::size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        const std::size_t hash = line.find_first_not_of(" \t");
        if (hash == std::string_view::npos || line[hash] != '#') {
          continue;
        }
        line.remove_prefix(hash + 1);
        const std::size_t kw = line.find_first_not_of(" \t");
        if (kw == std::string_view::npos || !line.substr(kw).starts_with("include")) {
          continue;
        }
        line.remove_prefix(kw + 7);
        const std::size_t open = line.find_first_of("\"<");
        if (open == std::string_view::npos) {
          continue;
        }
        const char close_ch = line[open] == '"' ? '"' : '>';
        const std::size_t close = line.find(close_ch, open + 1);
        if (close == std::string_view::npos) {
          continue;
        }
        const fs::path rel(std::string(line.substr(open + 1, close - open - 1)));
        std::vector<fs::path> candidates;
        candidates.push_back(file.parent_path() / rel);
        for (const fs::path& dir : search_dirs) {
          candidates.push_back(dir / rel);
        }
        for (const fs::path& cand : candidates) {
          std::error_code ec;
          if (fs::is_regular_file(cand, ec)) {
            const fs::path canon = fs::weakly_canonical(cand, ec);
            if (visited.insert(ec ? cand : canon).second) {
              collectIncludes(cand, search_dirs, visited, depth + 1);
            }
            break;
          }
        }
      }
    }

  }  // namespace

  std::map<std::string, std::string> defaultShaderAliases() {
    return {};
  }

  std::string normalizeShaderName(std::string_view name, const ShaderAdapterOptions& options) {
    std::string text = trimAscii(name);
    if (text.empty() || text == kWildcard) {
      return std::string(kWildcard);
    }
    std::replace(text.begin(), text.end(), '\\', '/');
    if (const std::size_t slash = text.rfind('/'); slash != std::string::npos) {
      text.erase(0, slash + 1);
    }
    static constexpr std::string_view kExts[] = {".spv",  ".bin",  ".sc",   ".frag",
                                                 ".vert", ".comp", ".glsl", ".hlsl"};
    for (bool changed = true; changed;) {
      changed = false;
      for (std::string_view ext : kExts) {
        if (text.size() > ext.size() && toLowerAscii(text).ends_with(ext)) {
          text.resize(text.size() - ext.size());
          changed = true;
        }
      }
    }
    if (auto it = options.aliases.find(toLowerAscii(text)); it != options.aliases.end()) {
      return it->second;
    }
    return text;
  }

  std::string normalizeShaderFeature(std::string_view feature,
                                     const ShaderAdapterOptions& options) {
    std::string text = trimAscii(feature);
    if (text == kWildcard) {
      return {};
    }
    std::string upper = toUpperAscii(text);
    for (const std::string& prefix : options.strip_feature_prefixes) {
      const std::string up = toUpperAscii(prefix);
      if (!up.empty() && upper.starts_with(up) && upper.size() > up.size()) {
        upper.erase(0, up.size());
        break;
      }
    }
    return toMacroIdent(upper);
  }

  ShaderFeatureModel buildShaderFeatureModel(std::span<const MarkerRecord> markers,
                                             const ShaderAdapterOptions& options) {
    std::map<std::string, std::set<std::string>> specific;
    std::map<std::string, std::set<std::string>> aliases;
    std::set<std::string> live;
    std::set<std::string> wildcard;

    auto applyFeatureAlias = [&](const std::string& shader, const std::string& feat) {
      if (feat.empty()) {
        return feat;
      }
      if (auto sit = options.feature_aliases.find(shader); sit != options.feature_aliases.end()) {
        if (auto fit = sit->second.find(feat); fit != sit->second.end()) {
          return normalizeShaderFeature(fit->second, options);
        }
      }
      for (const auto& [k, tbl] : options.feature_aliases) {
        if (normalizeShaderName(k, options) == shader) {
          if (auto fit = tbl.find(feat); fit != tbl.end()) {
            return normalizeShaderFeature(fit->second, options);
          }
        }
      }
      return feat;
    };

    bool saw_shader_marker = false;
    for (const MarkerRecord& m : markers) {
      if (m.domain != MarkerDomain::Shader) {
        continue;
      }
      saw_shader_marker = true;
      const std::string shader = normalizeShaderName(m.target, options);
      const std::string feature =
          applyFeatureAlias(shader, normalizeShaderFeature(m.symbol, options));
      if (shader == kWildcard) {
        if (!feature.empty()) {
          wildcard.insert(feature);
        }
        continue;
      }
      live.insert(shader);
      auto& feats = specific[shader];
      if (!feature.empty()) {
        feats.insert(feature);
      }
      const std::string raw = trimAscii(m.target);
      if (raw != shader && !raw.empty() && raw.find_first_of("/\\.") == std::string::npos) {
        aliases[shader].insert(raw);
      }
    }

    std::map<std::string, std::set<std::string>> universe;
    std::set<std::string> universe_all;
    for (const auto& [key, feats] : options.known_features) {
      const std::string shader = normalizeShaderName(key, options);
      for (const std::string& f : feats) {
        const std::string nf = applyFeatureAlias(shader, normalizeShaderFeature(f, options));
        if (!nf.empty()) {
          universe[shader].insert(nf);
        }
      }
    }
    if (!saw_shader_marker && !options.allow_empty_markers && !universe.empty()) {
      for (const auto& [shader, feats] : universe) {
        if (shader == kWildcard) {
          wildcard.insert(feats.begin(), feats.end());
          continue;
        }
        live.insert(shader);
        specific[shader].insert(feats.begin(), feats.end());
      }
    }
    if (auto it = universe.find(std::string(kWildcard)); it != universe.end()) {
      universe_all = it->second;
      universe.erase(it);
    }

    std::set<std::string> names;
    for (const auto& [name, unused] : specific) {
      names.insert(name);
    }
    for (const auto& [name, unused] : universe) {
      names.insert(name);
    }

    ShaderFeatureModel model;
    std::set<std::string> global_active(wildcard);
    std::set<std::string> global_universe(wildcard);
    global_universe.insert(universe_all.begin(), universe_all.end());

    for (const std::string& name : names) {
      ShaderFeatureSet set;
      set.shader = name;
      set.live = live.contains(name);
      std::set<std::string> active = wildcard;
      if (auto it = specific.find(name); it != specific.end()) {
        active.insert(it->second.begin(), it->second.end());
      }
      std::set<std::string> known = universe_all;
      if (auto it = universe.find(name); it != universe.end()) {
        known.insert(it->second.begin(), it->second.end());
      }
      // Dead shaders have no active features at all.
      if (!set.live) {
        active.clear();
      }
      std::set<std::string> inactive;
      for (const std::string& f : known) {
        if (!active.contains(f)) {
          inactive.insert(f);
        }
      }
      set.active = toSortedVector(active);
      set.inactive = toSortedVector(inactive);
      if (auto it = aliases.find(name); it != aliases.end()) {
        set.aliases = toSortedVector(it->second);
      }
      global_active.insert(active.begin(), active.end());
      global_universe.insert(active.begin(), active.end());
      global_universe.insert(known.begin(), known.end());
      model.shaders.push_back(std::move(set));
    }

    std::set<std::string> global_inactive;
    for (const std::string& f : global_universe) {
      if (!global_active.contains(f)) {
        global_inactive.insert(f);
      }
    }
    model.global_active = toSortedVector(global_active);
    model.global_inactive = toSortedVector(global_inactive);
    return model;
  }

  std::string renderShaderCMake(const ShaderFeatureModel& model,
                                const ShaderAdapterOptions& options) {
    const std::string& p = options.define_prefix;
    std::string out = banner(options, "#");
    out += "# Feed into shader compilation: ${" + p + "<SHADER>_DEFINES} (semicolon list).\n\n";

    std::vector<std::string> live;
    for (const ShaderFeatureSet& s : model.shaders) {
      if (s.live) {
        live.push_back(s.shader);
      }
    }
    out += "set(" + p + "LIVE_SHADERS \"" + joinList(live, ';') + "\")\n\n";

    out += "# Global feature switches (ON when live in any shader)\n";
    for (const std::string& f : model.global_active) {
      if (options.cmake_cache_force) {
        out += "set(" + p + f + " ON CACHE BOOL \"Auto-synced by KeepSync\" FORCE)\n";
      } else {
        out += "set(" + p + f + " ON)\n";
      }
    }
    for (const std::string& f : model.global_inactive) {
      if (options.cmake_cache_force) {
        out += "set(" + p + f + " OFF CACHE BOOL \"Auto-synced by KeepSync\" FORCE)\n";
      } else {
        out += "set(" + p + f + " OFF)\n";
      }
    }

    for (const ShaderFeatureSet& s : model.shaders) {
      const std::string id = shaderIdent(s.shader);
      out += "\n# " + s.shader + (s.live ? "" : " (not live)") + "\n";
      out += "set(" + p + "LIVE_" + id + (s.live ? " ON" : " OFF") + ")\n";
      std::vector<std::string> defines;
      for (const std::string& f : allFeatures(s)) {
        const bool on = isActive(s, f);
        out += "set(" + p + id + "_" + f + (on ? " ON" : " OFF") + ")\n";
        defines.push_back(p + f + (on ? "=1" : "=0"));
      }
      out += "set(" + p + id + "_DEFINES \"" + joinList(defines, ';') + "\")\n";
    }
    return out;
  }

  std::string renderShaderHeader(const ShaderFeatureModel& model,
                                 const ShaderAdapterOptions& options) {
    const std::string& p = options.define_prefix;
    std::string out =
        "#ifndef KEEPSYNC_SHADER_FEATURES_H_\n#define KEEPSYNC_SHADER_FEATURES_H_\n\n";
    if (!options.banner.empty()) {
      out += "/* " + options.banner + " */\n\n";
    }
    out += "/* Global feature switches */\n";
    for (const std::string& f : model.global_active) {
      out += "#define " + p + f + " 1\n";
    }
    for (const std::string& f : model.global_inactive) {
      out += "#define " + p + f + " 0\n";
    }
    for (const ShaderFeatureSet& s : model.shaders) {
      const std::string id = shaderIdent(s.shader);
      out += "\n/* " + s.shader + " */\n";
      out += "#define " + p + "LIVE_" + id + (s.live ? " 1\n" : " 0\n");
      for (const std::string& f : allFeatures(s)) {
        out += "#define " + p + id + "_" + f + (isActive(s, f) ? " 1\n" : " 0\n");
      }
    }
    out += "\n#endif /* KEEPSYNC_SHADER_FEATURES_H_ */\n";
    return out;
  }

  std::string renderShaderSpecManifest(const ShaderFeatureModel& model,
                                       const ShaderAdapterOptions& options) {
    using nlohmann::json;
    const std::string& p = options.define_prefix;
    json root;
    root["schema"] = "keepsync.shader-features/1";
    root["spirv"] = {{"true_op", "OpSpecConstantTrue"}, {"false_op", "OpSpecConstantFalse"}};
    root["define_prefix"] = p;
    root["global_active"] = model.global_active;
    root["global_inactive"] = model.global_inactive;
    json shaders = json::array();
    for (const ShaderFeatureSet& s : model.shaders) {
      json js;
      js["name"] = s.shader;
      js["live"] = s.live;
      js["aliases"] = s.aliases;
      json feats = json::array();
      std::uint32_t id = options.spec_id_base;
      for (const std::string& f : allFeatures(s)) {
        const bool on = isActive(s, f);
        json jf;
        jf["name"] = f;
        jf["define"] = p + f;
        jf["active"] = on;
        jf["spec_constant_id"] = id;
        jf["spirv_op"] = on ? "OpSpecConstantTrue" : "OpSpecConstantFalse";
        jf["glsl"] = "layout(constant_id = " + std::to_string(id) + ") const bool " + p + f +
                     (on ? " = true;" : " = false;");
        feats.push_back(std::move(jf));
        ++id;
      }
      js["features"] = std::move(feats);
      shaders.push_back(std::move(js));
    }
    root["shaders"] = std::move(shaders);
    return root.dump(2) + "\n";
  }

  Result<std::size_t> emitShaderFeatureFiles(const ShaderFeatureModel& model,
                                             const ShaderEmitPaths& paths,
                                             const ShaderAdapterOptions& options) {
    std::size_t written = 0;
    auto write = [&](const fs::path& path, auto&& render) -> Result<void> {
      if (path.empty()) {
        return {};
      }
      auto r = writeFileIfChanged(path, render());
      if (!r) {
        return std::unexpected(r.error());
      }
      written += *r ? 1 : 0;
      return {};
    };
    if (auto r = write(paths.cmake_out, [&] { return renderShaderCMake(model, options); }); !r) {
      return std::unexpected(r.error());
    }
    if (auto r = write(paths.header_out, [&] { return renderShaderHeader(model, options); }); !r) {
      return std::unexpected(r.error());
    }
    if (auto r = write(paths.spec_out, [&] { return renderShaderSpecManifest(model, options); });
        !r) {
      return std::unexpected(r.error());
    }
    return written;
  }

  // ---------------------------------------------------------------------------
  // Cache + rebuild
  // ---------------------------------------------------------------------------
  std::string_view shaderCompilerName(ShaderCompilerKind kind) noexcept {
    switch (kind) {
      case ShaderCompilerKind::BgfxShaderc:
        return "shaderc";
      case ShaderCompilerKind::Glslc:
        return "glslc";
      case ShaderCompilerKind::Glslang:
        return "glslang";
      case ShaderCompilerKind::Dxc:
        return "dxc";
    }
    return "shaderc";
  }

  ShaderCompilerKind parseShaderCompilerKind(std::string_view name) noexcept {
    const std::string n = toLowerAscii(name);
    if (n == "glslc") {
      return ShaderCompilerKind::Glslc;
    }
    if (n == "glslang" || n == "glslangvalidator") {
      return ShaderCompilerKind::Glslang;
    }
    if (n == "dxc") {
      return ShaderCompilerKind::Dxc;
    }
    return ShaderCompilerKind::BgfxShaderc;
  }

  std::string_view shaderBuildStatusName(ShaderBuildStatus status) noexcept {
    switch (status) {
      case ShaderBuildStatus::CacheHit:
        return "cache_hit";
      case ShaderBuildStatus::Compiled:
        return "compiled";
      case ShaderBuildStatus::Pruned:
        return "pruned";
      case ShaderBuildStatus::MissingSource:
        return "missing_source";
      case ShaderBuildStatus::Failed:
        return "failed";
      case ShaderBuildStatus::DryRun:
        return "dry_run";
    }
    return "failed";
  }

  std::vector<std::string> buildShaderCompilerArgs(const fs::path& compiler,
                                                   const fs::path& source,
                                                   const fs::path& output,
                                                   const ShaderFeatureSet& shader,
                                                   const ShaderAdapterOptions& adapter,
                                                   const ShaderRebuildOptions& rebuild) {
    std::vector<std::string> defines;
    for (const std::string& f : allFeatures(shader)) {
      defines.push_back(adapter.define_prefix + f + (isActive(shader, f) ? "=1" : "=0"));
    }
    const Stage stage = inferStage(source, shader.shader);

    std::vector<std::string> args;
    args.push_back(compiler.string());

    switch (rebuild.kind) {
      case ShaderCompilerKind::BgfxShaderc: {
        args.insert(args.end(), {"-f", source.string(), "-o", output.string()});
        if (stage != Stage::Unknown) {
          args.push_back("--type");
          args.push_back(stage == Stage::Vertex     ? "vertex"
                         : stage == Stage::Fragment ? "fragment"
                                                    : "compute");
        }
        args.push_back("--platform");
        args.push_back(rebuild.platform.empty() ? std::string(hostPlatform()) : rebuild.platform);
        args.push_back("-p");
        args.push_back(rebuild.profile);
        for (const fs::path& inc : rebuild.include_dirs) {
          args.push_back("-i");
          args.push_back(inc.string());
        }
        if (!rebuild.varying_def.empty()) {
          args.push_back("--varyingdef");
          args.push_back(rebuild.varying_def.string());
        }
        if (!defines.empty()) {
          args.push_back("--define");
          args.push_back(joinList(defines, ';'));
        }
        break;
      }
      case ShaderCompilerKind::Glslc: {
        if (stage != Stage::Unknown) {
          args.push_back(stage == Stage::Vertex     ? "-fshader-stage=vertex"
                         : stage == Stage::Fragment ? "-fshader-stage=fragment"
                                                    : "-fshader-stage=compute");
        }
        if (rebuild.profile.starts_with("vulkan") || rebuild.profile.starts_with("opengl")) {
          args.push_back("--target-env=" + rebuild.profile);
        }
        for (const std::string& d : defines) {
          args.push_back("-D" + d);
        }
        for (const fs::path& inc : rebuild.include_dirs) {
          args.push_back("-I" + inc.string());
        }
        args.insert(args.end(), {"-o", output.string(), source.string()});
        break;
      }
      case ShaderCompilerKind::Glslang: {
        args.push_back("-V");
        if (stage != Stage::Unknown) {
          args.push_back("-S");
          args.push_back(stage == Stage::Vertex     ? "vert"
                         : stage == Stage::Fragment ? "frag"
                                                    : "comp");
        }
        for (const std::string& d : defines) {
          args.push_back("-D" + d);
        }
        for (const fs::path& inc : rebuild.include_dirs) {
          args.push_back("-I" + inc.string());
        }
        args.insert(args.end(), {"-o", output.string(), source.string()});
        break;
      }
      case ShaderCompilerKind::Dxc: {
        args.push_back("-spirv");
        std::string model = rebuild.profile == "spirv" ? "6_0" : rebuild.profile;
        if (model.find('_') != std::string::npos && !model.starts_with("vs_") &&
            !model.starts_with("ps_") && !model.starts_with("cs_")) {
          const char* prefix = stage == Stage::Vertex    ? "vs_"
                               : stage == Stage::Compute ? "cs_"
                                                         : "ps_";
          model = prefix + model;
        }
        args.push_back("-T");
        args.push_back(model);
        args.push_back("-E");
        args.push_back("main");
        for (const std::string& d : defines) {
          args.push_back("-D");
          args.push_back(d);
        }
        for (const fs::path& inc : rebuild.include_dirs) {
          args.push_back("-I");
          args.push_back(inc.string());
        }
        args.insert(args.end(), {"-Fo", output.string(), source.string()});
        break;
      }
    }
    args.insert(args.end(), rebuild.extra_args.begin(), rebuild.extra_args.end());
    return args;
  }

  namespace {

    std::string computeCacheKey(const fs::path& source,
                                const fs::path& compiler,
                                const ShaderFeatureSet& shader,
                                const ShaderAdapterOptions& adapter,
                                const ShaderRebuildOptions& rebuild,
                                const std::string& source_text) {
      std::string material = "keepsync-shader-cache-v1";
      material.push_back('\0');
      auto add = [&](std::string_view s) {
        material.append(s);
        material.push_back('\0');
      };
      add(shaderCompilerName(rebuild.kind));
      add(rebuild.profile);
      add(rebuild.platform);
      add(compiler.filename().string());
      {
        std::error_code ec;
        if (fs::is_regular_file(compiler, ec)) {
          add(std::to_string(fs::file_size(compiler, ec)));
        }
      }
      add(shader.shader);
      for (const std::string& f : allFeatures(shader)) {
        add(adapter.define_prefix + f + (isActive(shader, f) ? "=1" : "=0"));
      }
      for (const std::string& a : rebuild.extra_args) {
        add(a);
      }
      if (!rebuild.preprocessor_cmd.empty()) {
        add("preproc");
        for (const std::string& p : rebuild.preprocessor_cmd) {
          add(p);
        }
      }
      material += "\x1f";
      std::set<fs::path> includes;
      std::vector<fs::path> search = rebuild.include_dirs;
      collectIncludes(source, search, includes, 0);
      if (!rebuild.varying_def.empty()) {
        includes.insert(rebuild.varying_def);
      }
      material += source_text;
      for (const fs::path& inc : includes) {
        if (auto text = readFileToString(inc)) {
          material.push_back('\0');
          material += *text;
        }
      }
      return blake3Hex(std::string_view(material));
    }

  }  // namespace

  Result<ShaderRebuildReport> pruneAndRebuildShaders(const ShaderFeatureModel& model,
                                                     const ShaderAdapterOptions& adapter,
                                                     const ShaderRebuildOptions& rebuild) {
    std::error_code ec;
    if (rebuild.source_dir.empty() || !fs::is_directory(rebuild.source_dir, ec)) {
      return makeError(ErrorCode::NotFound,
                       "shader source dir '" + rebuild.source_dir.string() + "' does not exist");
    }
    if (rebuild.output_dir.empty() || rebuild.cache_dir.empty()) {
      return makeError(ErrorCode::InvalidArgument, "shader output_dir and cache_dir are required");
    }

    // Catalog of shader sources by stem (deterministic: sorted paths, first wins).
    std::set<std::string> exts;
    for (const std::string& e : rebuild.source_extensions) {
      exts.insert(toLowerAscii(e));
    }
    std::vector<fs::path> files;
    for (fs::recursive_directory_iterator it(rebuild.source_dir, ec), end; !ec && it != end;
         it.increment(ec)) {
      if (it->is_regular_file(ec) && exts.contains(toLowerAscii(it->path().extension().string()))) {
        files.push_back(it->path());
      }
    }
    std::sort(files.begin(), files.end());
    std::map<std::string, fs::path> catalog;
    for (const fs::path& f : files) {
      catalog.emplace(f.stem().string(), f);
    }

    ShaderRebuildReport report;
    std::optional<fs::path> compiler;
    auto resolveCompiler = [&]() -> Result<fs::path> {
      if (compiler) {
        return *compiler;
      }
      if (!rebuild.compiler.empty()) {
        compiler = rebuild.compiler;
      } else if (auto found = findExecutable(defaultCompilerExecutable(rebuild.kind))) {
        compiler = *found;
      } else if (rebuild.dry_run) {
        compiler = fs::path(defaultCompilerExecutable(rebuild.kind));
      } else {
        return makeError(ErrorCode::NotFound,
                         "shader compiler '" +
                             std::string(defaultCompilerExecutable(rebuild.kind)) +
                             "' not found on PATH (use --compiler)");
      }
      return *compiler;
    };

    if (!rebuild.dry_run) {
      fs::create_directories(rebuild.cache_dir, ec);
      if (ec) {
        return makeError(
            ErrorCode::CacheError,
            "cannot create cache dir '" + rebuild.cache_dir.string() + "': " + ec.message());
      }
    }

    for (const ShaderFeatureSet& shader : model.shaders) {
      ShaderBuildEntry entry;
      entry.shader = shader.shader;
      entry.output = rebuild.output_dir / (shader.shader + rebuild.output_extension);

      if (!shader.live) {
        if (rebuild.prune_dead_outputs && fs::exists(entry.output, ec)) {
          if (!rebuild.dry_run) {
            fs::remove(entry.output, ec);
          }
          entry.status = rebuild.dry_run ? ShaderBuildStatus::DryRun : ShaderBuildStatus::Pruned;
          entry.message = "no live marker";
          ++report.pruned;
          report.entries.push_back(std::move(entry));
        }
        continue;
      }

      auto src = catalog.find(shader.shader);
      if (src == catalog.end()) {
        entry.status = ShaderBuildStatus::MissingSource;
        entry.message = "no source '" + shader.shader + ".*' under " + rebuild.source_dir.string();
        ++report.missing;
        report.entries.push_back(std::move(entry));
        continue;
      }
      entry.source = src->second;

      auto text = readFileToString(entry.source);
      if (!text) {
        entry.status = ShaderBuildStatus::Failed;
        entry.message = text.error().message;
        ++report.failed;
        report.entries.push_back(std::move(entry));
        continue;
      }

      auto comp = resolveCompiler();
      if (!comp) {
        return std::unexpected(comp.error());
      }

      fs::path compile_input = entry.source;
      std::string hash_source_text = *text;
      TempFileGuard preproc_guard;
      if (!rebuild.preprocessor_cmd.empty() && !rebuild.dry_run) {
        static std::atomic<std::uint64_t> s_preproc_seq{0};
        const std::uint64_t seq = s_preproc_seq.fetch_add(1, std::memory_order_relaxed);
        const fs::path preproc_out =
            rebuild.cache_dir / (shader.shader + "." + std::to_string(currentProcessId()) + "." +
                                 std::to_string(seq) + ".preproc" +
                                 entry.source.extension().string());
        preproc_guard.path = preproc_out;
        std::error_code rm_ec;
        fs::remove(preproc_out, rm_ec);

        const std::string_view stage = stageShortName(inferStage(entry.source, shader.shader));
        std::vector<std::string> preproc_argv;
        preproc_argv.reserve(rebuild.preprocessor_cmd.size());
        for (const std::string& tok : rebuild.preprocessor_cmd) {
          preproc_argv.push_back(
              expandPreprocessorToken(tok, entry.source, preproc_out, stage, shader.shader));
        }

        auto pre_run = runProcess(preproc_argv);
        if (!pre_run || pre_run->exit_code != 0 || !fs::is_regular_file(preproc_out, ec) ||
            fs::file_size(preproc_out, ec) == 0) {
          entry.status = ShaderBuildStatus::Failed;
          entry.message =
              pre_run ? ("preprocessor exit " + std::to_string(pre_run->exit_code) + ": " +
                         pre_run->output)
                      : ("preprocessor failed: " + pre_run.error().message);
          ++report.failed;
          report.entries.push_back(std::move(entry));
          continue;
        }
        auto pre_text = readFileToString(preproc_out);
        if (!pre_text) {
          entry.status = ShaderBuildStatus::Failed;
          entry.message = "cannot read preprocessor output: " + pre_text.error().message;
          ++report.failed;
          report.entries.push_back(std::move(entry));
          continue;
        }
        compile_input = preproc_out;
        hash_source_text = std::move(*pre_text);
      }

      entry.cache_key =
          computeCacheKey(entry.source, *comp, shader, adapter, rebuild, hash_source_text);
      const fs::path cached = rebuild.cache_dir / (entry.cache_key + ".bin");

      if (rebuild.dry_run) {
        entry.status = ShaderBuildStatus::DryRun;
        entry.message = (fs::exists(cached, ec) && !rebuild.force) ? "cache hit" : "would compile";
        report.entries.push_back(std::move(entry));
        continue;
      }

      const bool have_cache =
          !rebuild.force && fs::is_regular_file(cached, ec) && fs::file_size(cached, ec) > 0;
      if (!have_cache) {
        fs::path tmp = cached;
        tmp += ".tmp";
        fs::remove(tmp, ec);
        const std::vector<std::string> args =
            buildShaderCompilerArgs(*comp, compile_input, tmp, shader, adapter, rebuild);
        auto run = runProcess(args);
        if (!run || run->exit_code != 0 || !fs::is_regular_file(tmp, ec) ||
            fs::file_size(tmp, ec) == 0) {
          entry.status = ShaderBuildStatus::Failed;
          entry.message = run ? ("exit " + std::to_string(run->exit_code) + ": " + run->output)
                              : run.error().message;
          fs::remove(tmp, ec);
          ++report.failed;
          report.entries.push_back(std::move(entry));
          continue;
        }
        fs::rename(tmp, cached, ec);
        if (ec) {
          fs::remove(cached, ec);
          fs::rename(tmp, cached, ec);
          if (ec) {
            entry.status = ShaderBuildStatus::Failed;
            entry.message = "cannot publish cache entry: " + ec.message();
            fs::remove(tmp, ec);
            ++report.failed;
            report.entries.push_back(std::move(entry));
            continue;
          }
        }
        entry.status = ShaderBuildStatus::Compiled;
      } else {
        entry.status = ShaderBuildStatus::CacheHit;
      }

      auto blob = readFileToString(cached);
      if (!blob) {
        entry.status = ShaderBuildStatus::Failed;
        entry.message = blob.error().message;
      } else if (auto w = writeFileIfChanged(entry.output, *blob); !w) {
        entry.status = ShaderBuildStatus::Failed;
        entry.message = w.error().message;
      }
      switch (entry.status) {
        case ShaderBuildStatus::Compiled:
          ++report.compiled;
          break;
        case ShaderBuildStatus::CacheHit:
          ++report.cache_hits;
          break;
        default:
          ++report.failed;
          break;
      }
      report.entries.push_back(std::move(entry));
    }

    return report;
  }

}  // namespace keepsync
