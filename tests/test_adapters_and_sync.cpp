// Tests for all 5 adapters (jvm_r8, gpu_shader + BLAKE3 cache, apple, wasm,
// asset), write-only-if-changed idempotency, Explainer, Differ (ANSI + Markdown),
// BudgetChecker (pass & fail), and self-contained HTML treemap report.
#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "keepsync/adapters/adapter_util.hpp"
#include "keepsync/adapters/apple_adapter.hpp"
#include "keepsync/adapters/asset_adapter.hpp"
#include "keepsync/adapters/gpu_shader_adapter.hpp"
#include "keepsync/adapters/jvm_r8_adapter.hpp"
#include "keepsync/adapters/wasm_adapter.hpp"
#include "keepsync/base/budget.hpp"
#include "keepsync/base/config.hpp"
#include "keepsync/base/differ.hpp"
#include "keepsync/base/explainer.hpp"
#include "keepsync/base/marker.hpp"
#include "keepsync/base/report.hpp"
#include "keepsync/base/scanner.hpp"
#include "keepsync/formats/format_detector.hpp"
#include "test_support.hpp"

namespace {

  using namespace keepsync::testing_support;

  keepsync::MarkerRecord mk(keepsync::MarkerDomain dom,
                            std::string_view target,
                            std::string_view sym,
                            std::string_view meta = {}) {
    keepsync::MarkerRecord m;
    m.schema = keepsync::MarkerSchema::Ksyn1;
    m.domain = dom;
    m.target = std::string(target);
    m.symbol = std::string(sym);
    m.meta = std::string(meta);
    return m;
  }

  std::vector<keepsync::MarkerRecord> sampleMarkers() {
    return {
        mk(keepsync::MarkerDomain::Jni, "com/example/app/MainActivity", "nativeInit",
           "nativeInit(ILjava/lang/String;[Ljava/lang/String;Z)Z"),
        mk(keepsync::MarkerDomain::Jni, "com/example/app/MainActivity", "nativeRender",
           "nativeRender(IF)V"),
        mk(keepsync::MarkerDomain::Shader, "sdf", "ANIM_BANDS"),
        mk(keepsync::MarkerDomain::Shader, "fs_mtsdf_text", "MTSDF_OUTLINE_RING"),
        mk(keepsync::MarkerDomain::Swift, "ExampleBridge", "exampleStart"),
        mk(keepsync::MarkerDomain::Wasm, "engine", "tick"),
        mk(keepsync::MarkerDomain::Asset, "icon", "U+E5C4"),
        mk(keepsync::MarkerDomain::Asset, "icon", "U+E8B8"),
        mk(keepsync::MarkerDomain::Asset, "textures", "logo"),
    };
  }

  // ---------------------------------------------------------------------------
  // Write-only-if-changed helper
  // ---------------------------------------------------------------------------
  TEST(AdapterUtil, WriteFileIfChangedIsIdempotent) {
    TempDir dir;
    const auto file = dir / "sub" / "out.txt";
    auto w1 = keepsync::writeFileIfChanged(file, "hello");
    ASSERT_TRUE(w1.has_value());
    EXPECT_TRUE(*w1);
    const auto mtime1 = fs::last_write_time(file);

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    auto w2 = keepsync::writeFileIfChanged(file, "hello");
    ASSERT_TRUE(w2.has_value());
    EXPECT_FALSE(*w2);
    EXPECT_EQ(fs::last_write_time(file), mtime1);

    auto w3 = keepsync::writeFileIfChanged(file, "changed");
    ASSERT_TRUE(w3.has_value());
    EXPECT_TRUE(*w3);
    EXPECT_EQ(readText(file), "changed");
  }

  // ---------------------------------------------------------------------------
  // All 5 adapters
  // ---------------------------------------------------------------------------
  TEST(JvmR8Adapter, ConvertsDescriptorsAndEmitsIdempotently) {
    EXPECT_EQ(keepsync::jvmParamsToProguard("(ILjava/lang/String;[Ljava/lang/String;Z)Z"),
              "(int, java.lang.String, java.lang.String[], boolean)");
    EXPECT_EQ(keepsync::jvmReturnToProguard("(IF)Z"), "boolean");
    EXPECT_EQ(keepsync::jvmMethodToProguard("nativeRender", "(IF)V"),
              "void nativeRender(int, float);");

    const auto markers = sampleMarkers();
    keepsync::JvmR8Options opts;
    opts.base_keep_rules = {"-keep class com.example.KeepMe { *; }"};

    TempDir dir;
    const auto out = dir / "keepsync-jni.pro";
    auto w1 = keepsync::emitR8Rules(out, markers, opts);
    ASSERT_TRUE(w1.has_value()) << w1.error().message;
    EXPECT_TRUE(*w1);

    const std::string text = readText(out);
    EXPECT_TRUE(contains(text, "-keep class com.example.app.MainActivity"));
    EXPECT_TRUE(
        contains(text, "boolean nativeInit(int, java.lang.String, java.lang.String[], boolean);"));
    EXPECT_TRUE(contains(text, "void nativeRender(int, float);"));
    EXPECT_TRUE(contains(text, "com.example.KeepMe"));

    auto w2 = keepsync::emitR8Rules(out, markers, opts);
    ASSERT_TRUE(w2.has_value());
    EXPECT_FALSE(*w2);

    // Regression: custom JNI schemas may pack meta as "<name>|<descriptor>".
    keepsync::MarkerRecord rj;
    rj.schema = keepsync::MarkerSchema::Custom;
    rj.domain = keepsync::MarkerDomain::Jni;
    rj.target = "com/example/app/MainActivity";
    rj.symbol = "boolean cancelAllNotifications();";
    rj.meta = "cancelAllNotifications|()Z";
    const std::string rj_rules =
        keepsync::renderR8Rules(keepsync::groupJniMarkers(std::span(&rj, 1), opts), opts);
    EXPECT_TRUE(contains(rj_rules, "boolean cancelAllNotifications();"));
    EXPECT_FALSE(contains(rj_rules, "|"));
  }

  TEST(GpuShaderAdapter, NormalizesAliasesEmitsFilesAndPlansBlake3Cache) {
    const auto markers = sampleMarkers();
    keepsync::ShaderAdapterOptions opts;
    opts.aliases = {{"sdf", "fs_sdf_shapes"}};
    opts.known_features["fs_sdf_shapes"] = {"ANIM_BANDS", "DEAD_BAND"};
    const auto model = keepsync::buildShaderFeatureModel(markers, opts);
    ASSERT_FALSE(model.shaders.empty());

    TempDir dir;
    keepsync::ShaderEmitPaths paths{
        .cmake_out = dir / "keepsync_shader_features.cmake",
        .header_out = dir / "keepsync_shader_features.h",
        .spec_out = dir / "keepsync_shader_spec.json",
    };
    auto r1 = keepsync::emitShaderFeatureFiles(model, paths, opts);
    ASSERT_TRUE(r1.has_value()) << r1.error().message;
    EXPECT_EQ(*r1, 3u);
    EXPECT_TRUE(contains(readText(paths.cmake_out), "ANIM_BANDS"));
    EXPECT_TRUE(contains(readText(paths.header_out), "ANIM_BANDS"));
    EXPECT_TRUE(contains(readText(paths.spec_out), "fs_sdf_shapes"));

    // Idempotent second write.
    auto r2 = keepsync::emitShaderFeatureFiles(model, paths, opts);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(*r2, 0u);

    // BLAKE3 content-addressed rebuild dry-run plan.
    const auto src_dir = dir / "shaders";
    const auto out_dir = dir / "out";
    const auto cache_dir = dir / "cache";
    ASSERT_TRUE(writeText(src_dir / "fs_sdf_shapes.sc", "void main() {}"));
    keepsync::ShaderRebuildOptions rebuild;
    rebuild.source_dir = src_dir;
    rebuild.output_dir = out_dir;
    rebuild.cache_dir = cache_dir;
    rebuild.dry_run = true;
    auto plan = keepsync::pruneAndRebuildShaders(model, opts, rebuild);
    ASSERT_TRUE(plan.has_value()) << plan.error().message;
    bool saw_blake3_key = false;
    for (const auto& entry : plan->entries) {
      if (entry.shader == "fs_sdf_shapes") {
        saw_blake3_key = (entry.cache_key.size() == 64u);
      }
    }
    EXPECT_TRUE(saw_blake3_key);
  }

  TEST(GpuShaderAdapter, FeatureAliasesCacheForceAndEmptyFallback) {
    keepsync::ShaderAdapterOptions opts;
    opts.define_prefix = "APP_SF_";
    opts.strip_feature_prefixes = {"APP_SF_", "KEEPSYNC_SF_"};
    opts.cmake_cache_force = true;
    opts.aliases = {{"mtsdf", "fs_mtsdf_text"}};
    opts.feature_aliases["fs_mtsdf_text"] = {{"OUTLINE_RING", "MTSDF_OUTLINE_RING"}};
    opts.known_features["fs_mtsdf_text"] = {"MTSDF_OUTLINE_RING", "MTSDF_GLOW_SHADOW"};

    keepsync::MarkerRecord m;
    m.schema = keepsync::MarkerSchema::Custom;
    m.domain = keepsync::MarkerDomain::Shader;
    m.target = "mtsdf";
    m.symbol = "OUTLINE_RING";

    const auto model = keepsync::buildShaderFeatureModel(std::span(&m, 1), opts);
    ASSERT_EQ(model.shaders.size(), 1u);
    EXPECT_EQ(model.shaders[0].shader, "fs_mtsdf_text");
    ASSERT_EQ(model.shaders[0].active.size(), 1u);
    EXPECT_EQ(model.shaders[0].active[0], "MTSDF_OUTLINE_RING");
    ASSERT_EQ(model.shaders[0].inactive.size(), 1u);
    EXPECT_EQ(model.shaders[0].inactive[0], "MTSDF_GLOW_SHADOW");

    const std::string cmake = keepsync::renderShaderCMake(model, opts);
    EXPECT_TRUE(contains(
        cmake, "set(APP_SF_MTSDF_OUTLINE_RING ON CACHE BOOL \"Auto-synced by KeepSync\" FORCE)"));
    EXPECT_TRUE(contains(
        cmake, "set(APP_SF_MTSDF_GLOW_SHADOW OFF CACHE BOOL \"Auto-synced by KeepSync\" FORCE)"));

    // Empty markers with allow_empty_markers == false keep all known_features ON.
    const auto fallback = keepsync::buildShaderFeatureModel({}, opts);
    ASSERT_EQ(fallback.shaders.size(), 1u);
    EXPECT_TRUE(fallback.shaders[0].live);
    EXPECT_EQ(fallback.shaders[0].active.size(), 2u);
    EXPECT_TRUE(fallback.shaders[0].inactive.empty());

    // Empty markers with allow_empty_markers == true strip everything OFF.
    opts.allow_empty_markers = true;
    const auto stripped = keepsync::buildShaderFeatureModel({}, opts);
    ASSERT_EQ(stripped.shaders.size(), 1u);
    EXPECT_FALSE(stripped.shaders[0].live);
    EXPECT_TRUE(stripped.shaders[0].active.empty());
    EXPECT_EQ(stripped.shaders[0].inactive.size(), 2u);
  }

  TEST(AppleAdapter, EmitsExpListWithUnderscoreAndManifest) {
    const auto markers = sampleMarkers();
    TempDir dir;
    keepsync::AppleEmitPaths paths{
        .exp_out = dir / "exports.exp",
        .manifest_out = dir / "apple.json",
    };
    auto r1 = keepsync::emitAppleFiles(markers, paths);
    ASSERT_TRUE(r1.has_value()) << r1.error().message;
    EXPECT_EQ(*r1, 2u);
    EXPECT_TRUE(contains(readText(paths.exp_out), "_exampleStart"));
    EXPECT_TRUE(contains(readText(paths.manifest_out), "ExampleBridge"));

    auto r2 = keepsync::emitAppleFiles(markers, paths);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(*r2, 0u);
  }

  TEST(WasmAdapter, EmitsRspAndManifest) {
    const auto markers = sampleMarkers();
    TempDir dir;
    keepsync::WasmEmitPaths paths{
        .rsp_out = dir / "exports.rsp",
        .manifest_out = dir / "wasm.json",
    };
    auto r1 = keepsync::emitWasmFiles(markers, paths);
    ASSERT_TRUE(r1.has_value()) << r1.error().message;
    EXPECT_EQ(*r1, 2u);
    EXPECT_TRUE(contains(readText(paths.rsp_out), "_tick"));
    EXPECT_TRUE(contains(readText(paths.manifest_out), "tick"));

    auto r2 = keepsync::emitWasmFiles(markers, paths);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(*r2, 0u);
  }

  TEST(AssetAdapter, EmitsKeepPruneManifestAndSortedCodepoints) {
    const auto markers = sampleMarkers();
    keepsync::AssetAdapterOptions opts;
    opts.known_assets["textures"] = {"logo", "unused_bg"};
    TempDir dir;
    keepsync::AssetEmitPaths paths{
        .manifest_out = dir / "assets.json",
        .codepoints_out = dir / "codepoints.txt",
    };
    auto r1 = keepsync::emitAssetFiles(markers, paths, opts);
    ASSERT_TRUE(r1.has_value()) << r1.error().message;
    EXPECT_EQ(*r1, 2u);
    const std::string json = readText(paths.manifest_out);
    EXPECT_TRUE(contains(json, "logo"));
    EXPECT_TRUE(contains(json, "unused_bg"));
    const std::string cps = readText(paths.codepoints_out);
    EXPECT_TRUE(contains(cps, "U+E5C4"));
    EXPECT_TRUE(contains(cps, "U+E8B8"));
    EXPECT_LT(cps.find("U+E5C4"), cps.find("U+E8B8"));

    auto r2 = keepsync::emitAssetFiles(markers, paths, opts);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(*r2, 0u);
  }

  // ---------------------------------------------------------------------------
  // Explainer, Differ, BudgetChecker, HTML & JSON reports
  // ---------------------------------------------------------------------------
  TEST(CorePipeline, ExplainerDifferBudgetAndSelfContainedHtmlReport) {
    const std::string old_payload = ksyn1("jni", "com/example/A", "oldSym");
    const std::string new_payload =
        ksyn1("jni", "com/example/A", "oldSym") + ksyn1("shader", "fs_sdf_shapes", "ANIM_BANDS");

    const auto old_elf = buildElf64WithPayload(old_payload);
    const auto new_elf = buildElf64WithPayload(new_payload);

    TempDir dir;
    const auto old_path = dir / "old.elf";
    const auto new_path = dir / "new.elf";
    ASSERT_TRUE(writeBytes(old_path, span(old_elf.bytes)));
    ASSERT_TRUE(writeBytes(new_path, span(new_elf.bytes)));

    auto old_img = keepsync::parseBinary(span(old_elf.bytes), old_path.string());
    auto new_img = keepsync::parseBinary(span(new_elf.bytes), new_path.string());
    ASSERT_TRUE(old_img.has_value());
    ASSERT_TRUE(new_img.has_value());

    const std::vector<fs::path> old_vec = {old_path};
    const std::vector<fs::path> new_vec = {new_path};
    auto old_scan = keepsync::scanBinaries(old_vec);
    auto new_scan = keepsync::scanBinaries(new_vec);
    ASSERT_TRUE(old_scan.has_value());
    ASSERT_TRUE(new_scan.has_value());
    ASSERT_EQ(old_scan->markers.size(), 1u);
    ASSERT_EQ(new_scan->markers.size(), 2u);

    // Explainer finds marker provenance / relocation chain.
    auto explain = keepsync::explainMarkers(*new_img, *new_scan, "ANIM_BANDS");
    ASSERT_TRUE(explain.has_value()) << explain.error().message;
    ASSERT_FALSE(explain->entries.empty());
    EXPECT_TRUE(contains(keepsync::formatExplain(*explain, false), "ANIM_BANDS"));

    // Differ (CLI + Markdown).
    const auto diff = keepsync::diffBinaries(*old_img, *old_scan, *new_img, *new_scan);
    EXPECT_EQ(diff.added_markers.size(), 1u);
    const std::string cli_diff = keepsync::formatDiffCli(diff, true);
    const std::string md_diff = keepsync::formatDiffMarkdown(diff);
    EXPECT_FALSE(cli_diff.empty());
    EXPECT_TRUE(contains(md_diff, "|"));
    EXPECT_TRUE(contains(md_diff, "ANIM_BANDS"));

    // Budget pass.
    keepsync::BudgetsConfig pass_cfg;
    pass_cfg.max_file_bytes = 1024u * 1024u;
    pass_cfg.forbidden_symbols = {"TT_RunIns"};
    pass_cfg.required_markers = {"shader:fs_sdf_shapes:ANIM_BANDS"};
    const auto pass_report = keepsync::evaluateBudgets(pass_cfg, *new_img, *new_scan);
    EXPECT_TRUE(pass_report.passed) << keepsync::formatBudgetReport(pass_report, false);

    // Budget fail (forbidden symbol present + tight file size + missing marker).
    keepsync::BudgetsConfig fail_cfg;
    fail_cfg.max_file_bytes = 8;
    fail_cfg.forbidden_symbols = {"live_fn"};
    fail_cfg.required_markers = {"jni:com/example/Nope:missing"};
    const auto fail_report = keepsync::evaluateBudgets(fail_cfg, *new_img, *new_scan);
    EXPECT_FALSE(fail_report.passed);
    EXPECT_GE(fail_report.failures(), 3u);

    // JSON report.
    const std::string json =
        keepsync::renderJsonReport(*new_scan, &*new_img, nullptr, &pass_report);
    EXPECT_TRUE(contains(json, "\"markers\""));
    EXPECT_TRUE(contains(json, "ANIM_BANDS"));

    // Self-contained HTML treemap report (ZERO external http:// / https:// CDN links;
    // ignore the mandatory W3C SVG DOM namespace literal 'http://www.w3.org/2000/svg').
    const std::string html =
        keepsync::renderHtmlReport(*new_scan, &*new_img, nullptr, &pass_report);
    EXPECT_FALSE(html.empty());
    EXPECT_TRUE(contains(html, "<svg"));
    EXPECT_TRUE(contains(html, "ANIM_BANDS"));
    std::string html_no_svg_ns = html;
    const std::string svg_ns = "http://www.w3.org/2000/svg";
    for (std::size_t p = 0; (p = html_no_svg_ns.find(svg_ns, p)) != std::string::npos;) {
      html_no_svg_ns.erase(p, svg_ns.size());
    }
    EXPECT_FALSE(contains(html_no_svg_ns, "http://"))
        << "HTML report must not reference external http:// URLs";
    EXPECT_FALSE(contains(html_no_svg_ns, "https://"))
        << "HTML report must not reference external https:// URLs";
  }

  TEST(Config, GeneratesDefaultConfigsAndParsesToml) {
    for (std::string_view preset : {"android", "generic-cpp"}) {
      const std::string text = keepsync::generateDefaultConfig(preset);
      auto cfg = keepsync::parseConfigToml(text);
      ASSERT_TRUE(cfg.has_value()) << preset << ": " << cfg.error().message;
    }
    EXPECT_EQ(keepsync::parseByteSize("4096"), 4096u);
    EXPECT_EQ(keepsync::parseByteSize("2MiB"), 2u * 1024u * 1024u);
    EXPECT_FALSE(keepsync::parseByteSize("not-a-size").has_value());
  }

  TEST(Config, ParsesShaderBuildAndPreprocessorFields) {
    constexpr std::string_view kToml = R"(
[shaders]
shader_dir = "shaders"
cache_dir = ".cache/shaders"
include_dirs = ["shaders/common", "third_party/inc"]
varying_def = "shaders/varying.def.sc"
output_dir = "build/shaders"
extra_args = ["--O3", "--debug"]
preprocessor = ["my-pp", "--stage", "{stage}", "--in", "{input}", "--out", "{output}"]
)";
    auto cfg = keepsync::parseConfigToml(kToml);
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    cfg->source_path = "/proj/keepsync.toml";

    ASSERT_EQ(cfg->shaders.include_dirs.size(), 2u);
    EXPECT_EQ(cfg->shaders.include_dirs[0], "shaders/common");
    EXPECT_EQ(cfg->shaders.include_dirs[1], "third_party/inc");
    EXPECT_EQ(cfg->resolve(cfg->shaders.include_dirs[0]), fs::path("/proj/shaders/common"));
    EXPECT_EQ(cfg->shaders.varying_def, "shaders/varying.def.sc");
    EXPECT_EQ(cfg->resolve(cfg->shaders.varying_def), fs::path("/proj/shaders/varying.def.sc"));
    EXPECT_EQ(cfg->shaders.output_dir, "build/shaders");
    EXPECT_EQ(cfg->resolve(cfg->shaders.output_dir), fs::path("/proj/build/shaders"));
    ASSERT_EQ(cfg->shaders.extra_args.size(), 2u);
    EXPECT_EQ(cfg->shaders.extra_args[0], "--O3");
    EXPECT_EQ(cfg->shaders.extra_args[1], "--debug");
    ASSERT_EQ(cfg->shaders.preprocessor.size(), 7u);
    EXPECT_EQ(cfg->shaders.preprocessor[0], "my-pp");
    EXPECT_EQ(cfg->shaders.preprocessor[2], "{stage}");
    EXPECT_EQ(cfg->shaders.preprocessor[6], "{output}");

    // Invalid types produce ConfigError.
    auto bad = keepsync::parseConfigToml("[shaders]\npreprocessor = \"not-an-array\"\n");
    ASSERT_FALSE(bad.has_value());
    EXPECT_EQ(bad.error().code, keepsync::ErrorCode::ConfigError);
  }

  TEST(GpuShaderAdapter, ForwardsIncludeDirsVaryingDefAndExtraArgs) {
    keepsync::ShaderFeatureSet shader;
    shader.shader = "fs_demo";
    shader.live = true;
    shader.active = {"BLOOM"};

    keepsync::ShaderAdapterOptions adapter;
    adapter.define_prefix = "APP_SF_";

    keepsync::ShaderRebuildOptions bgfx;
    bgfx.kind = keepsync::ShaderCompilerKind::BgfxShaderc;
    bgfx.include_dirs = {"/inc/a", "/inc/b"};
    bgfx.varying_def = "/shaders/varying.def.sc";
    bgfx.profile = "spirv";
    bgfx.extra_args = {"--O3"};

    const auto bgfx_args = keepsync::buildShaderCompilerArgs(
        "shaderc", "/shaders/fs_demo.sc", "/out/fs_demo.bin", shader, adapter, bgfx);
    auto hasPair = [](const std::vector<std::string>& v, std::string_view a, std::string_view b) {
      for (std::size_t i = 0; i + 1 < v.size(); ++i) {
        if (v[i] == a && v[i + 1] == b) {
          return true;
        }
      }
      return false;
    };
    EXPECT_TRUE(hasPair(bgfx_args, "-i", "/inc/a"));
    EXPECT_TRUE(hasPair(bgfx_args, "-i", "/inc/b"));
    EXPECT_TRUE(hasPair(bgfx_args, "--varyingdef", "/shaders/varying.def.sc"));
    EXPECT_EQ(bgfx_args.back(), "--O3");

    keepsync::ShaderRebuildOptions glslc = bgfx;
    glslc.kind = keepsync::ShaderCompilerKind::Glslc;
    const auto glslc_args = keepsync::buildShaderCompilerArgs(
        "glslc", "/shaders/fs_demo.frag", "/out/fs_demo.spv", shader, adapter, glslc);
    EXPECT_TRUE(std::find(glslc_args.begin(), glslc_args.end(), "-I/inc/a") != glslc_args.end());
    EXPECT_TRUE(std::find(glslc_args.begin(), glslc_args.end(), "-I/inc/b") != glslc_args.end());
    EXPECT_EQ(glslc_args.back(), "--O3");
  }

  TEST(GpuShaderAdapter, RunsPreprocessorAndInvalidatesBlake3Cache) {
    auto py = keepsync::findExecutable("python3");
    if (!py) {
      py = keepsync::findExecutable("python");
    }
    if (!py) {
      GTEST_SKIP() << "python3/python not found on PATH";
    }

    TempDir dir;
    const auto src_dir = dir / "shaders";
    const auto out_dir = dir / "out";
    const auto cache_dir = dir / "cache";
    const auto src_file = src_dir / "fs_demo.sc";
    ASSERT_TRUE(writeText(src_file, "RAW_SOURCE_V1"));

    // Fake compiler: reads -f <input> and writes "COMPILED:" + input content to -o <output>.
    const auto fake_cc = dir / "fake_cc.py";
    ASSERT_TRUE(writeText(fake_cc, R"(import sys, pathlib
args = sys.argv[1:]
inp = args[args.index('-f') + 1]
out = args[args.index('-o') + 1]
data = pathlib.Path(inp).read_text(encoding='utf-8')
assert inp != sys.argv[0]
pathlib.Path(out).write_text('COMPILED:' + inp + '|' + data, encoding='utf-8')
)"));

    // Preprocessor script: embeds stage, shader, dir, tag, and input text into output.
    const auto fake_pp = dir / "fake_pp.py";
    ASSERT_TRUE(writeText(fake_pp, R"(import sys, pathlib
inp, out, stage, shader, src_dir, tag = sys.argv[1:7]
data = pathlib.Path(inp).read_text(encoding='utf-8')
pathlib.Path(out).write_text(f'{stage}:{shader}:{src_dir}:{tag}:{data}', encoding='utf-8')
)"));

    // Wrapper executable via python3 isn't directly argv[0] for fake_cc, so use a tiny script
    // on POSIX or invoke python3 directly for preprocessor.
#if defined(_WIN32)
    const auto fake_cc_bin = dir / "fake_cc.cmd";
    ASSERT_TRUE(
        writeText(fake_cc_bin, "@\"" + py->string() + "\" \"" + fake_cc.string() + "\" %*\r\n"));
#else
    const auto fake_cc_bin = dir / "fake_cc.sh";
    ASSERT_TRUE(writeText(
        fake_cc_bin, "#!/bin/sh\nexec '" + py->string() + "' '" + fake_cc.string() + "' \"$@\"\n"));
    fs::permissions(fake_cc_bin,
                    fs::perms::owner_exec | fs::perms::owner_read | fs::perms::owner_write);
#endif

    keepsync::ShaderAdapterOptions adapter;
    keepsync::MarkerRecord m = mk(keepsync::MarkerDomain::Shader, "fs_demo", "FOO");
    const auto model = keepsync::buildShaderFeatureModel(std::span(&m, 1), adapter);

    auto countPreprocTemps = [&]() {
      std::size_t count = 0;
      std::error_code ec;
      if (!fs::is_directory(cache_dir, ec)) {
        return count;
      }
      for (const auto& entry : fs::directory_iterator(cache_dir, ec)) {
        if (contains(entry.path().filename().string(), ".preproc")) {
          ++count;
        }
      }
      return count;
    };

    keepsync::ShaderRebuildOptions rebuild;
    rebuild.source_dir = src_dir;
    rebuild.output_dir = out_dir;
    rebuild.cache_dir = cache_dir;
    rebuild.compiler = fake_cc_bin;
    rebuild.kind = keepsync::ShaderCompilerKind::BgfxShaderc;
    rebuild.preprocessor_cmd = {
        py->string(), fake_pp.string(), "{input}", "{output}", "{stage}", "{shader}", "{dir}", "T1",
    };

    // 1. Cold build runs preprocessor and passes temp file to compiler.
    auto r1 = keepsync::pruneAndRebuildShaders(model, adapter, rebuild);
    ASSERT_TRUE(r1.has_value()) << r1.error().message;
    EXPECT_EQ(r1->compiled, 1u);
    EXPECT_EQ(r1->cache_hits, 0u);
    EXPECT_EQ(r1->failed, 0u);
    EXPECT_EQ(countPreprocTemps(), 0u);
    const std::string out1 = readText(out_dir / "fs_demo.bin");
    EXPECT_TRUE(contains(out1, ".preproc.sc|"));
    EXPECT_TRUE(contains(out1, "fs:fs_demo:" + src_dir.string() + ":T1:RAW_SOURCE_V1"));
    const std::string key1 = r1->entries.front().cache_key;

    // 2. Warm rebuild with identical inputs hits BLAKE3 cache.
    auto r2 = keepsync::pruneAndRebuildShaders(model, adapter, rebuild);
    ASSERT_TRUE(r2.has_value()) << r2.error().message;
    EXPECT_EQ(r2->compiled, 0u);
    EXPECT_EQ(r2->cache_hits, 1u);
    EXPECT_EQ(r2->failed, 0u);
    EXPECT_EQ(countPreprocTemps(), 0u);
    EXPECT_EQ(r2->entries.front().cache_key, key1);

    // 3. Changing preprocessor command invalidates cache.
    rebuild.preprocessor_cmd.back() = "T2";
    auto r3 = keepsync::pruneAndRebuildShaders(model, adapter, rebuild);
    ASSERT_TRUE(r3.has_value()) << r3.error().message;
    EXPECT_EQ(r3->compiled, 1u);
    EXPECT_EQ(r3->cache_hits, 0u);
    EXPECT_EQ(r3->failed, 0u);
    EXPECT_EQ(countPreprocTemps(), 0u);
    EXPECT_NE(r3->entries.front().cache_key, key1);
    EXPECT_TRUE(contains(readText(out_dir / "fs_demo.bin"), ":T2:RAW_SOURCE_V1"));
    const std::string key3 = r3->entries.front().cache_key;

    // 4. Changing source (and thus preprocessed output) invalidates cache.
    ASSERT_TRUE(writeText(src_file, "RAW_SOURCE_V2"));
    auto r4 = keepsync::pruneAndRebuildShaders(model, adapter, rebuild);
    ASSERT_TRUE(r4.has_value()) << r4.error().message;
    EXPECT_EQ(r4->compiled, 1u);
    EXPECT_EQ(r4->cache_hits, 0u);
    EXPECT_EQ(r4->failed, 0u);
    EXPECT_EQ(countPreprocTemps(), 0u);
    EXPECT_NE(r4->entries.front().cache_key, key3);
    EXPECT_TRUE(contains(readText(out_dir / "fs_demo.bin"), ":T2:RAW_SOURCE_V2"));

    // 5. Failing preprocessor reports Failed and removes temp file cleanly.
    rebuild.preprocessor_cmd = {
        py->string(), "-c",
        "import sys, pathlib; pathlib.Path(sys.argv[1]).write_text('partial'); sys.exit(3)",
        "{output}"};
    auto r5 = keepsync::pruneAndRebuildShaders(model, adapter, rebuild);
    ASSERT_TRUE(r5.has_value()) << r5.error().message;
    EXPECT_EQ(r5->failed, 1u);
    EXPECT_EQ(r5->compiled, 0u);
    EXPECT_EQ(countPreprocTemps(), 0u);
    EXPECT_TRUE(contains(r5->entries.front().message, "preprocessor exit 3"));
  }

  TEST(CustomSchema, DecodesRemappedJniAndShaderRecordsFromToml) {
    constexpr std::string_view kToml = R"(
[scan]
schemas = ["ksyn1"]

[[scan.custom_schemas]]
name = "app-jni"
prefix = "APP_JNI\\0"
default_domain = "jni"
delimiter = "\\0"
field_count = 3
target_field = -1
symbol_field = 2
meta_fields = [0, 1]

[[scan.custom_schemas]]
name = "app-shader"
prefix = "APP_SHADER\\0"
default_domain = "shader"
delimiter = "\\0"
field_count = 2
target_field = 0
symbol_field = 1

[jni]
class = "com/example/app/MainActivity"
)";
    auto cfg = keepsync::parseConfigToml(kToml);
    ASSERT_TRUE(cfg.has_value()) << cfg.error().message;
    const keepsync::ScanOptions opts = keepsync::scanOptionsFromConfig(*cfg);
    ASSERT_EQ(opts.custom_schemas.size(), 2u);

    std::string blob("APP_JNI");
    blob.push_back('\0');
    for (std::string_view f : {"ping", "(I)Z", "boolean ping(int);"}) {
      blob.append(f);
      blob.push_back('\0');
    }
    blob.append("APP_SHADER");
    blob.push_back('\0');
    for (std::string_view f : {"fs_main", "SHADOW"}) {
      blob.append(f);
      blob.push_back('\0');
    }

    const auto decoded = keepsync::decodeMarkers(span(toBytes(blob)), 0, opts);
    ASSERT_EQ(decoded.size(), 2u);
    EXPECT_EQ(decoded[0].record.domain, keepsync::MarkerDomain::Jni);
    EXPECT_EQ(decoded[0].record.target, "com/example/app/MainActivity");
    EXPECT_EQ(decoded[0].record.symbol, "boolean ping(int);");
    EXPECT_EQ(decoded[0].record.meta, "ping|(I)Z");
    EXPECT_EQ(decoded[1].record.domain, keepsync::MarkerDomain::Shader);
    EXPECT_EQ(decoded[1].record.target, "fs_main");
    EXPECT_EQ(decoded[1].record.symbol, "SHADOW");

    const std::string rules =
        keepsync::renderR8Rules(keepsync::groupJniMarkers(std::span(&decoded[0].record, 1), {}));
    EXPECT_TRUE(contains(rules, "boolean ping(int);"));
    EXPECT_FALSE(contains(rules, "|"));
  }

}  // namespace
