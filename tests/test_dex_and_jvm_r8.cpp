// DEX v35+ parser, R8/ProGuard mapping parser, and bidirectional Verifier tests.
#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"
#include "keepsync/base/scanner.hpp"
#include "keepsync/base/verifier.hpp"
#include "keepsync/formats/dex_parser.hpp"
#include "test_support.hpp"

namespace {

  using namespace keepsync::testing_support;

  const keepsync::DexClassInfo* findClass(const keepsync::DexImage& dex, std::string_view desc) {
    for (const auto& c : dex.classes) {
      if (c.descriptor == desc) {
        return &c;
      }
    }
    return nullptr;
  }

  const keepsync::DexMethodInfo* findMethod(const keepsync::DexClassInfo& cls,
                                            std::string_view name) {
    for (const auto& m : cls.methods) {
      if (m.name == name) {
        return &m;
      }
    }
    return nullptr;
  }

  keepsync::MarkerRecord makeJniMarker(std::string_view target,
                                       std::string_view symbol,
                                       std::string_view meta = {}) {
    keepsync::MarkerRecord m;
    m.schema = keepsync::MarkerSchema::Ksyn1;
    m.domain = keepsync::MarkerDomain::Jni;
    m.target = std::string(target);
    m.symbol = std::string(symbol);
    m.meta = std::string(meta);
    return m;
  }

  keepsync::ScanResult makeScan(std::vector<keepsync::MarkerRecord> markers) {
    keepsync::ScanResult r;
    r.markers = std::move(markers);
    r.provenances.resize(r.markers.size());
    return r;
  }

  TEST(DexParser, ParsesSyntheticDexV35AndReconstructsDescriptors) {
    const Bytes raw = buildDex({exampleActivityClass()}, "035");
    auto res = keepsync::parseDex(span(raw), "classes.dex");
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->version, 35u);
    ASSERT_EQ(res->classes.size(), 1u);

    const auto* cls = findClass(*res, "Lcom/example/app/MainActivity;");
    ASSERT_NE(cls, nullptr);
    EXPECT_EQ(cls->javaName(), "com.example.app.MainActivity");
    EXPECT_EQ(cls->super_descriptor, "Landroid/app/Activity;");
    ASSERT_EQ(cls->methods.size(), 3u);

    const auto* init = findMethod(*cls, "nativeInit");
    ASSERT_NE(init, nullptr);
    EXPECT_EQ(init->descriptor, "(ILjava/lang/String;[Ljava/lang/String;Z)Z");
    EXPECT_EQ(init->return_type, "Z");
    EXPECT_EQ(init->param_types.size(), 4u);
    EXPECT_TRUE(init->is_native);
    EXPECT_FALSE(init->is_static);

    const auto* render = findMethod(*cls, "nativeRender");
    ASSERT_NE(render, nullptr);
    EXPECT_EQ(render->descriptor, "(IF)V");
    EXPECT_TRUE(render->is_native);
    EXPECT_TRUE(render->is_static);
    EXPECT_TRUE(render->is_direct);

    const auto* on_create = findMethod(*cls, "onCreate");
    ASSERT_NE(on_create, nullptr);
    EXPECT_EQ(on_create->descriptor, "(Landroid/os/Bundle;)V");
    EXPECT_FALSE(on_create->is_native);
  }

  TEST(DexParser, AcceptsDexV37ToV41AndRejectsCorrupt) {
    for (std::string_view ver : {"037", "038", "039", "040", "041"}) {
      const Bytes raw = buildDex({exampleActivityClass()}, ver);
      auto res = keepsync::parseDex(span(raw));
      ASSERT_TRUE(res.has_value()) << "ver=" << ver << " err=" << res.error().message;
    }

    // Wrong magic
    EXPECT_FALSE(keepsync::parseDex(span(toBytes("dex\n034\0"
                                                 "xxxxxxxx")))
                     .has_value());
    EXPECT_FALSE(keepsync::parseDex(span(toBytes("not a dex file at all"))).has_value());
    EXPECT_FALSE(keepsync::parseDex(std::span<const std::uint8_t>{}).has_value());

    // Truncation sweep across header and tables
    const Bytes valid = buildDex({exampleActivityClass()}, "035");
    for (std::size_t cut :
         {std::size_t{1}, std::size_t{8}, std::size_t{36}, std::size_t{70}, std::size_t{111},
          std::size_t{112}, valid.size() / 2, valid.size() - 1}) {
      auto res = keepsync::parseDex(span(valid).subspan(0, cut));
      EXPECT_FALSE(res.has_value()) << "cut=" << cut;
    }

    // File size mismatch (claims larger than buffer)
    Bytes bad_size = valid;
    bad_size[35] = 0x7F;
    EXPECT_FALSE(keepsync::parseDex(span(bad_size)).has_value());

    // Huge string_ids_size overflow
    Bytes bad_strings = valid;
    bad_strings[56] = 0xFF;
    bad_strings[57] = 0xFF;
    bad_strings[58] = 0xFF;
    bad_strings[59] = 0x7F;
    EXPECT_FALSE(keepsync::parseDex(span(bad_strings)).has_value());
  }

  TEST(ProguardMapping, ParsesClassesMethodsAndFields) {
    constexpr std::string_view kMapping = R"(# compiler: R8
com.example.app.MainActivity -> a.b.c:
    int mCounter -> f
    10:12:boolean nativeInit(int,java.lang.String,java.lang.String[],boolean):42 -> a
    void nativeRender(int,float) -> b
    void onCreate(android.os.Bundle) -> onCreate
)";
    auto res = keepsync::parseProguardMapping(kMapping);
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->mapClassToObfuscated("com.example.app.MainActivity"), "a.b.c");
    EXPECT_EQ(res->mapClassToOriginal("a.b.c"), "com.example.app.MainActivity");
    EXPECT_EQ(res->mapClassToObfuscated("com.example.Unknown"), "com.example.Unknown");

    const auto it = res->classes_by_original.find("com.example.app.MainActivity");
    ASSERT_NE(it, res->classes_by_original.end());
    EXPECT_FALSE(it->second.method_map.empty());
    EXPECT_FALSE(it->second.field_map.empty());
  }

  TEST(Verifier, BidirectionalMatchPasses) {
    const Bytes raw = buildDex({exampleActivityClass()}, "035");
    auto dex = keepsync::parseDex(span(raw), "classes.dex");
    ASSERT_TRUE(dex.has_value());

    const auto scan = makeScan({
        makeJniMarker("com/example/app/MainActivity", "nativeInit",
                      "nativeInit(ILjava/lang/String;[Ljava/lang/String;Z)Z"),
        makeJniMarker("com/example/app/MainActivity", "nativeRender", "nativeRender(IF)V"),
        makeJniMarker("com/example/app/MainActivity", "onCreate", "onCreate(Landroid/os/Bundle;)V"),
    });
    keepsync::VerifyOptions opts;
    opts.check_native_exports = false;
    const auto report = keepsync::verifyMarkers(scan, &*dex, nullptr, opts);
    EXPECT_TRUE(report.passed) << keepsync::formatVerifyReport(report, false);
    EXPECT_EQ(report.errors, 0u);
    EXPECT_EQ(report.jni_markers_checked, 3u);
  }

  TEST(Verifier, ReportsMissingMethodAndSignatureMismatch) {
    const Bytes raw = buildDex({exampleActivityClass()}, "035");
    auto dex = keepsync::parseDex(span(raw), "classes.dex");
    ASSERT_TRUE(dex.has_value());

    const auto scan = makeScan({
        makeJniMarker("com/example/app/MainActivity", "doesNotExist", "doesNotExist()V"),
        makeJniMarker("com/example/app/MainActivity", "nativeRender", "nativeRender(II)V"),
    });
    keepsync::VerifyOptions opts;
    opts.check_native_exports = false;
    const auto report = keepsync::verifyMarkers(scan, &*dex, nullptr, opts);
    EXPECT_FALSE(report.passed);
    EXPECT_GE(report.errors, 2u);

    bool saw_missing = false;
    bool saw_mismatch = false;
    for (const auto& d : report.diagnostics) {
      if (d.code == keepsync::VerifyCode::MissingInDex) {
        saw_missing = true;
      }
      if (d.code == keepsync::VerifyCode::SignatureMismatch) {
        saw_mismatch = true;
      }
    }
    EXPECT_TRUE(saw_missing) << keepsync::formatVerifyReport(report, false);
    EXPECT_TRUE(saw_mismatch) << keepsync::formatVerifyReport(report, false);
  }

  TEST(Verifier, VerifiesObfuscatedDexUsingProguardMapping) {
    DexClassSpec obf;
    obf.descriptor = "La/b/c;";
    obf.methods.push_back({.name = "a",
                           .ret = "V",
                           .params = {"I", "F"},
                           .access = 0x0001 | kAccStatic | kAccNative});
    const Bytes raw = buildDex({obf}, "035");
    auto dex = keepsync::parseDex(span(raw), "classes.dex");
    ASSERT_TRUE(dex.has_value());

    auto map = keepsync::parseProguardMapping(
        "com.example.app.MainActivity -> a.b.c:\n"
        "    void nativeRender(int,float) -> a\n");
    ASSERT_TRUE(map.has_value());

    const auto scan = makeScan({
        makeJniMarker("com/example/app/MainActivity", "nativeRender", "nativeRender(IF)V"),
    });
    keepsync::VerifyOptions opts;
    opts.check_native_exports = false;
    const auto report = keepsync::verifyMarkers(scan, &*dex, &*map, opts);
    EXPECT_TRUE(report.passed) << keepsync::formatVerifyReport(report, false);
  }

  TEST(Verifier, ChecksShaderFeatureRegistryAndStrictMode) {
    keepsync::MarkerRecord unknown_feat;
    unknown_feat.domain = keepsync::MarkerDomain::Shader;
    unknown_feat.target = "fs_sdf_shapes";
    unknown_feat.symbol = "NONEXISTENT_FLAG";
    const auto scan = makeScan({unknown_feat});

    keepsync::VerifyOptions opts;
    opts.known_shader_features["fs_sdf_shapes"] = {"ANIM_BANDS", "ROUNDED_RECT"};
    opts.strict = false;
    const auto loose = keepsync::verifyMarkers(scan, nullptr, nullptr, opts);
    EXPECT_FALSE(loose.diagnostics.empty());

    bool saw_unknown = false;
    for (const auto& d : loose.diagnostics) {
      if (d.code == keepsync::VerifyCode::UnknownShaderFeature) {
        saw_unknown = true;
      }
    }
    EXPECT_TRUE(saw_unknown) << keepsync::formatVerifyReport(loose, false);

    opts.strict = true;
    const auto strict_report = keepsync::verifyMarkers(scan, nullptr, nullptr, opts);
    EXPECT_FALSE(strict_report.passed);
  }

}  // namespace
