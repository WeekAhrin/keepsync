#include "keepsync/base/verifier.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace keepsync {
  namespace {

    std::string toInternalClass(std::string_view cls) {
      std::string out(cls);
      std::replace(out.begin(), out.end(), '.', '/');
      if (out.size() >= 2 && out.front() == 'L' && out.back() == ';') {
        out = out.substr(1, out.size() - 2);
      }
      return out;
    }

    std::string toDottedClass(std::string_view cls) {
      std::string out = toInternalClass(cls);
      std::replace(out.begin(), out.end(), '/', '.');
      return out;
    }

    std::string descriptorToInternal(std::string_view desc) {
      if (desc.size() >= 2 && desc.front() == 'L' && desc.back() == ';') {
        return std::string(desc.substr(1, desc.size() - 2));
      }
      return std::string(desc);
    }

    // Extracts (method_name, jvm_descriptor) from a MarkerRecord.
    // Supported shapes:
    //   custom JNI: meta = "<name>|<sig>", symbol = "<proguard_member>"
    //   ksyn1 KEEPSYNC_JNI_METHOD: meta = "<name><sig>", symbol = "<proguard_member>"
    //   ksyn1 KEEPSYNC_JNI: meta = "", symbol = "<name>" or "<name>(<args>)" or "<name>|<sig>"
    struct ParsedJniMember {
      std::string name;
      std::string descriptor;  // empty if unknown
    };

    ParsedJniMember extractJniMember(const MarkerRecord& m) {
      ParsedJniMember out;
      if (!m.meta.empty()) {
        if (const std::size_t bar = m.meta.find('|'); bar != std::string::npos) {
          out.name = m.meta.substr(0, bar);
          out.descriptor = m.meta.substr(bar + 1);
          return out;
        }
        if (const std::size_t paren = m.meta.find('('); paren != std::string::npos && paren > 0) {
          out.name = m.meta.substr(0, paren);
          out.descriptor = m.meta.substr(paren);
          return out;
        }
      }
      // Fall back to symbol.
      std::string_view sym = m.symbol;
      if (const std::size_t bar = sym.find('|'); bar != std::string_view::npos) {
        out.name = std::string(sym.substr(0, bar));
        out.descriptor = std::string(sym.substr(bar + 1));
        return out;
      }
      if (const std::size_t paren = sym.find('('); paren != std::string_view::npos) {
        // Strip leading return type/modifiers if it looks like a ProGuard rule.
        std::string_view head = sym.substr(0, paren);
        while (!head.empty() && head.back() == ' ') {
          head.remove_suffix(1);
        }
        const std::size_t sp = head.find_last_of(' ');
        out.name = std::string(sp == std::string_view::npos ? head : head.substr(sp + 1));
        // If what follows looks like a JVM descriptor (no spaces/commas), keep it.
        const std::string_view tail = sym.substr(paren);
        if (tail.find(' ') == std::string_view::npos && tail.find(',') == std::string_view::npos) {
          out.descriptor = std::string(tail);
        }
        return out;
      }
      // Strip optional trailing `;` or modifiers.
      std::string_view head = sym;
      while (!head.empty() && (head.back() == ';' || head.back() == ' ')) {
        head.remove_suffix(1);
      }
      const std::size_t sp = head.find_last_of(' ');
      out.name = std::string(sp == std::string_view::npos ? head : head.substr(sp + 1));
      return out;
    }

    // Attempts to resolve an original (class, method) through a ProGuard mapping.
    // `method_map` keys in R8 mappings vary (`name`, `ret name(args)`, `name(desc)`), so we check
    // exact match first and fall back to prefix/name match.
    std::pair<std::string, std::vector<std::string>> applyMapping(
        const ProguardMapping* mapping,
        std::string_view orig_class_internal,
        std::string_view orig_method_name) {
      std::vector<std::string> candidate_names{std::string(orig_method_name)};
      if (!mapping) {
        return {std::string(orig_class_internal), std::move(candidate_names)};
      }
      const std::string dotted = toDottedClass(orig_class_internal);
      const auto cit = mapping->classes_by_original.find(dotted);
      if (cit == mapping->classes_by_original.end()) {
        return {std::string(orig_class_internal), std::move(candidate_names)};
      }
      const auto& cm = cit->second;
      const std::string obf_class = toInternalClass(cm.obfuscated_name);
      for (const auto& [k, v] : cm.method_map) {
        // Exact key or key ending in " <name>(" or equal to "<name>(".
        bool matched = (k == orig_method_name);
        if (!matched) {
          const std::string needle1 = " " + std::string(orig_method_name) + "(";
          const std::string needle2 = std::string(orig_method_name) + "(";
          matched = (k.find(needle1) != std::string::npos) || k.starts_with(needle2);
        }
        if (matched && !v.empty() &&
            std::find(candidate_names.begin(), candidate_names.end(), v) == candidate_names.end()) {
          candidate_names.push_back(v);
        }
      }
      return {obf_class, std::move(candidate_names)};
    }

    void emitDiag(VerifyReport& report,
                  Severity sev,
                  VerifyCode code,
                  std::string msg,
                  std::optional<MarkerRecord> marker,
                  bool strict) {
      if (strict && sev == Severity::Warning) {
        sev = Severity::Error;
      }
      if (sev == Severity::Error) {
        ++report.errors;
      } else if (sev == Severity::Warning) {
        ++report.warnings;
      }
      report.diagnostics.push_back(VerifyDiagnostic{
          .severity = sev,
          .code = code,
          .message = std::move(msg),
          .marker = std::move(marker),
      });
    }

    bool binaryMentionsRegisterNatives(const BinaryImage& img) {
      for (const auto& sym : img.symbols) {
        if (sym.name.find("RegisterNatives") != std::string::npos ||
            sym.name.find("JNI_OnLoad") != std::string::npos) {
          return true;
        }
      }
      for (const auto& exp : img.exports) {
        if (exp == "JNI_OnLoad") {
          return true;
        }
      }
      return false;
    }

    std::unordered_set<std::string> collectJavaExports(const ScanResult& scan) {
      std::unordered_set<std::string> out;
      for (const auto& img : scan.images) {
        for (const auto& exp : img.exports) {
          if (exp.starts_with("Java_")) {
            out.insert(exp);
          }
        }
        for (const auto& sym : img.symbols) {
          if (sym.is_exported && sym.name.starts_with("Java_")) {
            out.insert(sym.name);
          }
        }
      }
      return out;
    }

  }  // namespace

  std::string jniMangle(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
      if (c == '_') {
        out.append("_1");
      } else if (c == ';') {
        out.append("_2");
      } else if (c == '[') {
        out.append("_3");
      } else if (c == '/' || c == '.') {
        out.push_back('_');
      } else if (std::isalnum(c) != 0) {
        out.push_back(static_cast<char>(c));
      } else {
        std::ostringstream oss;
        oss << "_0" << std::hex << std::nouppercase << std::setw(4) << std::setfill('0')
            << static_cast<unsigned>(c);
        out.append(oss.str());
      }
    }
    return out;
  }

  std::string jniShortName(std::string_view class_internal_name, std::string_view method_name) {
    return "Java_" + jniMangle(toInternalClass(class_internal_name)) + "_" + jniMangle(method_name);
  }

  VerifyReport verifyMarkers(const ScanResult& scan,
                             const DexImage* dex,
                             const ProguardMapping* mapping,
                             const VerifyOptions& options) {
    VerifyReport report;

    // 1. Shader marker checks against configured feature registry.
    if (!options.known_shader_features.empty()) {
      for (const auto& m : scan.markers) {
        if (m.domain != MarkerDomain::Shader) {
          continue;
        }
        ++report.shader_markers_checked;
        std::string shader = m.target;
        if (const auto ait = options.shader_aliases.find(shader);
            ait != options.shader_aliases.end()) {
          shader = ait->second;
        }
        std::string feat = m.symbol;
        if (const auto fsit = options.shader_feature_aliases.find(shader);
            fsit != options.shader_feature_aliases.end()) {
          if (const auto fit = fsit->second.find(feat); fit != fsit->second.end()) {
            feat = fit->second;
          }
        }
        const auto it = options.known_shader_features.find(shader);
        if (it == options.known_shader_features.end()) {
          emitDiag(report, Severity::Warning, VerifyCode::UnknownShaderFeature,
                   "unknown shader '" + m.target + "' for feature '" + m.symbol + "'", m,
                   options.strict);
          continue;
        }
        const auto& known = it->second;
        if (std::find(known.begin(), known.end(), feat) == known.end()) {
          emitDiag(report, Severity::Error, VerifyCode::UnknownShaderFeature,
                   "unknown feature '" + m.symbol + "' for shader '" + shader + "'", m,
                   options.strict);
        }
      }
    }

    // 2. Bidirectional JNI <-> DEX verification.
    if (dex != nullptr) {
      // Index DEX classes by internal name (e.g. "com/example/app/MainActivity").
      std::unordered_map<std::string, const DexClassInfo*> dex_classes;
      dex_classes.reserve(dex->classes.size());
      for (const auto& cls : dex->classes) {
        dex_classes.emplace(descriptorToInternal(cls.descriptor), &cls);
      }

      // Forward check: every surviving JNI marker exists in DEX with matching signature.
      for (const auto& m : scan.markers) {
        if (m.domain != MarkerDomain::Jni) {
          continue;
        }
        ++report.jni_markers_checked;
        const std::string orig_class = toInternalClass(m.target);
        const ParsedJniMember member = extractJniMember(m);
        if (member.name.empty()) {
          continue;
        }

        const auto [lookup_class, candidate_names] = applyMapping(mapping, orig_class, member.name);

        const auto cit = dex_classes.find(lookup_class);
        if (cit == dex_classes.end()) {
          // Also check unmapped name in case the class wasn't obfuscated.
          const auto cit_orig = dex_classes.find(orig_class);
          if (cit_orig == dex_classes.end()) {
            emitDiag(report, Severity::Error, VerifyCode::MissingInDex,
                     "JNI target class '" + orig_class + "' (mapped: '" + lookup_class +
                         "') not found in DEX for member '" + member.name + "'",
                     m, options.strict);
            continue;
          }
        }
        const DexClassInfo* cls =
            (cit != dex_classes.end()) ? cit->second : dex_classes.at(orig_class);

        std::vector<const DexMethodInfo*> name_matches;
        for (const auto& dm : cls->methods) {
          if (std::find(candidate_names.begin(), candidate_names.end(), dm.name) !=
              candidate_names.end()) {
            name_matches.push_back(&dm);
          }
        }

        if (name_matches.empty()) {
          emitDiag(report, Severity::Error, VerifyCode::MissingInDex,
                   "JNI method '" + orig_class + "." + member.name +
                       (member.descriptor.empty() ? "" : member.descriptor) +
                       "' not found in DEX class '" + descriptorToInternal(cls->descriptor) + "'",
                   m, options.strict);
          continue;
        }

        if (!member.descriptor.empty()) {
          bool sig_ok = false;
          for (const DexMethodInfo* dm : name_matches) {
            if (dm->descriptor == member.descriptor) {
              sig_ok = true;
              break;
            }
          }
          if (!sig_ok) {
            std::string found;
            for (std::size_t i = 0; i < name_matches.size(); ++i) {
              if (i > 0) {
                found.append(", ");
              }
              found.append(name_matches[i]->descriptor);
            }
            emitDiag(report, Severity::Error, VerifyCode::SignatureMismatch,
                     "JNI method '" + orig_class + "." + member.name + "' expected signature '" +
                         member.descriptor + "' but DEX has [" + found + "]",
                     m, options.strict);
          }
        }
      }

      // Reverse check: DEX ACC_NATIVE methods vs ELF/PE `Java_*` exports & RegisterNatives.
      if (options.check_native_exports && !scan.images.empty()) {
        const auto java_exports = collectJavaExports(scan);
        bool has_register_natives = false;
        for (const auto& img : scan.images) {
          if (binaryMentionsRegisterNatives(img)) {
            has_register_natives = true;
            break;
          }
        }

        // Track JNI classes referenced by markers so we don't spam warnings for unrelated
        // framework classes if a huge DEX is passed.
        std::set<std::string> tracked_classes;
        for (const auto& m : scan.markers) {
          if (m.domain == MarkerDomain::Jni) {
            const std::string orig = toInternalClass(m.target);
            tracked_classes.insert(orig);
            if (mapping) {
              const auto mapped = mapping->mapClassToObfuscated(toDottedClass(orig));
              tracked_classes.insert(toInternalClass(mapped));
            }
          }
        }

        for (const auto& cls : dex->classes) {
          const std::string internal = descriptorToInternal(cls.descriptor);
          const std::string orig_internal =
              mapping ? toInternalClass(mapping->mapClassToOriginal(toDottedClass(internal)))
                      : internal;
          const bool in_tracked_scope = tracked_classes.empty() ||
                                        tracked_classes.count(internal) > 0 ||
                                        tracked_classes.count(orig_internal) > 0;
          if (!in_tracked_scope) {
            continue;
          }

          for (const auto& dm : cls.methods) {
            if (!dm.is_native) {
              continue;
            }
            ++report.native_methods_checked;
            const std::string short_sym = jniShortName(internal, dm.name);
            const std::string short_orig_sym = jniShortName(orig_internal, dm.name);
            const std::string long_prefix = short_sym + "__";
            const std::string long_orig_prefix = short_orig_sym + "__";

            bool found_export =
                java_exports.count(short_sym) > 0 || java_exports.count(short_orig_sym) > 0;
            if (!found_export) {
              for (const auto& exp : java_exports) {
                if (exp.starts_with(long_prefix) || exp.starts_with(long_orig_prefix)) {
                  found_export = true;
                  break;
                }
              }
            }

            if (!found_export) {
              if (has_register_natives) {
                emitDiag(report, Severity::Info, VerifyCode::NativeViaRegisterNatives,
                         "native method '" + internal + "." + dm.name + dm.descriptor +
                             "' has no Java_* export (binary uses JNI_OnLoad / "
                             "RegisterNatives)",
                         std::nullopt, false);
              } else {
                emitDiag(report, Severity::Warning, VerifyCode::OrphanNativeInDex,
                         "native method '" + internal + "." + dm.name + dm.descriptor +
                             "' has no matching export '" + short_sym + "'",
                         std::nullopt, options.strict);
              }
            }
          }
        }
      }
    }

    report.passed = (report.errors == 0);
    return report;
  }

  std::string formatVerifyReport(const VerifyReport& report, bool color) {
    std::ostringstream oss;
    const std::string_view c_reset = color ? "\x1b[0m" : "";
    const std::string_view c_red = color ? "\x1b[31m" : "";
    const std::string_view c_yellow = color ? "\x1b[33m" : "";
    const std::string_view c_cyan = color ? "\x1b[36m" : "";
    const std::string_view c_green = color ? "\x1b[32m" : "";

    for (const auto& d : report.diagnostics) {
      std::string_view sc = c_cyan;
      if (d.severity == Severity::Error) {
        sc = c_red;
      } else if (d.severity == Severity::Warning) {
        sc = c_yellow;
      }
      oss << sc << severityName(d.severity) << "[" << verifyCodeName(d.code) << "]" << c_reset
          << ": " << d.message << "\n";
    }

    oss << (report.passed ? c_green : c_red) << (report.passed ? "VERIFY OK" : "VERIFY FAILED")
        << c_reset << " (" << report.jni_markers_checked << " jni, "
        << report.shader_markers_checked << " shader, " << report.native_methods_checked
        << " native; " << report.errors << " error(s), " << report.warnings << " warning(s))\n";
    return oss.str();
  }

}  // namespace keepsync
