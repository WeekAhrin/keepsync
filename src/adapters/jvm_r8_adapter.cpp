#include "keepsync/adapters/jvm_r8_adapter.hpp"

#include <algorithm>
#include <map>
#include <set>

#include "keepsync/adapters/adapter_util.hpp"

namespace keepsync {

  namespace {

    std::optional<std::string> parseOneType(std::string_view d, std::size_t& pos) {
      if (pos >= d.size()) {
        return std::nullopt;
      }
      std::size_t dims = 0;
      while (pos < d.size() && d[pos] == '[') {
        ++dims;
        ++pos;
      }
      if (pos >= d.size()) {
        return std::nullopt;
      }
      std::string base;
      const char c = d[pos];
      switch (c) {
        case 'B':
          base = "byte";
          break;
        case 'C':
          base = "char";
          break;
        case 'D':
          base = "double";
          break;
        case 'F':
          base = "float";
          break;
        case 'I':
          base = "int";
          break;
        case 'J':
          base = "long";
          break;
        case 'S':
          base = "short";
          break;
        case 'Z':
          base = "boolean";
          break;
        case 'V':
          if (dims != 0) {
            return std::nullopt;
          }
          base = "void";
          break;
        case 'L': {
          const std::size_t end = d.find(';', pos);
          if (end == std::string_view::npos || end == pos + 1) {
            return std::nullopt;
          }
          base = jvmClassToJavaName(d.substr(pos + 1, end - pos - 1));
          pos = end;
          break;
        }
        default:
          return std::nullopt;
      }
      ++pos;
      for (std::size_t i = 0; i < dims; ++i) {
        base += "[]";
      }
      return base;
    }

    // Splits "(params)ret" into the two pieces.
    bool splitMethodDescriptor(std::string_view d,
                               std::string_view& params,
                               std::string_view& ret) {
      if (d.empty() || d.front() != '(') {
        return false;
      }
      const std::size_t close = d.find(')');
      if (close == std::string_view::npos) {
        return false;
      }
      params = d.substr(1, close - 1);
      ret = d.substr(close + 1);
      return !ret.empty();
    }

    struct ParsedMember {
      std::string name;
      std::string descriptor;  // empty for plain member
    };

    ParsedMember splitMember(std::string_view text) {
      if (const std::size_t bar = text.find('|'); bar != std::string_view::npos) {
        return {std::string(text.substr(0, bar)), std::string(text.substr(bar + 1))};
      }
      const std::size_t paren = text.find('(');
      if (paren == std::string_view::npos) {
        return {std::string(text), {}};
      }
      return {std::string(text.substr(0, paren)), std::string(text.substr(paren))};
    }

  }  // namespace

  std::string jvmClassToJavaName(std::string_view name) {
    std::string out(name);
    if (out.size() >= 2 && out.front() == 'L' && out.back() == ';' &&
        out.find('/') != std::string::npos) {
      out = out.substr(1, out.size() - 2);
    }
    std::replace(out.begin(), out.end(), '/', '.');
    return out;
  }

  std::optional<std::string> jvmTypeToJava(std::string_view descriptor) {
    std::size_t pos = 0;
    auto type = parseOneType(descriptor, pos);
    if (!type || pos != descriptor.size()) {
      return std::nullopt;
    }
    return type;
  }

  std::optional<std::string> jvmParamsToProguard(std::string_view method_descriptor) {
    std::string_view params;
    std::string_view ret;
    if (!splitMethodDescriptor(method_descriptor, params, ret)) {
      return std::nullopt;
    }
    std::string out = "(";
    std::size_t pos = 0;
    bool first = true;
    while (pos < params.size()) {
      auto t = parseOneType(params, pos);
      if (!t || *t == "void") {
        return std::nullopt;
      }
      if (!first) {
        out += ", ";
      }
      out += *t;
      first = false;
    }
    out.push_back(')');
    return out;
  }

  std::optional<std::string> jvmReturnToProguard(std::string_view method_descriptor) {
    std::string_view params;
    std::string_view ret;
    if (!splitMethodDescriptor(method_descriptor, params, ret)) {
      return std::nullopt;
    }
    std::size_t pos = 0;
    auto t = parseOneType(ret, pos);
    if (!t || pos != ret.size()) {
      return std::nullopt;
    }
    return t;
  }

  std::optional<std::string> jvmMethodToProguard(std::string_view name,
                                                 std::string_view method_descriptor) {
    auto params = jvmParamsToProguard(method_descriptor);
    auto ret = jvmReturnToProguard(method_descriptor);
    if (!params || !ret || name.empty()) {
      return std::nullopt;
    }
    return *ret + " " + std::string(name) + *params + ";";
  }

  std::vector<JvmClassKeep> groupJniMarkers(std::span<const MarkerRecord> markers,
                                            const JvmR8Options& options) {
    std::set<std::string> only;
    for (const std::string& c : options.only_classes) {
      only.insert(jvmClassToJavaName(c));
    }

    struct Acc {
      bool keep_all = false;
      std::set<std::string> members;
    };
    std::map<std::string, Acc> by_class;

    for (const MarkerRecord& m : markers) {
      if (m.domain != MarkerDomain::Jni || m.target.empty()) {
        continue;
      }
      const std::string cls = jvmClassToJavaName(m.target);
      if (!only.empty() && !only.contains(cls)) {
        continue;
      }
      Acc& acc = by_class[cls];

      ParsedMember member;
      if (!m.meta.empty()) {
        member = splitMember(m.meta);
        if (member.name.empty()) {
          member.name = m.symbol;
        }
      } else {
        member = splitMember(m.symbol);
      }

      if (member.name.empty() || member.name == "*") {
        if (member.descriptor.empty()) {
          acc.keep_all = true;
        }
        continue;
      }

      if (!member.descriptor.empty()) {
        if (auto rule = jvmMethodToProguard(member.name, member.descriptor)) {
          acc.members.insert(*rule);
        } else {
          // Malformed descriptor: keep every overload of that name.
          acc.members.insert("*** " + member.name + "(...);");
        }
      } else {
        // Unknown kind: could be a Java field or a native method.
        acc.members.insert("*** " + member.name + ";");
        acc.members.insert("*** " + member.name + "(...);");
      }
    }

    std::vector<JvmClassKeep> out;
    out.reserve(by_class.size());
    for (auto& [name, acc] : by_class) {
      JvmClassKeep k;
      k.java_name = name;
      k.keep_all_members = acc.keep_all;
      k.members.assign(acc.members.begin(), acc.members.end());
      out.push_back(std::move(k));
    }
    return out;
  }

  std::string renderR8Rules(std::span<const JvmClassKeep> classes, const JvmR8Options& options) {
    std::string out;
    if (!options.banner.empty()) {
      out += "# " + options.banner + "\n";
    }
    out += "# Classes/members below are referenced by live JNI keep markers.\n";

    for (const JvmClassKeep& cls : classes) {
      out += "\n-keep class " + cls.java_name + " {\n";
      if (cls.keep_all_members) {
        out += "    *;\n";
      } else {
        for (const std::string& member : cls.members) {
          out += "    " + member + "\n";
        }
      }
      out += "}\n";
    }

    if (!options.base_keep_rules.empty()) {
      out += "\n# Base keep rules (keepsync.toml)\n";
      for (const std::string& rule : options.base_keep_rules) {
        out += rule;
        out.push_back('\n');
      }
    }
    return out;
  }

  Result<bool> emitR8Rules(const std::filesystem::path& out_path,
                           std::span<const MarkerRecord> markers,
                           const JvmR8Options& options) {
    const std::vector<JvmClassKeep> classes = groupJniMarkers(markers, options);
    return writeFileIfChanged(out_path, renderR8Rules(classes, options));
  }

}  // namespace keepsync
