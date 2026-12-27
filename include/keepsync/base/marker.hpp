#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace keepsync {

  enum class MarkerDomain : std::uint8_t {
    Jni = 0,
    Shader,
    Asset,
    Swift,
    Wasm,
    Custom,
  };

  enum class MarkerSchema : std::uint8_t {
    Ksyn1 = 0,
    Custom,
  };

  constexpr std::string_view markerDomainName(MarkerDomain domain) noexcept {
    switch (domain) {
      case MarkerDomain::Jni:
        return "jni";
      case MarkerDomain::Shader:
        return "shader";
      case MarkerDomain::Asset:
        return "asset";
      case MarkerDomain::Swift:
        return "swift";
      case MarkerDomain::Wasm:
        return "wasm";
      case MarkerDomain::Custom:
        return "custom";
    }
    return "custom";
  }

  constexpr MarkerDomain parseMarkerDomain(std::string_view name) noexcept {
    if (name == "jni") {
      return MarkerDomain::Jni;
    }
    if (name == "shader") {
      return MarkerDomain::Shader;
    }
    if (name == "asset") {
      return MarkerDomain::Asset;
    }
    if (name == "swift") {
      return MarkerDomain::Swift;
    }
    if (name == "wasm") {
      return MarkerDomain::Wasm;
    }
    return MarkerDomain::Custom;
  }

  constexpr std::string_view markerSchemaName(MarkerSchema schema) noexcept {
    switch (schema) {
      case MarkerSchema::Ksyn1:
        return "ksyn1";
      case MarkerSchema::Custom:
        return "custom";
    }
    return "custom";
  }

  struct CustomSchemaConfig {
    std::string name;
    std::string prefix;
    MarkerDomain default_domain = MarkerDomain::Custom;
    char delimiter = '\0';
    std::uint8_t field_count = 4;
    // Field mapping (0-based indices into extracted fields; -1 = none/default).
    int target_field = 0;
    int symbol_field = 1;
    // When empty and target_field==0, symbol_field==1, fields[2..] are joined with '|'.
    std::vector<int> meta_fields;
  };

  struct MarkerProvenance {
    std::string file;
    std::string section;
    std::uint64_t file_offset = 0;
    std::uint64_t vaddr = 0;
    std::string owner_symbol;

    [[nodiscard]] bool operator==(const MarkerProvenance&) const = default;
  };

  struct MarkerRecord {
    MarkerSchema schema = MarkerSchema::Ksyn1;
    MarkerDomain domain = MarkerDomain::Custom;
    std::string target;
    std::string symbol;
    std::string meta;
    std::string raw_domain;
    MarkerProvenance provenance;

    [[nodiscard]] std::string_view domainString() const noexcept {
      if (domain == MarkerDomain::Custom && !raw_domain.empty()) {
        return raw_domain;
      }
      return markerDomainName(domain);
    }

    [[nodiscard]] std::string canonicalKey() const {
      std::string key;
      const std::string_view dom = domainString();
      key.reserve(dom.size() + target.size() + symbol.size() + meta.size() + 3);
      key.append(dom);
      key.push_back('\x1f');
      key.append(target);
      key.push_back('\x1f');
      key.append(symbol);
      key.push_back('\x1f');
      key.append(meta);
      return key;
    }

    [[nodiscard]] bool operator==(const MarkerRecord&) const = default;
  };

}  // namespace keepsync
