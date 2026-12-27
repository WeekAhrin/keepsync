#pragma once

#include <string>
#include <string_view>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/budget.hpp"
#include "keepsync/base/scanner.hpp"

namespace keepsync {

  // Machine-readable report (UTF-8 JSON, 2-space indented). Any pointer may be null.
  // Top-level keys: tool, version, schema_version, scan, binary, markers, dex, budgets.
  [[nodiscard]] std::string renderJsonReport(const ScanResult& scan,
                                             const BinaryImage* image,
                                             const DexImage* dex,
                                             const BudgetReport* budgets);

  // Self-contained single-file HTML dashboard (inline CSS/JS, no external resources): dark/light
  // toggle, interactive SVG treemap (sections / symbols by subsystem), filterable marker table,
  // budget badges.
  [[nodiscard]] std::string renderHtmlReport(const ScanResult& scan,
                                             const BinaryImage* image,
                                             const DexImage* dex,
                                             const BudgetReport* budgets);

  // Coarse subsystem bucket of a (possibly Itanium-mangled) symbol name, e.g. "app::Renderer",
  // "jni", "std", "(c)" — used by the treemap grouping.
  [[nodiscard]] std::string symbolSubsystem(std::string_view name);

}  // namespace keepsync
