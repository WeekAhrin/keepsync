#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/config.hpp"
#include "keepsync/base/scanner.hpp"

namespace keepsync {

  struct BudgetCheck {
    std::string name;  // e.g. "max_rodata", "forbidden_symbols:inflate", "required_markers:..."
    std::string kind;  // "size" | "count" | "forbidden_symbol" | "required_marker"
    bool passed = true;
    bool skipped = false;  // input unavailable (e.g. no DEX supplied): counts as passed
    std::uint64_t actual = 0;
    std::uint64_t limit = 0;  // 0 for non-numeric checks
    std::string detail;       // human readable explanation
  };

  struct BudgetReport {
    bool passed = true;
    std::vector<BudgetCheck> checks;

    [[nodiscard]] std::size_t failures() const noexcept {
      std::size_t n = 0;
      for (const auto& c : checks) {
        n += c.passed ? 0 : 1;
      }
      return n;
    }
  };

  // Evaluates `[budgets]`. `dex` may be nullptr (DEX budgets are then reported as skipped).
  // File sizes use `std::filesystem::file_size` on `image.path` / `dex->path` (skipped when the
  // file is no longer on disk).
  [[nodiscard]] BudgetReport evaluateBudgets(const BudgetsConfig& budgets,
                                             const BinaryImage& image,
                                             const ScanResult& scan,
                                             const DexImage* dex = nullptr);

  [[nodiscard]] std::string formatBudgetReport(const BudgetReport& report, bool color);

  // Section group totals used by budgets, exposed for reports/tests.
  [[nodiscard]] std::uint64_t sumSectionBytes(const BinaryImage& image, std::string_view group);
  // group: "text" | "rodata" | "data" | "bss" | "eh_frame"
  [[nodiscard]] std::uint64_t dynsymCount(const BinaryImage& image);

}  // namespace keepsync
