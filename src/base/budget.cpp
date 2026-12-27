#include "keepsync/base/budget.hpp"

#include <filesystem>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>

#include "keepsync/base/differ.hpp"

namespace keepsync {
  namespace {

    std::uint64_t safeFileSize(const std::string& path) {
      if (path.empty()) {
        return 0;
      }
      std::error_code ec;
      const auto sz = std::filesystem::file_size(std::filesystem::path(path), ec);
      return ec ? 0 : static_cast<std::uint64_t>(sz);
    }

    bool sectionInGroup(const SectionInfo& sec, std::string_view group) noexcept {
      const std::string_view n = sec.name;
      if (group == "text") {
        return n == ".text" || n.starts_with(".text.") || n == "__text" || n == "__TEXT,__text";
      }
      if (group == "rodata") {
        return n == ".rodata" || n.starts_with(".rodata.") || n.starts_with(".data.rel.ro") ||
               n == ".rdata" || n.starts_with(".rdata$") || n == "__const" || n == "__cstring" ||
               n == "__TEXT,__const" || n == "__TEXT,__cstring" || n.starts_with(".keepsyn") ||
               n.starts_with("__keepsyn");
      }
      if (group == "data") {
        return n == ".data" || n.starts_with(".data.") ||
               (n == "__data" && !n.starts_with(".data.rel.ro")) || n == "__DATA,__data";
      }
      if (group == "bss") {
        return n == ".bss" || n.starts_with(".bss.") || n == "__bss" || n == "__DATA,__bss";
      }
      if (group == "eh_frame") {
        return n == ".eh_frame" || n.starts_with(".eh_frame") || n == "__eh_frame" ||
               n == "__TEXT,__eh_frame" || n == ".pdata" || n == ".xdata";
      }
      return false;
    }

    bool matchForbiddenPattern(std::string_view pattern,
                               std::string_view symbol_name,
                               bool& regex_error,
                               const std::regex* compiled) {
      if (compiled) {
        return std::regex_search(symbol_name.begin(), symbol_name.end(), *compiled);
      }
      if (regex_error) {
        return false;
      }
      return symbol_name.find(pattern) != std::string_view::npos;
    }

    bool markerMatchesSpec(const MarkerRecord& m, std::string_view spec) {
      // Structured `domain:target:symbol` (any segment may be `*` or empty).
      const std::size_t c1 = spec.find(':');
      if (c1 != std::string_view::npos) {
        const std::size_t c2 = spec.find(':', c1 + 1);
        const std::string_view dom = spec.substr(0, c1);
        const std::string_view target =
            (c2 == std::string_view::npos) ? spec.substr(c1 + 1) : spec.substr(c1 + 1, c2 - c1 - 1);
        const std::string_view sym =
            (c2 == std::string_view::npos) ? std::string_view{} : spec.substr(c2 + 1);
        const bool dom_ok = dom.empty() || dom == "*" || m.domainString() == dom;
        const bool tgt_ok = target.empty() || target == "*" || m.target == target ||
                            m.target.find(target) != std::string::npos;
        const bool sym_ok =
            sym.empty() || sym == "*" || m.symbol == sym || m.symbol.find(sym) != std::string::npos;
        return dom_ok && tgt_ok && sym_ok;
      }
      return m.target.find(spec) != std::string::npos || m.symbol.find(spec) != std::string::npos ||
             m.meta.find(spec) != std::string::npos;
    }

    void addSizeCheck(BudgetReport& report,
                      std::string name,
                      std::uint64_t actual,
                      std::uint64_t limit,
                      bool skipped = false,
                      std::string skip_reason = {}) {
      BudgetCheck chk;
      chk.name = std::move(name);
      chk.kind = "size";
      chk.actual = actual;
      chk.limit = limit;
      if (skipped) {
        chk.skipped = true;
        chk.passed = true;
        chk.detail = std::move(skip_reason);
      } else {
        chk.passed = (actual <= limit);
        chk.detail = formatBytes(actual) + (chk.passed ? " <= " : " > ") + formatBytes(limit);
      }
      if (!chk.passed) {
        report.passed = false;
      }
      report.checks.push_back(std::move(chk));
    }

    void addCountCheck(BudgetReport& report,
                       std::string name,
                       std::uint64_t actual,
                       std::uint64_t limit,
                       bool skipped = false,
                       std::string skip_reason = {}) {
      BudgetCheck chk;
      chk.name = std::move(name);
      chk.kind = "count";
      chk.actual = actual;
      chk.limit = limit;
      if (skipped) {
        chk.skipped = true;
        chk.passed = true;
        chk.detail = std::move(skip_reason);
      } else {
        chk.passed = (actual <= limit);
        chk.detail = std::to_string(actual) + (chk.passed ? " <= " : " > ") + std::to_string(limit);
      }
      if (!chk.passed) {
        report.passed = false;
      }
      report.checks.push_back(std::move(chk));
    }

  }  // namespace

  std::uint64_t sumSectionBytes(const BinaryImage& image, std::string_view group) {
    std::uint64_t total = 0;
    for (const auto& s : image.sections) {
      if (sectionInGroup(s, group)) {
        total += sectionBytes(s);
      }
    }
    return total;
  }

  std::uint64_t dynsymCount(const BinaryImage& image) {
    std::uint64_t n = 0;
    for (const auto& sym : image.symbols) {
      if (sym.is_exported || sym.is_imported) {
        ++n;
      }
    }
    if (n == 0 && !image.exports.empty()) {
      return image.exports.size() + image.imports.size();
    }
    return n;
  }

  BudgetReport evaluateBudgets(const BudgetsConfig& budgets,
                               const BinaryImage& image,
                               const ScanResult& scan,
                               const DexImage* dex) {
    BudgetReport report;

    if (budgets.max_file_bytes) {
      std::uint64_t fsz = 0;
      if (!scan.files.empty() && scan.files.front().path == image.path) {
        fsz = scan.files.front().size;
      } else {
        fsz = safeFileSize(image.path);
      }
      if (fsz == 0 && image.path.empty()) {
        addSizeCheck(report, "max_file_bytes", 0, *budgets.max_file_bytes, true,
                     "skipped (in-memory image)");
      } else {
        addSizeCheck(report, "max_file_bytes", fsz, *budgets.max_file_bytes);
      }
    }

    if (budgets.max_text) {
      addSizeCheck(report, "max_text", sumSectionBytes(image, "text"), *budgets.max_text);
    }
    if (budgets.max_rodata) {
      addSizeCheck(report, "max_rodata", sumSectionBytes(image, "rodata"), *budgets.max_rodata);
    }
    if (budgets.max_data) {
      addSizeCheck(report, "max_data", sumSectionBytes(image, "data"), *budgets.max_data);
    }
    if (budgets.max_bss) {
      addSizeCheck(report, "max_bss", sumSectionBytes(image, "bss"), *budgets.max_bss);
    }
    if (budgets.max_eh_frame) {
      addSizeCheck(report, "max_eh_frame", sumSectionBytes(image, "eh_frame"),
                   *budgets.max_eh_frame);
    }
    if (budgets.max_dynsym) {
      addCountCheck(report, "max_dynsym", dynsymCount(image), *budgets.max_dynsym);
    }

    if (budgets.max_dex_bytes) {
      if (!dex) {
        addSizeCheck(report, "max_dex_bytes", 0, *budgets.max_dex_bytes, true,
                     "skipped (no DEX supplied)");
      } else {
        const std::uint64_t dsz = safeFileSize(dex->path);
        addSizeCheck(report, "max_dex_bytes", dsz, *budgets.max_dex_bytes, dsz == 0,
                     "skipped (DEX file size unavailable)");
      }
    }

    if (budgets.max_dex_methods) {
      if (!dex) {
        addCountCheck(report, "max_dex_methods", 0, *budgets.max_dex_methods, true,
                      "skipped (no DEX supplied)");
      } else {
        std::uint64_t total_methods = 0;
        for (const auto& cls : dex->classes) {
          total_methods += cls.methods.size();
        }
        addCountCheck(report, "max_dex_methods", total_methods, *budgets.max_dex_methods);
      }
    }

    for (const auto& pat : budgets.forbidden_symbols) {
      std::string expr;
      bool is_regex = false;
      if (pat.starts_with("re:")) {
        expr = pat.substr(3);
        is_regex = true;
      } else if (pat.size() >= 2 && pat.front() == '/' && pat.back() == '/') {
        expr = pat.substr(1, pat.size() - 2);
        is_regex = true;
      }

      std::regex compiled;
      bool use_compiled = false;
      bool regex_err = false;
      if (is_regex) {
        try {
          compiled = std::regex(expr, std::regex::ECMAScript);
          use_compiled = true;
        } catch (const std::regex_error& e) {
          regex_err = true;
          report.passed = false;
          report.checks.push_back(BudgetCheck{
              .name = "forbidden_symbols:" + pat,
              .kind = "forbidden_symbol",
              .passed = false,
              .skipped = false,
              .actual = 0,
              .limit = 0,
              .detail = std::string("invalid regex: ") + e.what(),
          });
          continue;
        }
      }

      std::uint64_t hits = 0;
      std::string sample;
      for (const auto& sym : image.symbols) {
        if (!sym.is_defined || sym.name.empty()) {
          continue;
        }
        if (matchForbiddenPattern(pat, sym.name, regex_err, use_compiled ? &compiled : nullptr)) {
          ++hits;
          if (sample.empty()) {
            sample = sym.name;
          }
        }
      }

      BudgetCheck chk;
      chk.name = "forbidden_symbols:" + pat;
      chk.kind = "forbidden_symbol";
      chk.actual = hits;
      chk.limit = 0;
      chk.passed = (hits == 0);
      chk.detail =
          chk.passed ? "absent" : (std::to_string(hits) + " match(es), e.g. '" + sample + "'");
      if (!chk.passed) {
        report.passed = false;
      }
      report.checks.push_back(std::move(chk));
    }

    for (const auto& spec : budgets.required_markers) {
      bool found = false;
      for (const auto& m : scan.markers) {
        if (markerMatchesSpec(m, spec)) {
          found = true;
          break;
        }
      }
      BudgetCheck chk;
      chk.name = "required_markers:" + spec;
      chk.kind = "required_marker";
      chk.actual = found ? 1 : 0;
      chk.limit = 1;
      chk.passed = found;
      chk.detail = found ? "present" : "missing";
      if (!chk.passed) {
        report.passed = false;
      }
      report.checks.push_back(std::move(chk));
    }

    return report;
  }

  std::string formatBudgetReport(const BudgetReport& report, bool color) {
    const std::string_view c_reset = color ? "\x1b[0m" : "";
    const std::string_view c_green = color ? "\x1b[32m" : "";
    const std::string_view c_red = color ? "\x1b[31m" : "";
    const std::string_view c_dim = color ? "\x1b[2m" : "";

    std::ostringstream oss;
    for (const auto& c : report.checks) {
      std::string_view badge = c.skipped ? "SKIP" : (c.passed ? "PASS" : "FAIL");
      std::string_view bc = c.skipped ? c_dim : (c.passed ? c_green : c_red);
      oss << "[" << bc << badge << c_reset << "] " << c.name << ": " << c.detail << "\n";
    }
    oss << (report.passed ? c_green : c_red)
        << (report.passed ? "BUDGETS PASSED" : "BUDGETS FAILED") << c_reset << " ("
        << report.checks.size() << " check(s), " << report.failures() << " failure(s))\n";
    return oss.str();
  }

}  // namespace keepsync
