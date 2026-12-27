#include "keepsync/base/differ.hpp"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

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

    std::string escapeMarkdownCell(std::string_view sv) {
      std::string out;
      out.reserve(sv.size());
      for (char c : sv) {
        if (c == '|') {
          out.append("\\|");
        } else if (c == '\n' || c == '\r') {
          out.push_back(' ');
        } else {
          out.push_back(c);
        }
      }
      return out;
    }

    std::string markerLabel(const MarkerRecord& m) {
      std::string out(m.domainString());
      out.push_back(':');
      out.append(m.target);
      out.push_back(':');
      out.append(m.symbol);
      if (!m.meta.empty()) {
        out.append(" (");
        out.append(m.meta);
        out.push_back(')');
      }
      return out;
    }

    std::unordered_map<std::string, std::uint64_t> aggregateSections(const BinaryImage& img) {
      std::unordered_map<std::string, std::uint64_t> out;
      for (const auto& s : img.sections) {
        if (s.name.empty()) {
          continue;
        }
        out[s.name] += sectionBytes(s);
      }
      return out;
    }

    std::unordered_map<std::string, std::uint64_t> aggregateDefinedSymbols(const BinaryImage& img) {
      std::unordered_map<std::string, std::uint64_t> out;
      for (const auto& sym : img.symbols) {
        if (!sym.is_defined || sym.name.empty() || sym.size == 0) {
          continue;
        }
        auto& slot = out[sym.name];
        slot = std::max(slot, sym.size);
      }
      return out;
    }

    std::uint64_t absDiff(std::int64_t v) noexcept {
      return v < 0 ? static_cast<std::uint64_t>(-(v + 1)) + 1ULL : static_cast<std::uint64_t>(v);
    }

    DexDelta computeDexDelta(const DexImage* old_dex, const DexImage* new_dex) {
      DexDelta dd;
      if (!old_dex && !new_dex) {
        return dd;
      }
      dd.present = true;
      std::set<std::string> old_classes;
      std::set<std::string> new_classes;
      std::set<std::string> old_methods;
      std::set<std::string> new_methods;

      if (old_dex) {
        dd.old_file_bytes = safeFileSize(old_dex->path);
        dd.old_class_count = old_dex->classes.size();
        for (const auto& cls : old_dex->classes) {
          old_classes.insert(cls.descriptor);
          for (const auto& m : cls.methods) {
            old_methods.insert(cls.descriptor + "->" + m.name + m.descriptor);
          }
        }
        dd.old_method_count = old_methods.size();
      }
      if (new_dex) {
        dd.new_file_bytes = safeFileSize(new_dex->path);
        dd.new_class_count = new_dex->classes.size();
        for (const auto& cls : new_dex->classes) {
          new_classes.insert(cls.descriptor);
          for (const auto& m : cls.methods) {
            new_methods.insert(cls.descriptor + "->" + m.name + m.descriptor);
          }
        }
        dd.new_method_count = new_methods.size();
      }

      std::set_difference(new_classes.begin(), new_classes.end(), old_classes.begin(),
                          old_classes.end(), std::back_inserter(dd.added_classes));
      std::set_difference(old_classes.begin(), old_classes.end(), new_classes.begin(),
                          new_classes.end(), std::back_inserter(dd.removed_classes));
      std::set_difference(new_methods.begin(), new_methods.end(), old_methods.begin(),
                          old_methods.end(), std::back_inserter(dd.added_methods));
      std::set_difference(old_methods.begin(), old_methods.end(), new_methods.begin(),
                          new_methods.end(), std::back_inserter(dd.removed_methods));
      return dd;
    }

  }  // namespace

  std::string formatBytes(std::uint64_t bytes) {
    std::ostringstream oss;
    if (bytes < 1024ULL) {
      oss << bytes << " B";
    } else if (bytes < 1024ULL * 1024ULL) {
      oss << std::fixed << std::setprecision(1) << (static_cast<double>(bytes) / 1024.0) << " KiB";
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
      oss << std::fixed << std::setprecision(2) << (static_cast<double>(bytes) / (1024.0 * 1024.0))
          << " MiB";
    } else {
      oss << std::fixed << std::setprecision(2)
          << (static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0)) << " GiB";
    }
    return oss.str();
  }

  std::string formatSignedBytes(std::int64_t bytes) {
    if (bytes == 0) {
      return "0 B";
    }
    if (bytes > 0) {
      return "+" + formatBytes(static_cast<std::uint64_t>(bytes));
    }
    return "-" + formatBytes(absDiff(bytes));
  }

  DiffResult diffBinaries(const BinaryImage& old_image,
                          const ScanResult& old_scan,
                          const BinaryImage& new_image,
                          const ScanResult& new_scan,
                          const DexImage* old_dex,
                          const DexImage* new_dex,
                          const DiffOptions& options) {
    DiffResult diff;
    diff.old_path = old_image.path;
    diff.new_path = new_image.path;
    diff.old_file_bytes =
        !old_scan.files.empty() ? old_scan.files.front().size : safeFileSize(old_image.path);
    diff.new_file_bytes =
        !new_scan.files.empty() ? new_scan.files.front().size : safeFileSize(new_image.path);
    diff.file_delta = static_cast<std::int64_t>(diff.new_file_bytes) -
                      static_cast<std::int64_t>(diff.old_file_bytes);

    // Sections
    const auto old_secs = aggregateSections(old_image);
    const auto new_secs = aggregateSections(new_image);
    std::set<std::string> all_sec_names;
    for (const auto& [k, _] : old_secs) {
      all_sec_names.insert(k);
    }
    for (const auto& [k, _] : new_secs) {
      all_sec_names.insert(k);
    }
    for (const auto& name : all_sec_names) {
      const auto oit = old_secs.find(name);
      const auto nit = new_secs.find(name);
      const std::uint64_t osz = (oit != old_secs.end()) ? oit->second : 0;
      const std::uint64_t nsz = (nit != new_secs.end()) ? nit->second : 0;
      const std::int64_t delta = static_cast<std::int64_t>(nsz) - static_cast<std::int64_t>(osz);
      if (delta == 0 && (oit != old_secs.end()) == (nit != new_secs.end())) {
        continue;
      }
      if (absDiff(delta) < options.min_delta_bytes) {
        continue;
      }
      diff.sections.push_back(SectionDelta{
          .name = name,
          .old_size = osz,
          .new_size = nsz,
          .delta = delta,
          .added = (oit == old_secs.end()),
          .removed = (nit == new_secs.end()),
      });
    }
    std::sort(diff.sections.begin(), diff.sections.end(),
              [](const SectionDelta& a, const SectionDelta& b) {
                const auto da = absDiff(a.delta);
                const auto db = absDiff(b.delta);
                if (da != db) {
                  return da > db;
                }
                return a.name < b.name;
              });

    // Symbols
    const auto old_syms = aggregateDefinedSymbols(old_image);
    const auto new_syms = aggregateDefinedSymbols(new_image);
    std::set<std::string> all_sym_names;
    for (const auto& [k, _] : old_syms) {
      all_sym_names.insert(k);
    }
    for (const auto& [k, _] : new_syms) {
      all_sym_names.insert(k);
    }

    std::vector<SymbolDelta> grown;
    std::vector<SymbolDelta> shrunk;
    std::vector<SymbolDelta> added;
    std::vector<SymbolDelta> removed;

    for (const auto& name : all_sym_names) {
      const auto oit = old_syms.find(name);
      const auto nit = new_syms.find(name);
      if (oit == old_syms.end()) {
        ++diff.added_symbol_total;
        if (nit->second >= options.min_delta_bytes) {
          added.push_back(SymbolDelta{
              .name = name,
              .old_size = 0,
              .new_size = nit->second,
              .delta = static_cast<std::int64_t>(nit->second),
          });
        }
        continue;
      }
      if (nit == new_syms.end()) {
        ++diff.removed_symbol_total;
        if (oit->second >= options.min_delta_bytes) {
          removed.push_back(SymbolDelta{
              .name = name,
              .old_size = oit->second,
              .new_size = 0,
              .delta = -static_cast<std::int64_t>(oit->second),
          });
        }
        continue;
      }
      const std::int64_t d =
          static_cast<std::int64_t>(nit->second) - static_cast<std::int64_t>(oit->second);
      if (d == 0 || absDiff(d) < options.min_delta_bytes) {
        continue;
      }
      SymbolDelta sd{
          .name = name,
          .old_size = oit->second,
          .new_size = nit->second,
          .delta = d,
      };
      if (d > 0) {
        grown.push_back(std::move(sd));
      } else {
        shrunk.push_back(std::move(sd));
      }
    }

    std::sort(grown.begin(), grown.end(), [](const SymbolDelta& a, const SymbolDelta& b) {
      return a.delta != b.delta ? a.delta > b.delta : a.name < b.name;
    });
    std::sort(shrunk.begin(), shrunk.end(), [](const SymbolDelta& a, const SymbolDelta& b) {
      return a.delta != b.delta ? a.delta < b.delta : a.name < b.name;
    });
    std::sort(added.begin(), added.end(), [](const SymbolDelta& a, const SymbolDelta& b) {
      return a.new_size != b.new_size ? a.new_size > b.new_size : a.name < b.name;
    });
    std::sort(removed.begin(), removed.end(), [](const SymbolDelta& a, const SymbolDelta& b) {
      return a.old_size != b.old_size ? a.old_size > b.old_size : a.name < b.name;
    });

    auto cap = [&](std::vector<SymbolDelta>& v) {
      if (options.top_n > 0 && v.size() > options.top_n) {
        v.resize(options.top_n);
      }
    };
    cap(grown);
    cap(shrunk);
    cap(added);
    cap(removed);
    diff.grown_symbols = std::move(grown);
    diff.shrunk_symbols = std::move(shrunk);
    diff.added_symbols = std::move(added);
    diff.removed_symbols = std::move(removed);

    // Markers
    std::map<std::string, MarkerRecord> old_markers;
    std::map<std::string, MarkerRecord> new_markers;
    for (const auto& m : old_scan.markers) {
      old_markers.emplace(m.canonicalKey(), m);
    }
    for (const auto& m : new_scan.markers) {
      new_markers.emplace(m.canonicalKey(), m);
    }
    for (const auto& [k, m] : new_markers) {
      if (old_markers.find(k) == old_markers.end()) {
        diff.added_markers.push_back(m);
      } else {
        ++diff.unchanged_markers;
      }
    }
    for (const auto& [k, m] : old_markers) {
      if (new_markers.find(k) == new_markers.end()) {
        diff.removed_markers.push_back(m);
      }
    }

    // DEX
    diff.dex = computeDexDelta(old_dex, new_dex);
    return diff;
  }

  std::string formatDiffCli(const DiffResult& diff, bool color) {
    const std::string_view c_reset = color ? "\x1b[0m" : "";
    const std::string_view c_bold = color ? "\x1b[1m" : "";
    const std::string_view c_red = color ? "\x1b[31m" : "";
    const std::string_view c_green = color ? "\x1b[32m" : "";
    const std::string_view c_dim = color ? "\x1b[2m" : "";

    auto deltaColor = [&](std::int64_t d) -> std::string_view {
      if (!color || d == 0) {
        return "";
      }
      return d > 0 ? c_red : c_green;
    };

    std::ostringstream oss;
    oss << c_bold << "Binary Diff" << c_reset << ": " << diff.old_path << " -> " << diff.new_path
        << "\n";
    oss << "  File size: " << formatBytes(diff.old_file_bytes) << " -> "
        << formatBytes(diff.new_file_bytes) << " (" << deltaColor(diff.file_delta)
        << formatSignedBytes(diff.file_delta) << c_reset << ")\n";

    if (!diff.sections.empty()) {
      oss << "\n" << c_bold << "Sections" << c_reset << "\n";
      for (const auto& s : diff.sections) {
        oss << "  " << std::left << std::setw(26) << s.name << " " << std::right << std::setw(10)
            << formatBytes(s.old_size) << " -> " << std::setw(10) << formatBytes(s.new_size) << "  "
            << deltaColor(s.delta) << formatSignedBytes(s.delta) << c_reset;
        if (s.added) {
          oss << c_dim << " (added)" << c_reset;
        } else if (s.removed) {
          oss << c_dim << " (removed)" << c_reset;
        }
        oss << "\n";
      }
    }

    auto emitSyms = [&](std::string_view title, const std::vector<SymbolDelta>& list) {
      if (list.empty()) {
        return;
      }
      oss << "\n" << c_bold << title << c_reset << "\n";
      for (const auto& s : list) {
        oss << "  " << deltaColor(s.delta) << std::right << std::setw(12)
            << formatSignedBytes(s.delta) << c_reset << "  " << s.name << "\n";
      }
    };
    emitSyms("Top Grown Symbols", diff.grown_symbols);
    emitSyms("Top Shrunk Symbols", diff.shrunk_symbols);
    emitSyms("Top Added Symbols", diff.added_symbols);
    emitSyms("Top Removed Symbols", diff.removed_symbols);

    oss << "\n"
        << c_bold << "Markers" << c_reset << ": +" << diff.added_markers.size() << " / -"
        << diff.removed_markers.size() << " / =" << diff.unchanged_markers << "\n";
    for (const auto& m : diff.added_markers) {
      oss << "  " << c_green << "+ " << markerLabel(m) << c_reset << "\n";
    }
    for (const auto& m : diff.removed_markers) {
      oss << "  " << c_red << "- " << markerLabel(m) << c_reset << "\n";
    }

    if (diff.dex.present) {
      const std::int64_t fdelta = static_cast<std::int64_t>(diff.dex.new_file_bytes) -
                                  static_cast<std::int64_t>(diff.dex.old_file_bytes);
      const std::int64_t cdelta = static_cast<std::int64_t>(diff.dex.new_class_count) -
                                  static_cast<std::int64_t>(diff.dex.old_class_count);
      const std::int64_t mdelta = static_cast<std::int64_t>(diff.dex.new_method_count) -
                                  static_cast<std::int64_t>(diff.dex.old_method_count);
      oss << "\n"
          << c_bold << "DEX" << c_reset << ": " << formatBytes(diff.dex.old_file_bytes) << " -> "
          << formatBytes(diff.dex.new_file_bytes) << " (" << formatSignedBytes(fdelta)
          << "), classes " << diff.dex.old_class_count << " -> " << diff.dex.new_class_count << " ("
          << (cdelta >= 0 ? "+" : "") << cdelta << "), methods " << diff.dex.old_method_count
          << " -> " << diff.dex.new_method_count << " (" << (mdelta >= 0 ? "+" : "") << mdelta
          << ")\n";
    }

    return oss.str();
  }

  std::string formatDiffMarkdown(const DiffResult& diff) {
    std::ostringstream oss;
    oss << "## KeepSync Binary Diff\n\n";
    oss << "| Metric | Old | New | Delta |\n";
    oss << "| --- | ---: | ---: | ---: |\n";
    oss << "| File size | " << formatBytes(diff.old_file_bytes) << " | "
        << formatBytes(diff.new_file_bytes) << " | **" << formatSignedBytes(diff.file_delta)
        << "** |\n";
    oss << "| Markers | " << (diff.unchanged_markers + diff.removed_markers.size()) << " | "
        << (diff.unchanged_markers + diff.added_markers.size()) << " | +"
        << diff.added_markers.size() << " / -" << diff.removed_markers.size() << " |\n";
    if (diff.dex.present) {
      const std::int64_t dex_bytes = static_cast<std::int64_t>(diff.dex.new_file_bytes) -
                                     static_cast<std::int64_t>(diff.dex.old_file_bytes);
      const std::int64_t dex_cls = static_cast<std::int64_t>(diff.dex.new_class_count) -
                                   static_cast<std::int64_t>(diff.dex.old_class_count);
      const std::int64_t dex_mtd = static_cast<std::int64_t>(diff.dex.new_method_count) -
                                   static_cast<std::int64_t>(diff.dex.old_method_count);
      oss << "| DEX size | " << formatBytes(diff.dex.old_file_bytes) << " | "
          << formatBytes(diff.dex.new_file_bytes) << " | " << formatSignedBytes(dex_bytes)
          << " |\n";
      oss << "| DEX classes | " << diff.dex.old_class_count << " | " << diff.dex.new_class_count
          << " | " << (dex_cls >= 0 ? "+" : "") << dex_cls << " |\n";
      oss << "| DEX methods | " << diff.dex.old_method_count << " | " << diff.dex.new_method_count
          << " | " << (dex_mtd >= 0 ? "+" : "") << dex_mtd << " |\n";
    }

    if (!diff.sections.empty()) {
      oss << "\n### Section Deltas\n\n";
      oss << "| Section | Old | New | Delta |\n";
      oss << "| --- | ---: | ---: | ---: |\n";
      for (const auto& s : diff.sections) {
        oss << "| `" << escapeMarkdownCell(s.name) << "` | " << formatBytes(s.old_size) << " | "
            << formatBytes(s.new_size) << " | " << formatSignedBytes(s.delta);
        if (s.added) {
          oss << " *(new)*";
        } else if (s.removed) {
          oss << " *(removed)*";
        }
        oss << " |\n";
      }
    }

    auto emitSymTable = [&](std::string_view title, const std::vector<SymbolDelta>& list) {
      if (list.empty()) {
        return;
      }
      oss << "\n### " << title << "\n\n";
      oss << "| Symbol | Old | New | Delta |\n";
      oss << "| --- | ---: | ---: | ---: |\n";
      for (const auto& s : list) {
        oss << "| `" << escapeMarkdownCell(s.name) << "` | " << formatBytes(s.old_size) << " | "
            << formatBytes(s.new_size) << " | " << formatSignedBytes(s.delta) << " |\n";
      }
    };
    emitSymTable("Top Grown Symbols", diff.grown_symbols);
    emitSymTable("Top Shrunk Symbols", diff.shrunk_symbols);
    emitSymTable("Added Symbols", diff.added_symbols);
    emitSymTable("Removed Symbols", diff.removed_symbols);

    if (!diff.added_markers.empty() || !diff.removed_markers.empty()) {
      oss << "\n### Marker Changes\n\n";
      oss << "| Change | Domain | Target | Symbol | Meta |\n";
      oss << "| --- | --- | --- | --- | --- |\n";
      for (const auto& m : diff.added_markers) {
        oss << "| added | `" << escapeMarkdownCell(m.domainString()) << "` | `"
            << escapeMarkdownCell(m.target) << "` | `" << escapeMarkdownCell(m.symbol) << "` | "
            << escapeMarkdownCell(m.meta) << " |\n";
      }
      for (const auto& m : diff.removed_markers) {
        oss << "| removed | `" << escapeMarkdownCell(m.domainString()) << "` | `"
            << escapeMarkdownCell(m.target) << "` | `" << escapeMarkdownCell(m.symbol) << "` | "
            << escapeMarkdownCell(m.meta) << " |\n";
      }
    }

    return oss.str();
  }

}  // namespace keepsync
