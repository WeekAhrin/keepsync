#include "keepsync/base/explainer.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <vector>

#include "keepsync/formats/format_detector.hpp"
#include "keepsync/io/mapped_file.hpp"

namespace keepsync {
  namespace {

    bool containsQuery(const MarkerRecord& m, std::string_view query) {
      if (query.empty()) {
        return true;
      }
      return m.domainString().find(query) != std::string_view::npos ||
             m.target.find(query) != std::string::npos ||
             m.symbol.find(query) != std::string::npos || m.meta.find(query) != std::string::npos ||
             m.provenance.file.find(query) != std::string::npos;
    }

    std::string formatHex(std::uint64_t val) {
      std::ostringstream oss;
      oss << "0x" << std::hex << std::nouppercase << val;
      return oss.str();
    }

    std::string markerShortLabel(const MarkerRecord& m) {
      std::string out(m.domainString());
      out.push_back(':');
      out.append(m.target);
      out.push_back(':');
      out.append(m.symbol);
      return out;
    }

    std::string findEnclosingSymbol(const BinaryImage& img, std::uint64_t vaddr) {
      const SymbolInfo* best = nullptr;
      for (const auto& sym : img.symbols) {
        if (!sym.is_defined || sym.name.empty()) {
          continue;
        }
        if (sym.size > 0) {
          if (vaddr >= sym.vaddr && (vaddr - sym.vaddr) < sym.size) {
            if (!best || sym.is_function) {
              best = &sym;
            }
          }
        }
      }
      if (best) {
        return best->name;
      }
      // Fallback: nearest preceding function symbol in the same section within 64 KiB.
      const SectionInfo* sec = img.findSectionByVaddr(vaddr);
      std::uint64_t best_dist = 65536;
      for (const auto& sym : img.symbols) {
        if (!sym.is_defined || !sym.is_function || sym.name.empty() || sym.vaddr > vaddr) {
          continue;
        }
        if (sec && img.findSectionByVaddr(sym.vaddr) != sec) {
          continue;
        }
        const std::uint64_t dist = vaddr - sym.vaddr;
        if (dist < best_dist) {
          best_dist = dist;
          best = &sym;
        }
      }
      return best ? best->name : std::string{};
    }

    bool relocTargetsMarker(const BinaryImage& img,
                            const RelocationInfo& rel,
                            const MarkerProvenance& loc) {
      // Case 1: direct virtual address match (common in linked ELF/Mach-O).
      if (loc.vaddr != 0) {
        if (rel.addend != 0 && rel.symbol_index == 0) {
          if (static_cast<std::uint64_t>(rel.addend) == loc.vaddr) {
            return true;
          }
        }
        if (rel.symbol_index < img.symbols.size()) {
          const auto& target_sym = img.symbols[rel.symbol_index];
          const std::int64_t eff = static_cast<std::int64_t>(target_sym.vaddr) + rel.addend;
          if (eff >= 0 && static_cast<std::uint64_t>(eff) == loc.vaddr) {
            return true;
          }
          // Section-relative relocation (STT_SECTION symbol + addend into section).
          if (target_sym.size == 0 && target_sym.vaddr != 0 &&
              static_cast<std::int64_t>(target_sym.vaddr) + rel.addend >= 0) {
            const std::uint64_t hit = static_cast<std::uint64_t>(
                static_cast<std::int64_t>(target_sym.vaddr) + rel.addend);
            if (hit == loc.vaddr) {
              return true;
            }
          }
          // Fallback: marker lives inside the target symbol's extent.
          if (target_sym.size > 0 && loc.vaddr >= target_sym.vaddr &&
              (loc.vaddr - target_sym.vaddr) < target_sym.size) {
            return true;
          }
        }
      }
      // Case 2: owner symbol name match.
      if (!loc.owner_symbol.empty() && rel.symbol_name == loc.owner_symbol) {
        return true;
      }
      return false;
    }

    void collectRelocReferrers(const BinaryImage& img,
                               const std::string& source_label,
                               const MarkerProvenance& loc,
                               std::vector<ExplainReferrer>& out,
                               std::unordered_set<std::string>& seen,
                               std::size_t max_refs,
                               std::string_view kind) {
      for (const auto& rel : img.relocations) {
        if (out.size() >= max_refs) {
          return;
        }
        if (!relocTargetsMarker(img, rel, loc)) {
          continue;
        }
        std::string caller = findEnclosingSymbol(img, rel.offset);
        std::string sec_name;
        if (const SectionInfo* sec = img.findSectionByVaddr(rel.offset)) {
          sec_name = sec->name;
        }
        std::string dedup_key =
            source_label + "|" + caller + "|" + sec_name + "|" + std::to_string(rel.offset);
        if (!seen.insert(dedup_key).second) {
          continue;
        }
        out.push_back(ExplainReferrer{
            .symbol = std::move(caller),
            .source_file = source_label,
            .section = std::move(sec_name),
            .offset = rel.offset,
            .kind = std::string(kind),
        });
      }
    }

    // Minimal cross-platform UNIX `ar` archive reader (handles `.a` and `.lib` static archives).
    struct ArMember {
      std::string name;
      std::span<const std::uint8_t> bytes;
    };

    std::vector<ArMember> parseArArchive(std::span<const std::uint8_t> data) {
      std::vector<ArMember> members;
      constexpr std::string_view kArMagic = "!<arch>\n";
      if (data.size() < kArMagic.size()) {
        return members;
      }
      const std::string_view head(reinterpret_cast<const char*>(data.data()), kArMagic.size());
      if (head != kArMagic) {
        return members;
      }
      std::string_view strtab;
      std::size_t pos = kArMagic.size();
      while (pos + 60 <= data.size()) {
        const char* hdr = reinterpret_cast<const char*>(data.data() + pos);
        if (hdr[58] != '`' || hdr[59] != '\n') {
          break;
        }
        std::string_view raw_name(hdr, 16);
        std::string_view raw_size(hdr + 48, 10);
        while (!raw_size.empty() && raw_size.back() == ' ') {
          raw_size.remove_suffix(1);
        }
        std::uint64_t msize = 0;
        const auto [ptr, ec] =
            std::from_chars(raw_size.data(), raw_size.data() + raw_size.size(), msize);
        if (ec != std::errc{} || ptr != raw_size.data() + raw_size.size()) {
          break;
        }
        pos += 60;
        if (msize > data.size() - pos) {
          break;
        }
        const auto payload = data.subspan(pos, static_cast<std::size_t>(msize));
        pos += static_cast<std::size_t>(msize);
        if ((pos & 1U) != 0 && pos < data.size()) {
          ++pos;
        }

        while (!raw_name.empty() && raw_name.back() == ' ') {
          raw_name.remove_suffix(1);
        }
        if (raw_name == "/" || raw_name == "/SYM64/" || raw_name == "__.SYMDEF" ||
            raw_name == "__.SYMDEF SORTED") {
          continue;
        }
        if (raw_name == "//") {
          strtab = std::string_view(reinterpret_cast<const char*>(payload.data()), payload.size());
          continue;
        }
        std::string name;
        if (raw_name.starts_with("#1/")) {
          std::uint64_t ext_len = 0;
          const auto num = raw_name.substr(3);
          const auto [np, nec] = std::from_chars(num.data(), num.data() + num.size(), ext_len);
          if (nec != std::errc{} || np != num.data() + num.size() || ext_len > payload.size()) {
            continue;
          }
          name = std::string(reinterpret_cast<const char*>(payload.data()),
                             static_cast<std::size_t>(ext_len));
          while (!name.empty() && name.back() == '\0') {
            name.pop_back();
          }
          members.push_back(ArMember{
              .name = std::move(name),
              .bytes = payload.subspan(static_cast<std::size_t>(ext_len)),
          });
          continue;
        }
        if (raw_name.starts_with("/") && !strtab.empty()) {
          std::uint64_t off = 0;
          const auto num = raw_name.substr(1);
          const auto [np, nec] = std::from_chars(num.data(), num.data() + num.size(), off);
          if (nec == std::errc{} && off < strtab.size()) {
            std::size_t end = strtab.find('\n', static_cast<std::size_t>(off));
            if (end == std::string_view::npos) {
              end = strtab.size();
            }
            name = std::string(
                strtab.substr(static_cast<std::size_t>(off), end - static_cast<std::size_t>(off)));
            if (!name.empty() && name.back() == '/') {
              name.pop_back();
            }
          }
        } else {
          name = std::string(raw_name);
          if (!name.empty() && name.back() == '/') {
            name.pop_back();
          }
        }
        members.push_back(ArMember{.name = std::move(name), .bytes = payload});
      }
      return members;
    }

    void scanObjectForMarker(std::span<const std::uint8_t> obj_bytes,
                             const std::string& obj_label,
                             const MarkerRecord& marker,
                             const ScanOptions& scan_opts,
                             std::vector<ExplainReferrer>& out,
                             std::unordered_set<std::string>& seen,
                             std::size_t max_refs) {
      if (out.size() >= max_refs) {
        return;
      }
      auto sub_scan = scanBuffer(obj_bytes, obj_label, scan_opts);
      if (!sub_scan || sub_scan->markers.empty()) {
        return;
      }
      const std::string target_key = marker.canonicalKey();
      const BinaryImage* obj_img = sub_scan->primaryImage();
      for (std::size_t i = 0; i < sub_scan->markers.size(); ++i) {
        if (sub_scan->markers[i].canonicalKey() != target_key) {
          continue;
        }
        const auto& prov = sub_scan->markers[i].provenance;
        const std::size_t before = out.size();
        if (obj_img) {
          collectRelocReferrers(*obj_img, obj_label, prov, out, seen, max_refs,
                                "object-relocation");
        }
        if (out.size() == before && out.size() < max_refs) {
          std::string dedup_key =
              obj_label + "|owner|" + prov.owner_symbol + "|" + std::to_string(prov.file_offset);
          if (seen.insert(dedup_key).second) {
            out.push_back(ExplainReferrer{
                .symbol = prov.owner_symbol,
                .source_file = obj_label,
                .section = prov.section,
                .offset = prov.file_offset,
                .kind = "owner",
            });
          }
        }
      }
    }

    std::string buildChain(const ExplainEntry& entry) {
      const std::string mlabel = markerShortLabel(entry.marker);
      const std::string loc = entry.location.file + ":" + entry.location.section + "+" +
                              formatHex(entry.location.file_offset);
      if (entry.referrers.empty()) {
        return "<unresolved> -> " + mlabel + " -> " + loc;
      }
      std::ostringstream oss;
      for (std::size_t i = 0; i < entry.referrers.size(); ++i) {
        if (i > 0) {
          oss << '\n';
        }
        const auto& r = entry.referrers[i];
        const std::string caller =
            r.symbol.empty()
                ? (r.section.empty() ? "<unknown>" : r.section + "+" + formatHex(r.offset))
                : r.symbol;
        oss << caller << " -> " << mlabel << " -> " << loc;
        if (!r.source_file.empty() && r.source_file != entry.location.file) {
          oss << " (via " << r.source_file << ")";
        }
      }
      return oss.str();
    }

    std::string toLowerAscii(std::string_view sv) {
      std::string out;
      out.reserve(sv.size());
      for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
      }
      return out;
    }

  }  // namespace

  Result<ExplainResult> explainMarkers(const BinaryImage& image,
                                       const ScanResult& scan,
                                       std::string_view query,
                                       const ExplainOptions& options) {
    ExplainResult result;
    result.query = std::string(query);

    std::vector<std::filesystem::path> obj_files;
    if (!options.objects_dir.empty()) {
      std::error_code ec;
      if (!std::filesystem::exists(options.objects_dir, ec)) {
        result.notes.push_back("objects directory does not exist: " + options.objects_dir.string());
      } else {
        for (const auto& ent : std::filesystem::recursive_directory_iterator(
                 options.objects_dir, std::filesystem::directory_options::skip_permission_denied,
                 ec)) {
          if (!ent.is_regular_file(ec)) {
            continue;
          }
          const std::string ext = toLowerAscii(ent.path().extension().string());
          if (ext == ".o" || ext == ".obj" || ext == ".a" || ext == ".lib") {
            obj_files.push_back(ent.path());
          }
        }
        std::sort(obj_files.begin(), obj_files.end());
      }
    }

    ScanOptions obj_scan_opts;
    obj_scan_opts.hash_files = false;
    obj_scan_opts.keep_images = true;

    for (const auto& m : scan.markers) {
      if (result.entries.size() >= options.max_entries) {
        result.notes.push_back("results truncated at max_entries=" +
                               std::to_string(options.max_entries));
        break;
      }
      if (!containsQuery(m, query)) {
        continue;
      }

      ExplainEntry entry;
      entry.marker = m;
      entry.location = m.provenance;
      std::unordered_set<std::string> seen;

      // 1. Relocations in the main binary image.
      collectRelocReferrers(image, image.path, entry.location, entry.referrers, seen,
                            options.max_referrers, "relocation");

      // 2. Owner symbol in the main binary (if known).
      if (!entry.location.owner_symbol.empty() && entry.referrers.size() < options.max_referrers) {
        std::string key = image.path + "|owner|" + entry.location.owner_symbol;
        if (seen.insert(key).second) {
          entry.referrers.push_back(ExplainReferrer{
              .symbol = entry.location.owner_symbol,
              .source_file = image.path,
              .section = entry.location.section,
              .offset =
                  entry.location.vaddr != 0 ? entry.location.vaddr : entry.location.file_offset,
              .kind = "owner",
          });
        }
      }

      // 3. Optional object / static-archive sweep for stripped/resolved relocations.
      for (const auto& obj_path : obj_files) {
        if (entry.referrers.size() >= options.max_referrers) {
          break;
        }
        auto mapped = MappedFile::open(obj_path);
        if (!mapped) {
          continue;
        }
        const std::string ext = toLowerAscii(obj_path.extension().string());
        if (ext == ".a" || ext == ".lib") {
          const auto members = parseArArchive(mapped->bytes());
          for (const auto& mem : members) {
            if (entry.referrers.size() >= options.max_referrers) {
              break;
            }
            const std::string label = obj_path.string() + "(" + mem.name + ")";
            scanObjectForMarker(mem.bytes, label, m, obj_scan_opts, entry.referrers, seen,
                                options.max_referrers);
          }
        } else {
          scanObjectForMarker(mapped->bytes(), obj_path.string(), m, obj_scan_opts, entry.referrers,
                              seen, options.max_referrers);
        }
      }

      entry.chain = buildChain(entry);
      result.entries.push_back(std::move(entry));
    }

    return result;
  }

  std::string formatExplain(const ExplainResult& result, bool color) {
    const std::string_view c_reset = color ? "\x1b[0m" : "";
    const std::string_view c_bold = color ? "\x1b[1m" : "";
    const std::string_view c_cyan = color ? "\x1b[36m" : "";
    const std::string_view c_dim = color ? "\x1b[2m" : "";

    std::ostringstream oss;
    if (result.entries.empty()) {
      oss << "No markers matched query '" << result.query << "'.\n";
      for (const auto& n : result.notes) {
        oss << c_dim << "note: " << n << c_reset << "\n";
      }
      return oss.str();
    }

    oss << c_bold << "Explain '" << result.query << "' (" << result.entries.size() << " match(es))"
        << c_reset << "\n";
    for (const auto& e : result.entries) {
      oss << "  " << c_cyan << markerShortLabel(e.marker) << c_reset;
      if (!e.marker.meta.empty()) {
        oss << c_dim << " [" << e.marker.meta << "]" << c_reset;
      }
      oss << "\n";
      std::istringstream lines(e.chain);
      std::string line;
      while (std::getline(lines, line)) {
        oss << "    " << line << "\n";
      }
    }
    for (const auto& n : result.notes) {
      oss << c_dim << "note: " << n << c_reset << "\n";
    }
    return oss.str();
  }

}  // namespace keepsync
