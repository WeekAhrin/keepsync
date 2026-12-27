#include "keepsync/base/scanner.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/hash.hpp"
#include "keepsync/formats/format_detector.hpp"
#include "keepsync/io/mapped_file.hpp"
#include "keepsync/simd/needle_search.hpp"
#include "keepsync/util/thread_pool.hpp"

namespace keepsync {
  namespace {

    using namespace std::string_view_literals;
    constexpr std::string_view kKsyn1Needle = "KSYN1\0"sv;

    // Reject obviously corrupt matches (e.g. a needle byte pattern inside random data).
    constexpr std::size_t kMaxFieldLength = 1024;
    constexpr std::size_t kMaxRecordLength = 4096;

    std::span<const std::uint8_t> asBytes(std::string_view sv) noexcept {
      return {reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size()};
    }

    bool isPrintableAsciiOrUtf8(std::string_view sv) noexcept {
      for (unsigned char c : sv) {
        if (c < 0x20 || c == 0x7F) {
          return false;
        }
      }
      return true;
    }

    bool isAllowedDomainChars(std::string_view sv) noexcept {
      if (sv.empty() || sv.size() > 64) {
        return false;
      }
      for (unsigned char c : sv) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) {
          return false;
        }
      }
      return true;
    }

    std::string normalizeClassInternal(std::string_view cls) {
      std::string out(cls);
      std::replace(out.begin(), out.end(), '.', '/');
      if (out.size() >= 2 && out.front() == 'L' && out.back() == ';') {
        out = out.substr(1, out.size() - 2);
      }
      return out;
    }

    // Reads `count` fields terminated by `delim` starting at `pos` inside `region`.
    // Returns false if any field runs past `region`, exceeds kMaxFieldLength, or contains
    // control bytes. For `delim == '\0'` the very last field MUST be NUL-terminated.
    bool readDelimitedFields(std::span<const std::uint8_t> region,
                             std::size_t pos,
                             char delim,
                             std::size_t count,
                             std::vector<std::string>& out_fields,
                             std::size_t& out_end) {
      out_fields.clear();
      out_fields.reserve(count);
      const std::size_t limit = std::min(region.size(), pos + kMaxRecordLength);
      std::size_t cur = pos;
      for (std::size_t i = 0; i < count; ++i) {
        if (cur >= limit) {
          return false;
        }
        const std::size_t field_limit = std::min(limit, cur + kMaxFieldLength + 1);
        std::size_t end = cur;
        while (end < field_limit && static_cast<char>(region[end]) != delim &&
               (delim == '\0' || region[end] != 0)) {
          ++end;
        }
        if (end >= field_limit) {
          return false;
        }
        const bool is_last = (i + 1 == count);
        const char term = static_cast<char>(region[end]);
        if (delim == '\0') {
          if (term != '\0') {
            return false;
          }
        } else {
          if (term != delim && !(is_last && term == '\0')) {
            return false;
          }
        }
        const std::string_view sv(reinterpret_cast<const char*>(region.data() + cur), end - cur);
        if (!isPrintableAsciiOrUtf8(sv)) {
          return false;
        }
        out_fields.emplace_back(sv);
        cur = end + 1;
      }
      out_end = cur;
      return true;
    }

    bool schemaEnabled(const ScanOptions& options, MarkerSchema schema) noexcept {
      return std::find(options.schemas.begin(), options.schemas.end(), schema) !=
             options.schemas.end();
    }

    bool isScanableSection(const SectionInfo& sec) noexcept {
      if (sec.file_size == 0) {
        return false;
      }
      if (sec.is_exec) {
        return false;
      }
      const std::string_view name = sec.name;
      if (name.starts_with(".rodata") || name.starts_with(".data.rel.ro") ||
          name.starts_with(".rdata") || name.starts_with(".keepsyn") ||
          name.starts_with(".keepsync") || name.starts_with("wasm.data.")) {
        return true;
      }
      if (name == "__const" || name == "__cstring" || name == "__keepsync" ||
          name == "__keepsync" || name == "__DATA,__keepsync" || name == "__DATA,__keepsync" ||
          name == "__TEXT,__const" || name == "__TEXT,__cstring" || name == "__TEXT,__keepsync" ||
          name == "__TEXT,__keepsync") {
        return true;
      }
      if (sec.segment == "__TEXT" &&
          (name == "__const" || name == "__cstring" || name.starts_with("__keepsyn"))) {
        return true;
      }
      if ((sec.segment == "__DATA" || sec.segment == "__DATA_CONST") &&
          name.starts_with("__keepsyn")) {
        return true;
      }
      return false;
    }

    // Finds the symbol whose [vaddr, vaddr+size) range encloses `vaddr`.
    std::string findOwnerSymbol(const BinaryImage& img, std::uint64_t vaddr) noexcept {
      if (vaddr == 0) {
        return {};
      }
      for (const auto& sym : img.symbols) {
        if (!sym.is_defined || sym.name.empty() || sym.size == 0) {
          continue;
        }
        if (vaddr >= sym.vaddr && (vaddr - sym.vaddr) < sym.size) {
          return sym.name;
        }
      }
      return {};
    }

    struct ScanRegion {
      std::size_t file_offset = 0;
      std::size_t length = 0;
      std::string section_name;
      std::uint64_t vaddr_base = 0;
    };

    std::vector<ScanRegion> selectScanRegions(std::span<const std::uint8_t> data,
                                              const BinaryImage& image,
                                              bool full_file_fallback,
                                              std::string& mode_out) {
      std::vector<ScanRegion> regions;
      if (full_file_fallback || image.format == BinaryFormat::Unknown) {
        mode_out = (image.format == BinaryFormat::Unknown) ? "full-file (unparsed)" : "full-file";
        if (!data.empty()) {
          regions.push_back(ScanRegion{
              .file_offset = 0,
              .length = data.size(),
              .section_name = "<file>",
              .vaddr_base = 0,
          });
        }
        return regions;
      }

      for (const auto& sec : image.sections) {
        if (!isScanableSection(sec)) {
          continue;
        }
        if (sec.file_offset >= data.size()) {
          continue;
        }
        const std::size_t avail = data.size() - static_cast<std::size_t>(sec.file_offset);
        const std::size_t len =
            static_cast<std::size_t>(std::min<std::uint64_t>(sec.file_size, avail));
        if (len == 0) {
          continue;
        }
        regions.push_back(ScanRegion{
            .file_offset = static_cast<std::size_t>(sec.file_offset),
            .length = len,
            .section_name = sec.name,
            .vaddr_base = sec.vaddr,
        });
      }

      if (regions.empty()) {
        // No recognized rodata/keepsync section — fall back to full file so nothing is missed.
        mode_out = "full-file";
        if (!data.empty()) {
          regions.push_back(ScanRegion{
              .file_offset = 0,
              .length = data.size(),
              .section_name = "<file>",
              .vaddr_base = 0,
          });
        }
        return regions;
      }

      mode_out = "sections";
      return regions;
    }

    struct PerFileScan {
      ScanFileInfo info;
      BinaryImage image;
      std::vector<MarkerRecord> markers;
    };

    PerFileScan scanOneBuffer(std::span<const std::uint8_t> data,
                              std::string_view path,
                              const ScanOptions& options) {
      PerFileScan res;
      res.info.path = std::string(path);
      res.info.size = data.size();

      if (options.hash_files) {
        res.info.digest = blake3Hex(data);
      }

      auto parsed = parseBinary(data, path);
      if (parsed) {
        res.image = std::move(*parsed);
        res.info.format = res.image.format;
      } else {
        res.info.format = BinaryFormat::Unknown;
        res.info.parse_error = parsed.error().message;
      }

      std::string mode;
      const auto regions = selectScanRegions(data, res.image, options.full_file_fallback, mode);
      res.info.section_scan = std::move(mode);

      for (const auto& region : regions) {
        const auto slice = data.subspan(region.file_offset, region.length);
        res.info.scanned_bytes += region.length;
        auto decoded = decodeMarkers(slice, region.file_offset, options);
        for (auto& dm : decoded) {
          dm.record.provenance.file = res.info.path;
          dm.record.provenance.section = region.section_name;
          dm.record.provenance.file_offset = dm.offset;
          if (region.vaddr_base != 0) {
            dm.record.provenance.vaddr = region.vaddr_base + (dm.offset - region.file_offset);
          } else if (auto va = res.image.fileOffsetToVaddr(dm.offset)) {
            dm.record.provenance.vaddr = *va;
          }
          if (dm.record.provenance.vaddr != 0) {
            dm.record.provenance.owner_symbol =
                findOwnerSymbol(res.image, dm.record.provenance.vaddr);
          }
          res.markers.push_back(std::move(dm.record));
        }
      }

      res.info.marker_count = res.markers.size();
      return res;
    }

    ScanResult mergePerFileScans(std::vector<PerFileScan>&& per_file,
                                 const ScanOptions& options,
                                 double elapsed_ms) {
      ScanResult out;
      out.simd_target = std::string(activeSimdTargetName());
      out.elapsed_ms = elapsed_ms;
      out.files.reserve(per_file.size());
      if (options.keep_images) {
        out.images.reserve(per_file.size());
      }

      std::map<std::string, std::pair<MarkerRecord, std::vector<MarkerProvenance>>> dedup;

      for (auto& pf : per_file) {
        out.total_bytes += pf.info.size;
        out.scanned_bytes += pf.info.scanned_bytes;
        if (!pf.info.parse_error.empty()) {
          out.warnings.push_back(pf.info.path + ": binary parse warning (" + pf.info.parse_error +
                                 "); scanned as raw bytes");
        }
        for (auto& m : pf.markers) {
          std::string key = m.canonicalKey();
          auto it = dedup.find(key);
          if (it == dedup.end()) {
            MarkerProvenance prov = m.provenance;
            dedup.emplace(
                std::move(key),
                std::make_pair(std::move(m), std::vector<MarkerProvenance>{std::move(prov)}));
          } else {
            it->second.second.push_back(std::move(m.provenance));
          }
        }
        out.files.push_back(std::move(pf.info));
        if (options.keep_images) {
          out.images.push_back(std::move(pf.image));
        }
      }

      out.markers.reserve(dedup.size());
      out.provenances.reserve(dedup.size());

      std::string digest_input;
      for (auto& [key, pair] : dedup) {
        digest_input.append(key);
        digest_input.push_back('\n');

        auto& provs = pair.second;
        std::sort(provs.begin(), provs.end(),
                  [](const MarkerProvenance& a, const MarkerProvenance& b) {
                    if (a.file != b.file) {
                      return a.file < b.file;
                    }
                    return a.file_offset < b.file_offset;
                  });
        provs.erase(std::unique(provs.begin(), provs.end()), provs.end());
        if (!provs.empty()) {
          pair.first.provenance = provs.front();
        }
        out.markers.push_back(std::move(pair.first));
        out.provenances.push_back(std::move(provs));
      }

      out.digest = blake3Hex(digest_input);
      if (elapsed_ms > 0.0) {
        const double seconds = elapsed_ms / 1000.0;
        out.throughput_gbps = (static_cast<double>(out.scanned_bytes) / 1e9) / seconds;
      }
      return out;
    }

  }  // namespace

  ScanOptions scanOptionsFromConfig(const Config& config) {
    ScanOptions opts;
    opts.schemas.clear();
    for (const auto& s : config.scan.schemas) {
      if (s == "ksyn1") {
        opts.schemas.push_back(MarkerSchema::Ksyn1);
      }
    }
    opts.custom_schemas = config.scan.custom_schemas;
    if (!config.jni.target_class.empty()) {
      opts.jni_target_class = normalizeClassInternal(config.jni.target_class);
    }
    opts.threads = config.scan.threads;
    opts.full_file_fallback = config.scan.full_file_fallback;
    return opts;
  }

  std::vector<DecodedMarker> decodeMarkers(std::span<const std::uint8_t> region,
                                           std::size_t base_offset,
                                           const ScanOptions& options) {
    std::vector<DecodedMarker> out;
    if (region.empty()) {
      return out;
    }

    const std::string default_jni_class = normalizeClassInternal(options.jni_target_class);
    std::vector<std::string> fields;

    // 1. KSYN1\0<domain>\0<target>\0<symbol>\0<meta>\0
    if (schemaEnabled(options, MarkerSchema::Ksyn1)) {
      const auto hits = findAllOccurrences(region, asBytes(kKsyn1Needle));
      for (std::size_t off : hits) {
        std::size_t end = 0;
        if (!readDelimitedFields(region, off + kKsyn1Needle.size(), '\0', 4, fields, end)) {
          continue;
        }
        if (!isAllowedDomainChars(fields[0])) {
          continue;
        }
        if (fields[1].empty() && fields[2].empty()) {
          continue;
        }
        MarkerRecord rec;
        rec.schema = MarkerSchema::Ksyn1;
        rec.domain = parseMarkerDomain(fields[0]);
        if (rec.domain == MarkerDomain::Custom && fields[0] != "custom") {
          rec.raw_domain = fields[0];
        }
        rec.target = fields[1];
        if (rec.domain == MarkerDomain::Jni && rec.target.empty()) {
          rec.target = default_jni_class;
        }
        rec.symbol = fields[2];
        rec.meta = fields[3];
        out.push_back(DecodedMarker{
            .record = std::move(rec),
            .offset = base_offset + off,
            .length = end - off,
        });
      }
    }

    // 2. Custom schemas (configured via [[scan.custom_schemas]])
    for (const auto& cs : options.custom_schemas) {
      if (cs.prefix.empty() || cs.field_count == 0) {
        continue;
      }
      const auto hits = findAllOccurrences(region, asBytes(cs.prefix));
      for (std::size_t off : hits) {
        std::size_t end = 0;
        if (!readDelimitedFields(region, off + cs.prefix.size(), cs.delimiter, cs.field_count,
                                 fields, end)) {
          continue;
        }
        MarkerRecord rec;
        rec.schema = MarkerSchema::Custom;
        rec.domain = cs.default_domain;
        if (rec.domain == MarkerDomain::Custom && !cs.name.empty()) {
          rec.raw_domain = cs.name;
        }
        const bool default_mapping =
            (cs.target_field == 0 && cs.symbol_field == 1 && cs.meta_fields.empty());
        if (default_mapping && fields.size() == 1) {
          rec.symbol = fields[0];
        } else {
          if (cs.target_field >= 0 && static_cast<std::size_t>(cs.target_field) < fields.size()) {
            rec.target = fields[static_cast<std::size_t>(cs.target_field)];
          }
          if (cs.symbol_field >= 0 && static_cast<std::size_t>(cs.symbol_field) < fields.size()) {
            rec.symbol = fields[static_cast<std::size_t>(cs.symbol_field)];
          }
          if (!cs.meta_fields.empty()) {
            for (int idx : cs.meta_fields) {
              if (idx >= 0 && static_cast<std::size_t>(idx) < fields.size() &&
                  !fields[static_cast<std::size_t>(idx)].empty()) {
                if (!rec.meta.empty()) {
                  rec.meta.push_back('|');
                }
                rec.meta.append(fields[static_cast<std::size_t>(idx)]);
              }
            }
          } else if (default_mapping && fields.size() >= 3) {
            rec.meta = fields[2];
            for (std::size_t i = 3; i < fields.size(); ++i) {
              if (!fields[i].empty()) {
                rec.meta.push_back('|');
                rec.meta.append(fields[i]);
              }
            }
          }
        }
        if (rec.domain == MarkerDomain::Jni && rec.target.empty()) {
          rec.target = default_jni_class;
        }
        if (rec.target.empty() && rec.symbol.empty()) {
          continue;
        }
        out.push_back(DecodedMarker{
            .record = std::move(rec),
            .offset = base_offset + off,
            .length = end - off,
        });
      }
    }

    std::sort(out.begin(), out.end(),
              [](const DecodedMarker& a, const DecodedMarker& b) { return a.offset < b.offset; });
    return out;
  }

  Result<ScanResult> scanBuffer(std::span<const std::uint8_t> data,
                                std::string_view path,
                                const ScanOptions& options) {
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<PerFileScan> per_file;
    per_file.push_back(scanOneBuffer(data, path, options));
    const auto t1 = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return mergePerFileScans(std::move(per_file), options, elapsed_ms);
  }

  Result<ScanResult> scanBinaries(std::span<const std::filesystem::path> paths,
                                  const ScanOptions& options) {
    if (paths.empty()) {
      return makeError<ScanResult>(ErrorCode::InvalidArgument, "no input binary paths provided");
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<PerFileScan> per_file(paths.size());

    ThreadPool pool(options.threads);
    pool.parallelFor(paths.size(), [&](std::size_t i) {
      const std::string pstr = paths[i].string();
      auto mapped = MappedFile::open(paths[i]);
      if (!mapped) {
        per_file[i].info.path = pstr;
        per_file[i].info.error = mapped.error().message;
        return;
      }
      per_file[i] = scanOneBuffer(mapped->bytes(), pstr, options);
    });

    const auto t1 = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    bool any_opened = false;
    for (const auto& pf : per_file) {
      if (pf.info.error.empty()) {
        any_opened = true;
        break;
      }
    }
    if (!any_opened) {
      return makeError<ScanResult>(
          ErrorCode::IoError,
          "failed to open any input binary (first error: " + per_file.front().info.error + ")");
    }

    return mergePerFileScans(std::move(per_file), options, elapsed_ms);
  }

}  // namespace keepsync
