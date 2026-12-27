#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/binary_info.hpp"
#include "keepsync/base/config.hpp"
#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"

namespace keepsync {

  struct ScanOptions {
    // Built-in decoders to run. `Custom` is implied by a non-empty `custom_schemas`.
    std::vector<MarkerSchema> schemas = {MarkerSchema::Ksyn1};
    std::vector<CustomSchemaConfig> custom_schemas;
    // Default JVM class used as target for empty-target `jni` markers and custom JNI schemas.
    std::string jni_target_class;
    // 0 = hardware concurrency.
    std::size_t threads = 0;
    // Scan the whole file instead of only data/rodata sections.
    bool full_file_fallback = false;
    // Retain parsed `BinaryImage`s in `ScanResult::images` (needed by
    // verify/explain/budget/report).
    bool keep_images = true;
    // Compute a BLAKE3 digest of every input file (`ScanFileInfo::digest`).
    bool hash_files = true;
  };

  [[nodiscard]] ScanOptions scanOptionsFromConfig(const Config& config);

  struct ScanFileInfo {
    std::string path;
    BinaryFormat format = BinaryFormat::Unknown;
    std::uint64_t size = 0;
    std::uint64_t scanned_bytes = 0;
    std::size_t marker_count = 0;  // raw (pre-dedup) markers decoded from this file
    std::string digest;            // BLAKE3 hex of the file bytes ("" when hash_files == false)
    std::string section_scan;      // "sections" | "full-file" | "full-file (unparsed)"
    std::string error;             // open failure; non-empty => file contributed nothing
    std::string parse_error;       // binary parse failure (file was scanned as raw bytes)
  };

  struct ScanResult {
    // Deduplicated by `MarkerRecord::canonicalKey()`, sorted by canonical key (deterministic).
    // `markers[i].provenance` is the first (primary) occurrence.
    std::vector<MarkerRecord> markers;
    // Parallel to `markers`: every occurrence (primary first), sorted by (file, offset).
    std::vector<std::vector<MarkerProvenance>> provenances;
    // One entry per requested input path, in request order.
    std::vector<ScanFileInfo> files;
    // Parallel to `files`; `format == Unknown` when the file failed to open or parse.
    // Empty when `ScanOptions::keep_images == false`.
    std::vector<BinaryImage> images;

    std::string digest;  // BLAKE3 hex over the sorted canonical marker keys
    std::uint64_t total_bytes = 0;
    std::uint64_t scanned_bytes = 0;
    double elapsed_ms = 0.0;
    double throughput_gbps = 0.0;  // scanned_bytes / elapsed, GB/s (1e9 bytes)
    std::string simd_target;       // activeSimdTargetName()
    std::vector<std::string> warnings;

    [[nodiscard]] std::size_t count(MarkerDomain domain) const noexcept {
      std::size_t n = 0;
      for (const auto& m : markers) {
        n += (m.domain == domain) ? 1 : 0;
      }
      return n;
    }

    [[nodiscard]] std::vector<const MarkerRecord*> byDomain(MarkerDomain domain) const {
      std::vector<const MarkerRecord*> out;
      for (const auto& m : markers) {
        if (m.domain == domain) {
          out.push_back(&m);
        }
      }
      return out;
    }

    // First successfully parsed image (nullptr if none).
    [[nodiscard]] const BinaryImage* primaryImage() const noexcept {
      for (const auto& img : images) {
        if (img.format != BinaryFormat::Unknown) {
          return &img;
        }
      }
      return nullptr;
    }

    [[nodiscard]] std::size_t errorCount() const noexcept {
      std::size_t n = 0;
      for (const auto& f : files) {
        n += (!f.error.empty() || !f.parse_error.empty()) ? 1 : 0;
      }
      return n;
    }
  };

  // Scans 1..N binaries in parallel. Fails only when no input could be opened (or `paths` is
  // empty); per-file failures are reported in `ScanResult::files[i].error`.
  [[nodiscard]] Result<ScanResult> scanBinaries(std::span<const std::filesystem::path> paths,
                                                const ScanOptions& options = {});

  // Scans an in-memory image (used by tests, `explain --objects`, archives).
  [[nodiscard]] Result<ScanResult> scanBuffer(std::span<const std::uint8_t> data,
                                              std::string_view path,
                                              const ScanOptions& options = {});

  // Decodes markers from a raw byte region (no format parsing; offsets are region-relative +
  // `base_offset`). Exposed for tests and for the explainer.
  struct DecodedMarker {
    MarkerRecord record;
    std::size_t offset = 0;  // absolute offset of the needle
    std::size_t length = 0;  // total encoded length in bytes (needle .. final NUL)
  };
  [[nodiscard]] std::vector<DecodedMarker> decodeMarkers(std::span<const std::uint8_t> region,
                                                         std::size_t base_offset,
                                                         const ScanOptions& options);

}  // namespace keepsync
