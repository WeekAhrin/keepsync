#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "keepsync/base/error.hpp"
#include "keepsync/base/marker.hpp"

namespace keepsync {

  // Shared helpers for the build-system adapters (R8, shaders, Apple, Wasm, assets).

  // Writes `content` to `path` only when the on-disk bytes differ (preserving
  // Gradle/CMake/Ninja incremental-build timestamps). Parent directories are
  // created on demand. Returns true when the file was (re)written, false when
  // it was already up to date.
  [[nodiscard]] Result<bool> writeFileIfChanged(const std::filesystem::path& path,
                                                std::string_view content);

  // Reads a whole file into memory (binary).
  [[nodiscard]] Result<std::string> readFileToString(const std::filesystem::path& path);

  // Splits `markers` and returns pointers to those whose domain matches.
  [[nodiscard]] std::vector<const MarkerRecord*> filterMarkers(
      std::span<const MarkerRecord> markers,
      MarkerDomain domain);

  // Sorts + deduplicates in place.
  void sortUnique(std::vector<std::string>& values);

  // Case helpers (ASCII only, locale independent).
  [[nodiscard]] std::string toUpperAscii(std::string_view text);
  [[nodiscard]] std::string toLowerAscii(std::string_view text);

  // Turns arbitrary text into an identifier made of [A-Z0-9_] (upper-case) —
  // used for CMake variables and C macros.
  [[nodiscard]] std::string toMacroIdent(std::string_view text);

  [[nodiscard]] std::string trimAscii(std::string_view text);

  // Quotes one argument for the host shell (POSIX single quotes / Windows
  // double quotes).
  [[nodiscard]] std::string quoteShellArg(std::string_view arg);

  struct ProcessResult {
    int exit_code = -1;
    std::string output;  // merged stdout + stderr
  };

  // Runs `argv[0] argv[1] ...` through the host shell (`popen` on POSIX,
  // `_popen` on Windows) and captures merged stdout/stderr.
  [[nodiscard]] Result<ProcessResult> runProcess(std::span<const std::string> argv);

  // Searches `PATH` (honouring `.exe` on Windows) for `name`.
  [[nodiscard]] std::optional<std::filesystem::path> findExecutable(std::string_view name);

}  // namespace keepsync
