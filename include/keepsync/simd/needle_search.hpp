#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace keepsync {

  // Multi-ISA SIMD needle search dispatched at runtime via Google Highway 1.4.0.
  // Returns sorted byte offsets of all occurrences (including overlapping matches).
  [[nodiscard]] std::vector<std::size_t> findAllOccurrences(std::span<const std::uint8_t> haystack,
                                                            std::span<const std::uint8_t> needle);

  // Reference scalar implementation; matches findAllOccurrences bit-for-bit.
  [[nodiscard]] std::vector<std::size_t> findAllOccurrencesScalar(
      std::span<const std::uint8_t> haystack,
      std::span<const std::uint8_t> needle);

  // Name of the active Highway SIMD dispatch target (e.g. "AVX3_DL", "AVX2",
  // "SSE4", "NEON", "Scalar").
  [[nodiscard]] std::string_view activeSimdTargetName() noexcept;

}  // namespace keepsync
