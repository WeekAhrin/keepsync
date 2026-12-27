#include "keepsync/simd/needle_search.hpp"

#include <bit>
#include <cstring>

#undef HWY_TARGET_INCLUDE
#define HWY_TARGET_INCLUDE "simd/needle_search.cpp"
#include "hwy/foreach_target.h"  // IWYU pragma: keep
#include "hwy/highway.h"

HWY_BEFORE_NAMESPACE();

namespace keepsync {
  namespace HWY_NAMESPACE {

    namespace hn = hwy::HWY_NAMESPACE;

    const char* TargetNameImpl() {
      return hwy::TargetName(HWY_TARGET);
    }

    void FindAllImpl(const std::uint8_t* HWY_RESTRICT haystack,
                     std::size_t haystack_size,
                     const std::uint8_t* HWY_RESTRICT needle,
                     std::size_t needle_size,
                     std::vector<std::size_t>& out) {
      if (needle_size == 0 || needle_size > haystack_size) {
        return;
      }

      const hn::ScalableTag<std::uint8_t> d;
      const std::size_t lanes = hn::Lanes(d);
      const std::uint8_t first = needle[0];
      const auto first_v = hn::Set(d, first);
      const std::size_t max_start = haystack_size - needle_size;

      // Single-byte needle fast path.
      if (needle_size == 1) {
        std::size_t i = 0;
        while (i + lanes <= haystack_size) {
          const auto block = hn::LoadU(d, haystack + i);
          const auto eq = hn::Eq(block, first_v);
          if (!hn::AllFalse(d, eq)) {
            if (lanes <= 64) {
              std::uint8_t bits_buf[8] = {};
              hn::StoreMaskBits(d, eq, bits_buf);
              std::uint64_t bits = 0;
              std::memcpy(&bits, bits_buf, sizeof(bits));
              while (bits != 0) {
                const int bit = std::countr_zero(bits);
                out.push_back(i + static_cast<std::size_t>(bit));
                bits &= (bits - 1);
              }
            } else {
              for (std::size_t lane = 0; lane < lanes; ++lane) {
                if (haystack[i + lane] == first) {
                  out.push_back(i + lane);
                }
              }
            }
          }
          i += lanes;
        }
        for (; i < haystack_size; ++i) {
          if (haystack[i] == first) {
            out.push_back(i);
          }
        }
        return;
      }

      // Multi-byte needle: compare first and last bytes in parallel.
      const std::size_t last_off = needle_size - 1;
      const std::uint8_t last = needle[last_off];
      const auto last_v = hn::Set(d, last);
      const bool needs_middle_cmp = (needle_size > 2);

      std::size_t i = 0;
      while (i <= max_start && (i + last_off + lanes) <= haystack_size) {
        const auto block_first = hn::LoadU(d, haystack + i);
        const auto block_last = hn::LoadU(d, haystack + i + last_off);
        const auto match = hn::And(hn::Eq(block_first, first_v), hn::Eq(block_last, last_v));
        if (!hn::AllFalse(d, match)) {
          if (lanes <= 64) {
            std::uint8_t bits_buf[8] = {};
            hn::StoreMaskBits(d, match, bits_buf);
            std::uint64_t bits = 0;
            std::memcpy(&bits, bits_buf, sizeof(bits));
            while (bits != 0) {
              const int bit = std::countr_zero(bits);
              const std::size_t pos = i + static_cast<std::size_t>(bit);
              if (!needs_middle_cmp ||
                  std::memcmp(haystack + pos + 1, needle + 1, needle_size - 2) == 0) {
                out.push_back(pos);
              }
              bits &= (bits - 1);
            }
          } else {
            for (std::size_t lane = 0; lane < lanes; ++lane) {
              const std::size_t pos = i + lane;
              if (haystack[pos] == first && haystack[pos + last_off] == last &&
                  (!needs_middle_cmp ||
                   std::memcmp(haystack + pos + 1, needle + 1, needle_size - 2) == 0)) {
                out.push_back(pos);
              }
            }
          }
        }
        i += lanes;
      }

      for (; i <= max_start; ++i) {
        if (haystack[i] == first && haystack[i + last_off] == last &&
            (!needs_middle_cmp ||
             std::memcmp(haystack + i + 1, needle + 1, needle_size - 2) == 0)) {
          out.push_back(i);
        }
      }
    }

  }  // namespace HWY_NAMESPACE
}  // namespace keepsync

HWY_AFTER_NAMESPACE();

#if HWY_ONCE

namespace keepsync {

  namespace {
    HWY_EXPORT(FindAllImpl);
    HWY_EXPORT(TargetNameImpl);
  }  // namespace

  std::vector<std::size_t> findAllOccurrences(std::span<const std::uint8_t> haystack,
                                              std::span<const std::uint8_t> needle) {
    std::vector<std::size_t> results;
    if (needle.empty() || needle.size() > haystack.size()) {
      return results;
    }
    HWY_DYNAMIC_DISPATCH(FindAllImpl)(haystack.data(), haystack.size(), needle.data(),
                                      needle.size(), results);
    return results;
  }

  std::vector<std::size_t> findAllOccurrencesScalar(std::span<const std::uint8_t> haystack,
                                                    std::span<const std::uint8_t> needle) {
    std::vector<std::size_t> results;
    if (needle.empty() || needle.size() > haystack.size()) {
      return results;
    }
    const std::size_t max_start = haystack.size() - needle.size();
    const std::uint8_t first = needle[0];
    for (std::size_t i = 0; i <= max_start; ++i) {
      if (haystack[i] == first &&
          (needle.size() == 1 ||
           std::memcmp(haystack.data() + i + 1, needle.data() + 1, needle.size() - 1) == 0)) {
        results.push_back(i);
      }
    }
    return results;
  }

  std::string_view activeSimdTargetName() noexcept {
    return HWY_DYNAMIC_DISPATCH(TargetNameImpl)();
  }

}  // namespace keepsync

#endif  // HWY_ONCE
