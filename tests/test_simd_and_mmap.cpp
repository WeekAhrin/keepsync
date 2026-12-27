// Foundation tests: Highway SIMD needle search vs scalar reference, MappedFile,
// BLAKE3 known vectors, and ThreadPool::parallelFor.
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "keepsync/base/error.hpp"
#include "keepsync/base/hash.hpp"
#include "keepsync/io/mapped_file.hpp"
#include "keepsync/simd/needle_search.hpp"
#include "keepsync/util/thread_pool.hpp"
#include "test_support.hpp"

namespace {

  using keepsync::findAllOccurrences;
  using keepsync::findAllOccurrencesScalar;
  using namespace keepsync::testing_support;

  using Span = std::span<const std::uint8_t>;

  std::vector<std::uint8_t> randomBytes(std::size_t n, std::uint32_t seed) {
    std::mt19937 rng(seed);
    std::vector<std::uint8_t> out(n);
    for (auto& b : out) {
      b = static_cast<std::uint8_t>(rng() & 0xFFu);
    }
    return out;
  }

  void plant(std::vector<std::uint8_t>& hay, std::size_t pos, std::string_view needle) {
    ASSERT_LE(pos + needle.size(), hay.size());
    std::copy(needle.begin(), needle.end(), hay.begin() + static_cast<std::ptrdiff_t>(pos));
  }

  Span asSpan(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
  }

  void expectParity(Span hay, Span needle, const char* what) {
    const auto simd = findAllOccurrences(hay, needle);
    const auto scalar = findAllOccurrencesScalar(hay, needle);
    EXPECT_EQ(simd, scalar) << what << " hay=" << hay.size() << " needle=" << needle.size();
    EXPECT_TRUE(std::is_sorted(simd.begin(), simd.end())) << what;
  }

  // ---------------------------------------------------------------------------
  // SIMD vs scalar
  // ---------------------------------------------------------------------------
  TEST(SimdNeedleSearch, ReportsActiveTarget) {
    EXPECT_FALSE(keepsync::activeSimdTargetName().empty());
  }

  TEST(SimdNeedleSearch, EmptyAndOversizedNeedle) {
    const std::vector<std::uint8_t> hay = {1, 2, 3, 4};
    EXPECT_TRUE(findAllOccurrences(Span(hay), Span{}).empty());
    EXPECT_TRUE(findAllOccurrencesScalar(Span(hay), Span{}).empty());
    const std::vector<std::uint8_t> big(hay.size() + 1, 1);
    EXPECT_TRUE(findAllOccurrences(Span(hay), Span(big)).empty());
    EXPECT_TRUE(findAllOccurrences(Span{}, Span(hay)).empty());
    EXPECT_EQ(findAllOccurrences(Span(hay), Span(hay)), std::vector<std::size_t>{0});
  }

  TEST(SimdNeedleSearch, ParityAcrossSizesAndUnalignedOffsets) {
    const std::string needle = "KSYN1";
    const std::size_t sizes[] = {0,    1,    4,    5,    6,    15,   16,   17,   31,  32,
                                 33,   63,   64,   65,   127,  128,  129,  255,  256, 257,
                                 1023, 1024, 1025, 4095, 4096, 4097, 8191, 8192, 8193};
    for (const std::size_t size : sizes) {
      auto buf = randomBytes(size + 64, static_cast<std::uint32_t>(size) + 7);
      // Plant markers at a few positions so there is something to find.
      for (std::size_t pos : {std::size_t{0}, size / 3, size / 2, size > 5 ? size - 5 : 0}) {
        if (pos + needle.size() <= buf.size()) {
          plant(buf, pos, needle);
        }
      }
      for (std::size_t offset = 0; offset < 64; ++offset) {
        const Span hay = Span(buf).subspan(offset, size);
        expectParity(hay, asSpan(needle), "unaligned");
      }
    }
  }

  TEST(SimdNeedleSearch, ParityAtEveryPositionAroundPageBoundary) {
    const std::string needle = "KSYN1";
    for (std::size_t boundary : {std::size_t{4096}, std::size_t{8192}}) {
      for (std::size_t pos = boundary - 12; pos <= boundary + 3; ++pos) {
        std::vector<std::uint8_t> buf(boundary + 64, 0x20);
        plant(buf, pos, needle);
        const auto simd = findAllOccurrences(Span(buf), asSpan(needle));
        ASSERT_EQ(simd.size(), 1u) << "pos=" << pos;
        EXPECT_EQ(simd[0], pos);
        EXPECT_EQ(simd, findAllOccurrencesScalar(Span(buf), asSpan(needle)));
      }
    }
  }

  TEST(SimdNeedleSearch, FalsePositivePrefixesAreIgnored) {
    const std::string needle = "KSYN1";
    // KSYN0 / KSYN / KSY / "SYN1" are near misses and must not match.
    std::string hay;
    for (int i = 0; i < 200; ++i) {
      hay += "KSYN0KSYNKSYSYN1K1KSYN2 ";
    }
    EXPECT_TRUE(findAllOccurrences(asSpan(hay), asSpan(needle)).empty());
    EXPECT_TRUE(findAllOccurrencesScalar(asSpan(hay), asSpan(needle)).empty());

    // Unterminated KSYN1 at the very end of the buffer: raw needle still matches exactly once;
    // a truncated prefix ("KSYN") at the end must not.
    const std::string tail_match = std::string(100, 'x') + "KSYN1";
    EXPECT_EQ(findAllOccurrences(asSpan(tail_match), asSpan(needle)),
              std::vector<std::size_t>{100});
    const std::string tail_partial = std::string(100, 'x') + "KSYN";
    EXPECT_TRUE(findAllOccurrences(asSpan(tail_partial), asSpan(needle)).empty());

    // A 6 byte needle "KSYN1\0" must not match an unterminated "KSYN1" at the end.
    const std::string needle6("KSYN1\0", 6);
    EXPECT_TRUE(findAllOccurrences(asSpan(tail_match), asSpan(needle6)).empty());
    expectParity(asSpan(tail_match), asSpan(needle6), "unterminated");
  }

  TEST(SimdNeedleSearch, OverlappingMatchesAreAllReported) {
    const std::string hay = "aaaaaa";
    const std::string needle = "aaa";
    EXPECT_EQ(findAllOccurrences(asSpan(hay), asSpan(needle)),
              (std::vector<std::size_t>{0, 1, 2, 3}));
    const std::string hay2 = "ABABABA";
    const std::string needle2 = "ABA";
    EXPECT_EQ(findAllOccurrences(asSpan(hay2), asSpan(needle2)),
              (std::vector<std::size_t>{0, 2, 4}));
    // Long overlapping run crossing several SIMD lanes.
    const std::string run(300, 'z');
    const std::string pair = "zz";
    const auto simd = findAllOccurrences(asSpan(run), asSpan(pair));
    EXPECT_EQ(simd.size(), 299u);
    EXPECT_EQ(simd, findAllOccurrencesScalar(asSpan(run), asSpan(pair)));
  }

  TEST(SimdNeedleSearch, SingleByteAndLongNeedles) {
    auto buf = randomBytes(10007, 99);
    const std::uint8_t one[] = {0x4B};
    expectParity(Span(buf), Span(one), "single-byte");
    std::string long_needle(97, 'q');
    plant(buf, 5000, long_needle);
    plant(buf, 9910, long_needle);
    const auto simd = findAllOccurrences(Span(buf), asSpan(long_needle));
    EXPECT_EQ(simd, findAllOccurrencesScalar(Span(buf), asSpan(long_needle)));
    EXPECT_GE(simd.size(), 2u);
  }

  TEST(SimdNeedleSearch, RandomFuzzParity) {
    std::mt19937 rng(12345);
    for (int iter = 0; iter < 400; ++iter) {
      const std::size_t size = rng() % 3000;
      // Small alphabet so matches are common.
      std::vector<std::uint8_t> hay(size);
      for (auto& b : hay) {
        b = static_cast<std::uint8_t>('a' + (rng() % 3));
      }
      const std::size_t nlen = 1 + (rng() % 9);
      std::vector<std::uint8_t> needle(nlen);
      for (auto& b : needle) {
        b = static_cast<std::uint8_t>('a' + (rng() % 3));
      }
      expectParity(Span(hay), Span(needle), "fuzz");
    }
  }

  TEST(SimdNeedleSearch, SixteenMiBThroughputSanity) {
    constexpr std::size_t kSize = 16u * 1024u * 1024u;
    auto buf = randomBytes(kSize, 2024);
    const std::string marker = ksyn1("jni", "com/example/Foo", "bar", "");
    std::size_t planted = 0;
    for (std::size_t pos = 4096; pos + marker.size() < kSize; pos += 16411) {
      std::copy(marker.begin(), marker.end(), buf.begin() + static_cast<std::ptrdiff_t>(pos));
      ++planted;
    }
    const std::string needle("KSYN1\0", 6);

    const auto t0 = std::chrono::steady_clock::now();
    const auto simd = findAllOccurrences(Span(buf), asSpan(needle));
    const auto t1 = std::chrono::steady_clock::now();
    const auto scalar = findAllOccurrencesScalar(Span(buf), asSpan(needle));

    EXPECT_EQ(simd, scalar);
    EXPECT_GE(simd.size(), planted);
    const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    // Very generous bound (sanitizer / debug builds): 16 MiB must not take multiple seconds.
    EXPECT_LT(ms, 5000.0) << "16 MiB scan took " << ms << " ms";
  }

  // ---------------------------------------------------------------------------
  // MappedFile
  // ---------------------------------------------------------------------------
  TEST(MappedFile, MissingFileIsNotFound) {
    TempDir dir;
    auto r = keepsync::MappedFile::open(dir / "does_not_exist.bin");
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().code, keepsync::ErrorCode::NotFound);
  }

  TEST(MappedFile, ZeroByteFileIsEmpty) {
    TempDir dir;
    const auto path = dir / "empty.bin";
    ASSERT_TRUE(writeBytes(path, {}));
    auto r = keepsync::MappedFile::open(path);
    ASSERT_TRUE(r.has_value()) << r.error().message;
    EXPECT_TRUE(r->empty());
    EXPECT_EQ(r->size(), 0u);
    EXPECT_TRUE(r->bytes().empty());
    EXPECT_TRUE(r->stringView().empty());
  }

  TEST(MappedFile, NormalFileRoundTripsAndMoves) {
    TempDir dir;
    const auto path = dir / "data.bin";
    auto payload = randomBytes(100003, 5);
    ASSERT_TRUE(writeBytes(path, Span(payload)));
    auto r = keepsync::MappedFile::open(path);
    ASSERT_TRUE(r.has_value()) << r.error().message;
    ASSERT_EQ(r->size(), payload.size());
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), r->data()));
    EXPECT_EQ(r->path(), path);

    keepsync::MappedFile moved = std::move(*r);
    EXPECT_EQ(moved.size(), payload.size());
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), moved.bytes().begin()));
    // The moved-from object must be left in a safe empty state.
    EXPECT_EQ(r->size(), 0u);  // NOLINT(bugprone-use-after-move)

    keepsync::MappedFile assigned;
    assigned = std::move(moved);
    EXPECT_EQ(assigned.size(), payload.size());
  }

  TEST(MappedFile, TextViewAndScanThroughMapping) {
    TempDir dir;
    const auto path = dir / "text.bin";
    const std::string text = "hello " + ksyn1("shader", "fs_sdf_shapes", "ANIM_BANDS") + " world";
    ASSERT_TRUE(writeText(path, text));
    auto r = keepsync::MappedFile::open(path);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->stringView(), text);
    const auto hits = findAllOccurrences(r->bytes(), asSpan(std::string_view("KSYN1", 5)));
    EXPECT_EQ(hits, std::vector<std::size_t>{6});
  }

  TEST(MappedFile, DirectoryIsRejected) {
    TempDir dir;
    auto r = keepsync::MappedFile::open(dir.path());
    EXPECT_FALSE(r.has_value());
  }

  // ---------------------------------------------------------------------------
  // BLAKE3
  // ---------------------------------------------------------------------------
  Bytes officialInput(std::size_t n) {
    Bytes b(n);
    for (std::size_t i = 0; i < n; ++i) {
      b[i] = static_cast<std::uint8_t>(i % 251);
    }
    return b;
  }

  TEST(Blake3, OfficialTestVectors) {
    // https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
    EXPECT_EQ(keepsync::blake3Hex(std::string_view{}),
              "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    EXPECT_EQ(keepsync::blake3Hex(Span(officialInput(1))),
              "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213");
    EXPECT_EQ(keepsync::blake3Hex(Span(officialInput(2))),
              "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63");
    EXPECT_EQ(keepsync::blake3Hex(std::string_view("abc")),
              "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
  }

  TEST(Blake3, SpanAndStringViewAgreeAndHexIsLowercase64) {
    const std::string text = "keepsync";
    const auto a = keepsync::blake3Hex(std::string_view(text));
    const auto b = keepsync::blake3Hex(asSpan(text));
    EXPECT_EQ(a, b);
    ASSERT_EQ(a.size(), 64u);
    for (const char c : a) {
      EXPECT_TRUE((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) << c;
    }
    const auto digest = keepsync::blake3Bytes(std::string_view(text));
    EXPECT_EQ(keepsync::toHex(std::span<const std::uint8_t>(digest)), a);
    EXPECT_EQ(digest.size(), keepsync::kBlake3DigestSize);
  }

  TEST(Blake3, ChunkBoundariesProduceDistinctStableHashes) {
    std::set<std::string> seen;
    for (const std::size_t n : {std::size_t{1023}, std::size_t{1024}, std::size_t{1025},
                                std::size_t{2048}, std::size_t{4097}, std::size_t{1u << 20}}) {
      const Bytes in = officialInput(n);
      const auto h1 = keepsync::blake3Hex(Span(in));
      const auto h2 = keepsync::blake3Hex(Span(in));
      EXPECT_EQ(h1, h2);
      EXPECT_TRUE(seen.insert(h1).second) << "collision at n=" << n;
    }
  }

  // ---------------------------------------------------------------------------
  // ThreadPool
  // ---------------------------------------------------------------------------
  TEST(ThreadPool, ParallelForVisitsEveryIndexExactlyOnce) {
    keepsync::ThreadPool pool(4);
    EXPECT_EQ(pool.workerCount(), 4u);
    constexpr std::size_t kCount = 10000;
    std::vector<std::atomic<int>> hits(kCount);
    pool.parallelFor(kCount, [&](std::size_t i) { hits[i].fetch_add(1); });
    for (std::size_t i = 0; i < kCount; ++i) {
      ASSERT_EQ(hits[i].load(), 1) << i;
    }
  }

  TEST(ThreadPool, ZeroCountSingleWorkerAndDefaultWorkerCount) {
    keepsync::ThreadPool def;
    EXPECT_GE(def.workerCount(), 1u);
    int calls = 0;
    def.parallelFor(0, [&](std::size_t) { ++calls; });
    EXPECT_EQ(calls, 0);

    keepsync::ThreadPool single(1);
    std::vector<std::size_t> order;
    single.parallelFor(5, [&](std::size_t i) { order.push_back(i); });
    EXPECT_EQ(order, (std::vector<std::size_t>{0, 1, 2, 3, 4}));
  }

  TEST(ThreadPool, ExceptionsPropagateToCaller) {
    keepsync::ThreadPool pool(4);
    EXPECT_THROW(pool.parallelFor(1000,
                                  [](std::size_t i) {
                                    if (i == 500) {
                                      throw std::runtime_error("boom");
                                    }
                                  }),
                 std::runtime_error);
  }

  TEST(ThreadPool, ParallelScanOfManyBuffersMatchesSerial) {
    keepsync::ThreadPool pool(4);
    std::vector<std::vector<std::uint8_t>> bufs;
    for (std::uint32_t i = 0; i < 32; ++i) {
      auto b = randomBytes(50000, i);
      plant(b, 1000 + i, "KSYN1");
      bufs.push_back(std::move(b));
    }
    std::vector<std::vector<std::size_t>> parallel(bufs.size());
    pool.parallelFor(bufs.size(), [&](std::size_t i) {
      parallel[i] = findAllOccurrences(Span(bufs[i]), asSpan(std::string_view("KSYN1")));
    });
    for (std::size_t i = 0; i < bufs.size(); ++i) {
      EXPECT_EQ(parallel[i],
                findAllOccurrencesScalar(Span(bufs[i]), asSpan(std::string_view("KSYN1"))));
    }
  }

}  // namespace
