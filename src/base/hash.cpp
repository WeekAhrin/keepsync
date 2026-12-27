#include "keepsync/base/hash.hpp"

#include <blake3.h>

namespace keepsync {

  namespace {

    constexpr char kHexDigits[] = "0123456789abcdef";

  }  // namespace

  Blake3Digest blake3Bytes(std::span<const std::uint8_t> data) noexcept {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    if (!data.empty()) {
      blake3_hasher_update(&hasher, data.data(), data.size());
    }
    Blake3Digest digest{};
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    return digest;
  }

  Blake3Digest blake3Bytes(std::string_view data) noexcept {
    return blake3Bytes(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
  }

  std::string toHex(std::span<const std::uint8_t> bytes) {
    std::string out;
    out.resize(bytes.size() * 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      const std::uint8_t b = bytes[i];
      out[i * 2] = kHexDigits[(b >> 4) & 0x0Fu];
      out[i * 2 + 1] = kHexDigits[b & 0x0Fu];
    }
    return out;
  }

  std::string blake3Hex(std::span<const std::uint8_t> data) {
    const Blake3Digest digest = blake3Bytes(data);
    return toHex(digest);
  }

  std::string blake3Hex(std::string_view data) {
    const Blake3Digest digest = blake3Bytes(data);
    return toHex(digest);
  }

}  // namespace keepsync
