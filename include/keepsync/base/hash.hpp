#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace keepsync {

  inline constexpr std::size_t kBlake3DigestSize = 32;
  using Blake3Digest = std::array<std::uint8_t, kBlake3DigestSize>;

  [[nodiscard]] Blake3Digest blake3Bytes(std::span<const std::uint8_t> data) noexcept;
  [[nodiscard]] Blake3Digest blake3Bytes(std::string_view data) noexcept;

  [[nodiscard]] std::string toHex(std::span<const std::uint8_t> bytes);
  [[nodiscard]] std::string blake3Hex(std::span<const std::uint8_t> data);
  [[nodiscard]] std::string blake3Hex(std::string_view data);

}  // namespace keepsync
