#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace keepsync {

  enum class ErrorCode : std::uint8_t {
    Ok = 0,
    InvalidArgument,
    NotFound,
    IoError,
    PermissionDenied,
    FormatError,
    Truncated,
    UnsupportedFormat,
    ParseError,
    ConfigError,
    CacheError,
    InternalError,
  };

  constexpr std::string_view errorCodeName(ErrorCode code) noexcept {
    switch (code) {
      case ErrorCode::Ok:
        return "ok";
      case ErrorCode::InvalidArgument:
        return "invalid_argument";
      case ErrorCode::NotFound:
        return "not_found";
      case ErrorCode::IoError:
        return "io_error";
      case ErrorCode::PermissionDenied:
        return "permission_denied";
      case ErrorCode::FormatError:
        return "format_error";
      case ErrorCode::Truncated:
        return "truncated";
      case ErrorCode::UnsupportedFormat:
        return "unsupported_format";
      case ErrorCode::ParseError:
        return "parse_error";
      case ErrorCode::ConfigError:
        return "config_error";
      case ErrorCode::CacheError:
        return "cache_error";
      case ErrorCode::InternalError:
        return "internal_error";
    }
    return "unknown";
  }

  struct Error {
    ErrorCode code = ErrorCode::InternalError;
    std::string message;

    static Error make(ErrorCode error_code, std::string msg) {
      return Error{.code = error_code, .message = std::move(msg)};
    }

    [[nodiscard]] bool operator==(const Error&) const = default;
  };

  template <typename T>
  using Result = std::expected<T, Error>;

  template <typename T = void>
  [[nodiscard]] inline std::unexpected<Error> makeError(ErrorCode code, std::string msg) {
    return std::unexpected<Error>(Error::make(code, std::move(msg)));
  }

}  // namespace keepsync
