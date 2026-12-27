#include "keepsync/io/mapped_file.hpp"

#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace keepsync {

  namespace {

#if defined(_WIN32)
    Result<std::wstring> utf8ToWide(const std::filesystem::path& path) {
      const std::u8string u8 = path.u8string();
      if (u8.empty()) {
        return std::wstring{};
      }
      const int src_len = static_cast<int>(u8.size());
      const char* src = reinterpret_cast<const char*>(u8.data());
      const int required =
          MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, src, src_len, nullptr, 0);
      if (required <= 0) {
        return makeError(ErrorCode::InvalidArgument,
                         "Failed to convert UTF-8 path to UTF-16: " + std::string(src, u8.size()));
      }
      std::wstring wide(static_cast<std::size_t>(required), L'\0');
      const int written =
          MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, src, src_len, wide.data(), required);
      if (written != required) {
        return makeError(ErrorCode::InvalidArgument, "Truncated UTF-16 conversion for path");
      }
      return wide;
    }

    Error makeWin32Error(DWORD err, std::string_view prefix, const std::filesystem::path& path) {
      ErrorCode code = ErrorCode::IoError;
      if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        code = ErrorCode::NotFound;
      } else if (err == ERROR_ACCESS_DENIED) {
        code = ErrorCode::PermissionDenied;
      }
      return Error::make(code, std::string(prefix) + " '" + path.string() +
                                   "' (win32=" + std::to_string(err) + ")");
    }
#else
    Error makeErrnoError(int err, std::string_view prefix, const std::filesystem::path& path) {
      ErrorCode code = ErrorCode::IoError;
      if (err == ENOENT) {
        code = ErrorCode::NotFound;
      } else if (err == EACCES || err == EPERM) {
        code = ErrorCode::PermissionDenied;
      }
      return Error::make(code,
                         std::string(prefix) + " '" + path.string() + "': " + std::strerror(err));
    }
#endif

  }  // namespace

  MappedFile::~MappedFile() noexcept {
    reset();
  }

  MappedFile::MappedFile(MappedFile&& other) noexcept
      : path_(std::move(other.path_)),
        data_(std::exchange(other.data_, nullptr)),
        size_(std::exchange(other.size_, 0))
#if defined(_WIN32)
        ,
        file_handle_(std::exchange(other.file_handle_, nullptr)),
        mapping_handle_(std::exchange(other.mapping_handle_, nullptr))
#endif
  {
  }

  MappedFile& MappedFile::operator=(MappedFile&& other) noexcept {
    if (this != &other) {
      reset();
      path_ = std::move(other.path_);
      data_ = std::exchange(other.data_, nullptr);
      size_ = std::exchange(other.size_, 0);
#if defined(_WIN32)
      file_handle_ = std::exchange(other.file_handle_, nullptr);
      mapping_handle_ = std::exchange(other.mapping_handle_, nullptr);
#endif
    }
    return *this;
  }

  void MappedFile::reset() noexcept {
#if defined(_WIN32)
    if (data_ != nullptr) {
      UnmapViewOfFile(data_);
      data_ = nullptr;
    }
    if (mapping_handle_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(mapping_handle_));
      mapping_handle_ = nullptr;
    }
    if (file_handle_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(file_handle_));
      file_handle_ = nullptr;
    }
#else
    if (data_ != nullptr && size_ > 0) {
      ::munmap(const_cast<std::uint8_t*>(data_), size_);
    }
    data_ = nullptr;
#endif
    size_ = 0;
  }

  Result<MappedFile> MappedFile::open(const std::filesystem::path& path) {
    MappedFile mapped;
    mapped.path_ = path;

#if defined(_WIN32)
    auto wide_res = utf8ToWide(path);
    if (!wide_res) {
      return std::unexpected(wide_res.error());
    }

    HANDLE file =
        CreateFileW(wide_res->c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
      return std::unexpected(makeWin32Error(GetLastError(), "CreateFileW failed for", path));
    }

    LARGE_INTEGER file_size{};
    if (!GetFileSizeEx(file, &file_size)) {
      const DWORD err = GetLastError();
      CloseHandle(file);
      return std::unexpected(makeWin32Error(err, "GetFileSizeEx failed for", path));
    }

    if (file_size.QuadPart < 0) {
      CloseHandle(file);
      return makeError(ErrorCode::IoError, "Negative file size for '" + path.string() + "'");
    }

    if (file_size.QuadPart == 0) {
      CloseHandle(file);
      return mapped;
    }

    HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (mapping == nullptr) {
      const DWORD err = GetLastError();
      CloseHandle(file);
      return std::unexpected(makeWin32Error(err, "CreateFileMappingW failed for", path));
    }

    void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    if (view == nullptr) {
      const DWORD err = GetLastError();
      CloseHandle(mapping);
      CloseHandle(file);
      return std::unexpected(makeWin32Error(err, "MapViewOfFile failed for", path));
    }

    mapped.file_handle_ = file;
    mapped.mapping_handle_ = mapping;
    mapped.data_ = static_cast<const std::uint8_t*>(view);
    mapped.size_ = static_cast<std::size_t>(file_size.QuadPart);
    return mapped;
#else
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
      return std::unexpected(makeErrnoError(errno, "open failed for", path));
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
      const int err = errno;
      ::close(fd);
      return std::unexpected(makeErrnoError(err, "fstat failed for", path));
    }

    if (!S_ISREG(st.st_mode)) {
      ::close(fd);
      return makeError(ErrorCode::InvalidArgument,
                       "Path is not a regular file: '" + path.string() + "'");
    }

    if (st.st_size < 0) {
      ::close(fd);
      return makeError(ErrorCode::IoError, "Negative file size for '" + path.string() + "'");
    }

    if (st.st_size == 0) {
      ::close(fd);
      return mapped;
    }

    const auto file_size = static_cast<std::size_t>(st.st_size);
    void* addr = ::mmap(nullptr, file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    const int mmap_err = errno;
    ::close(fd);

    if (addr == MAP_FAILED) {
      return std::unexpected(makeErrnoError(mmap_err, "mmap failed for", path));
    }

#if defined(MADV_SEQUENTIAL)
    (void)::madvise(addr, file_size, MADV_SEQUENTIAL);
#endif

    mapped.data_ = static_cast<const std::uint8_t*>(addr);
    mapped.size_ = file_size;
    return mapped;
#endif
  }

}  // namespace keepsync
