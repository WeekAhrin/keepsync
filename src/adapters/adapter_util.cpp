#include "keepsync/adapters/adapter_util.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <stdio.h>
#else
#include <sys/wait.h>
#endif

namespace keepsync {

  namespace fs = std::filesystem;

  Result<std::string> readFileToString(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      return makeError(ErrorCode::IoError, "cannot open '" + path.string() + "' for reading");
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (in.bad()) {
      return makeError(ErrorCode::IoError, "read error on '" + path.string() + "'");
    }
    return data;
  }

  Result<bool> writeFileIfChanged(const fs::path& path, std::string_view content) {
    std::error_code ec;
    if (fs::exists(path, ec) && fs::is_regular_file(path, ec)) {
      const auto size = fs::file_size(path, ec);
      if (!ec && size == content.size()) {
        if (auto existing = readFileToString(path); existing && *existing == content) {
          return false;
        }
      }
    }

    if (path.has_parent_path()) {
      fs::create_directories(path.parent_path(), ec);
      if (ec) {
        return makeError(
            ErrorCode::IoError,
            "cannot create directory '" + path.parent_path().string() + "': " + ec.message());
      }
    }

    fs::path tmp = path;
    tmp += ".keepsync.tmp";
    {
      std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
      if (!out) {
        return makeError(ErrorCode::IoError, "cannot open '" + tmp.string() + "' for writing");
      }
      out.write(content.data(), static_cast<std::streamsize>(content.size()));
      out.flush();
      if (!out) {
        out.close();
        fs::remove(tmp, ec);
        return makeError(ErrorCode::IoError, "write error on '" + tmp.string() + "'");
      }
    }
    fs::rename(tmp, path, ec);
    if (ec) {
      // Fall back to remove + rename (older platforms refuse to replace).
      std::error_code ec2;
      fs::remove(path, ec2);
      fs::rename(tmp, path, ec2);
      if (ec2) {
        fs::remove(tmp, ec2);
        return makeError(ErrorCode::IoError,
                         "cannot replace '" + path.string() + "': " + ec.message());
      }
    }
    return true;
  }

  std::vector<const MarkerRecord*> filterMarkers(std::span<const MarkerRecord> markers,
                                                 MarkerDomain domain) {
    std::vector<const MarkerRecord*> out;
    for (const MarkerRecord& m : markers) {
      if (m.domain == domain) {
        out.push_back(&m);
      }
    }
    return out;
  }

  void sortUnique(std::vector<std::string>& values) {
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
  }

  std::string toUpperAscii(std::string_view text) {
    std::string out(text);
    for (char& c : out) {
      if (c >= 'a' && c <= 'z') {
        c = static_cast<char>(c - 'a' + 'A');
      }
    }
    return out;
  }

  std::string toLowerAscii(std::string_view text) {
    std::string out(text);
    for (char& c : out) {
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c - 'A' + 'a');
      }
    }
    return out;
  }

  std::string toMacroIdent(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
      if (c >= 'a' && c <= 'z') {
        out.push_back(static_cast<char>(c - 'a' + 'A'));
      } else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
        out.push_back(c);
      } else {
        out.push_back('_');
      }
    }
    return out;
  }

  std::string trimAscii(std::string_view text) {
    auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!text.empty() && is_ws(text.front())) {
      text.remove_prefix(1);
    }
    while (!text.empty() && is_ws(text.back())) {
      text.remove_suffix(1);
    }
    return std::string(text);
  }

  std::string quoteShellArg(std::string_view arg) {
#if defined(_WIN32)
    if (!arg.empty() && arg.find_first_of(" \t\"&|<>^()%!") == std::string_view::npos) {
      return std::string(arg);
    }
    std::string out = "\"";
    std::size_t backslashes = 0;
    for (char c : arg) {
      if (c == '\\') {
        ++backslashes;
        continue;
      }
      if (c == '"') {
        out.append(backslashes * 2 + 1, '\\');
        out.push_back('"');
      } else {
        out.append(backslashes, '\\');
        out.push_back(c);
      }
      backslashes = 0;
    }
    out.append(backslashes * 2, '\\');
    out.push_back('"');
    return out;
#else
    if (!arg.empty() &&
        arg.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./=:,+@%") ==
            std::string_view::npos) {
      return std::string(arg);
    }
    std::string out = "'";
    for (char c : arg) {
      if (c == '\'') {
        out += "'\\''";
      } else {
        out.push_back(c);
      }
    }
    out.push_back('\'');
    return out;
#endif
  }

  Result<ProcessResult> runProcess(std::span<const std::string> argv) {
    if (argv.empty()) {
      return makeError(ErrorCode::InvalidArgument, "runProcess: empty argv");
    }
    std::string cmd;
    for (std::size_t i = 0; i < argv.size(); ++i) {
      if (i != 0) {
        cmd.push_back(' ');
      }
      cmd += quoteShellArg(argv[i]);
    }
#if defined(_WIN32)
    // cmd.exe strips the outer quotes of the whole command line.
    cmd = "\"" + cmd + " 2>&1\"";
    FILE* pipe = _popen(cmd.c_str(), "rb");
#else
    cmd += " 2>&1";
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    if (pipe == nullptr) {
      return makeError(ErrorCode::IoError, "cannot launch '" + argv[0] + "'");
    }
    ProcessResult result;
    char buffer[4096];
    while (true) {
      const std::size_t n = std::fread(buffer, 1, sizeof(buffer), pipe);
      if (n == 0) {
        break;
      }
      result.output.append(buffer, n);
    }
#if defined(_WIN32)
    result.exit_code = _pclose(pipe);
#else
    const int status = pclose(pipe);
    if (status == -1) {
      result.exit_code = -1;
    } else if (WIFEXITED(status)) {
      result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
      result.exit_code = 128 + WTERMSIG(status);
    } else {
      result.exit_code = status;
    }
#endif
    return result;
  }

  std::optional<fs::path> findExecutable(std::string_view name) {
    std::error_code ec;
    const fs::path direct(name);
    if (direct.has_parent_path()) {
      if (fs::is_regular_file(direct, ec)) {
        return direct;
      }
      return std::nullopt;
    }
#if defined(_WIN32)
    char* raw_path = nullptr;
    std::size_t raw_len = 0;
    if (_dupenv_s(&raw_path, &raw_len, "PATH") != 0 || raw_path == nullptr) {
      return std::nullopt;
    }
    std::string path_env_storage(raw_path);
    std::free(raw_path);
    std::string_view rest(path_env_storage);
    constexpr char kSep = ';';
    const std::vector<std::string> suffixes = {".exe", ".cmd", ".bat", ""};
#else
    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr) {
      return std::nullopt;
    }
    std::string_view rest(path_env);
    constexpr char kSep = ':';
    const std::vector<std::string> suffixes = {""};
#endif
    while (!rest.empty()) {
      const std::size_t pos = rest.find(kSep);
      const std::string_view dir = rest.substr(0, pos);
      rest = pos == std::string_view::npos ? std::string_view{} : rest.substr(pos + 1);
      if (dir.empty()) {
        continue;
      }
      for (const std::string& suffix : suffixes) {
        const fs::path candidate = fs::path(dir) / (std::string(name) + suffix);
        if (fs::is_regular_file(candidate, ec)) {
          return candidate;
        }
      }
    }
    return std::nullopt;
  }

}  // namespace keepsync
