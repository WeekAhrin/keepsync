#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <exception>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace keepsync {

  class ThreadPool {
  public:
    explicit ThreadPool(std::size_t worker_count = 0)
        : worker_count_(worker_count == 0
                            ? std::max<std::size_t>(1, std::thread::hardware_concurrency())
                            : worker_count) {}

    [[nodiscard]] std::size_t workerCount() const noexcept { return worker_count_; }

    template <typename Fn>
    void parallelFor(std::size_t count, Fn&& fn) const {
      if (count == 0) {
        return;
      }
      const std::size_t num_threads = std::min(worker_count_, count);
      if (num_threads <= 1) {
        for (std::size_t i = 0; i < count; ++i) {
          fn(i);
        }
        return;
      }

      std::atomic<std::size_t> next{0};
      std::mutex err_mutex;
      std::exception_ptr first_error;

      {
        std::vector<std::thread> workers;
        struct WorkerJoiner {
          std::vector<std::thread>& threads;
          ~WorkerJoiner() {
            for (auto& w : threads) {
              if (w.joinable()) {
                w.join();
              }
            }
          }
        } joiner{workers};
        workers.reserve(num_threads - 1);

        auto worker_loop = [&]() {
          try {
            while (true) {
              const std::size_t idx = next.fetch_add(1, std::memory_order_relaxed);
              if (idx >= count) {
                break;
              }
              fn(idx);
            }
          } catch (...) {
            std::lock_guard<std::mutex> lock(err_mutex);
            if (!first_error) {
              first_error = std::current_exception();
            }
            next.store(count, std::memory_order_relaxed);
          }
        };

        for (std::size_t t = 1; t < num_threads; ++t) {
          workers.emplace_back(worker_loop);
        }
        worker_loop();
      }  // joiner joins all worker threads here before inspecting first_error.

      if (first_error) {
        std::rethrow_exception(std::exchange(first_error, {}));
      }
    }

  private:
    std::size_t worker_count_ = 1;
  };

}  // namespace keepsync
