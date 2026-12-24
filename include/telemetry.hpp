#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

class Histogram {
public:
    explicit Histogram(size_t reserve_count = 10000);

    void record(double duration_us, bool timed_out);
    void print_report(uint32_t target_us = 200) const;

    size_t total_count() const noexcept { return durations_us_.size(); }
    size_t timeout_count() const noexcept { return timeout_count_; }

private:
    std::vector<double> durations_us_;
    size_t timeout_count_ = 0;
};

class AsyncCsvWriter {
public:
    explicit AsyncCsvWriter(const std::string& path, int excluded_rt_cpu = -1);
    ~AsyncCsvWriter();

    AsyncCsvWriter(const AsyncCsvWriter&) = delete;
    AsyncCsvWriter& operator=(const AsyncCsvWriter&) = delete;

    inline void add(uint64_t cycle, double time_us, bool timed_out) noexcept {
        const size_t h = head_.load(std::memory_order_relaxed);
        const size_t t = tail_.load(std::memory_order_acquire);
        if (h - t >= kCapacity) {
            dropped_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        queue_[h & (kCapacity - 1)] = Sample{cycle, time_us, timed_out};
        head_.store(h + 1, std::memory_order_release);
    }

    void finish();

    const std::string& path() const noexcept { return filename_; }
    uint64_t dropped_count() const noexcept { return dropped_.load(std::memory_order_relaxed); }

private:
    struct Sample {
        uint64_t cycle = 0;
        double time_us = 0.0;
        bool timed_out = false;
    };

    void isolate_worker_from_rt_cpu() noexcept;
    void run();

    static constexpr size_t kCapacity = 65536; // Must be power of 2
    std::array<Sample, kCapacity> queue_{};
    std::atomic<size_t> head_{0};
    std::atomic<size_t> tail_{0};
    std::atomic<bool> stopping_{false};
    std::atomic<uint64_t> dropped_{0};
    std::thread worker_;
    std::ofstream file_;
    std::string filename_;
    int excluded_rt_cpu_ = -1;
};
