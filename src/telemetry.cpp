#include "telemetry.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <stdexcept>

#ifdef __linux__
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#endif

// Предварительно резервирует вектор под заданное число измерений циклов.
Histogram::Histogram(size_t reserve_count) {
    durations_us_.reserve(reserve_count);
}

// Сохраняет время выполнения очередного цикла и учитывает факт таймаута.
void Histogram::record(double duration_us, bool timed_out) {
    durations_us_.push_back(duration_us);
    if (timed_out) ++timeout_count_;
}

// Сортирует замеры, рассчитывает статистику (Min/Avg/P50/P95/P99/Max) и печатает гистограмму.
void Histogram::print_report(uint32_t target_us) const {
    if (durations_us_.empty()) {
        std::cout << "No cycles recorded.\n";
        return;
    }

    std::vector<double> sorted = durations_us_;
    std::sort(sorted.begin(), sorted.end());

    const size_t count = sorted.size();
    const double sum = std::accumulate(sorted.begin(), sorted.end(), 0.0);
    const double average = sum / static_cast<double>(count);
    const double minimum = sorted.front();
    const double maximum = sorted.back();
    const auto percentile = [&](double p) {
        const size_t index = static_cast<size_t>(p * static_cast<double>(count - 1));
        return sorted[index];
    };

    const size_t within_target = static_cast<size_t>(std::count_if(
        sorted.begin(), sorted.end(), [target_us](double value) {
            return value <= static_cast<double>(target_us);
        }));
    const size_t over_target = count - within_target;

    struct Bucket {
        const char* label;
        double min_us;
        double max_us;
        size_t count = 0;
    };
    std::array<Bucket, 16> buckets = {{
        {"0-50 us",    0,   50,         0},
        {"50-100 us",  50,  100,        0},
        {"100-110 us", 100, 110,        0},
        {"110-120 us", 110, 120,        0},
        {"120-130 us", 120, 130,        0},
        {"130-140 us", 130, 140,        0},
        {"140-150 us", 140, 150,        0},
        {"150-160 us", 150, 160,        0},
        {"160-170 us", 160, 170,        0},
        {"170-180 us", 170, 180,        0},
        {"180-190 us", 180, 190,        0},
        {"190-200 us", 190, 200,        0},
        {"200-250 us", 200, 250,        0},
        {"250-300 us", 250, 300,        0},
        {"300-400 us", 300, 400,        0},
        {">= 400 us",  400, 1.0e30,     0}
    }};

    for (double duration : sorted) {
        for (auto& bucket : buckets) {
            if (duration >= bucket.min_us && duration < bucket.max_us) {
                ++bucket.count;
                break;
            }
        }
    }

    size_t max_bucket_count = 1;
    for (const auto& bucket : buckets) {
        max_bucket_count = std::max(max_bucket_count, bucket.count);
    }

    std::cout << "\n================ Cycle Time Summary ================\n"
              << std::fixed << std::setprecision(3)
              << "  Total cycles     : " << count << "\n"
              << "  Timed out cycles : " << timeout_count_ << "\n"
              << "  <= " << target_us << " us        : " << within_target
              << " (" << std::setprecision(2)
              << (100.0 * static_cast<double>(within_target) / static_cast<double>(count))
              << "%)\n"
              << "  >  " << target_us << " us        : " << over_target
              << " (" << (100.0 * static_cast<double>(over_target) / static_cast<double>(count))
              << "%)\n"
              << std::setprecision(3)
              << "  Min              : " << minimum << " us\n"
              << "  Avg              : " << average << " us\n"
              << "  P50              : " << percentile(0.50) << " us\n"
              << "  P95              : " << percentile(0.95) << " us\n"
              << "  P99              : " << percentile(0.99) << " us\n"
              << "  Max              : " << maximum << " us\n"
              << "\n---------------- Latency Histogram -----------------\n";

    constexpr int kBarWidth = 30;
    for (const auto& bucket : buckets) {
        const double percentage = 100.0 * static_cast<double>(bucket.count) /
                                  static_cast<double>(count);
        const int bar_length = static_cast<int>(
            (static_cast<double>(bucket.count) / static_cast<double>(max_bucket_count)) *
            kBarWidth);
        std::cout << "  " << std::left << std::setw(11) << bucket.label
                  << " - " << std::right << std::setw(7) << bucket.count << " cycles"
                  << " (" << std::setw(6) << std::setprecision(2) << percentage << "% )"
                  << " | " << std::string(static_cast<size_t>(bar_length), '#') << "\n";
    }
    std::cout << "====================================================\n";
}

// Создает CSV-файл, записывает заголовок столбцов и запускает рабочий поток логгера.
AsyncCsvWriter::AsyncCsvWriter(const std::string& path, int excluded_rt_cpu)
    : file_(path, std::ios::out | std::ios::trunc),
      filename_(path),
      excluded_rt_cpu_(excluded_rt_cpu) {
    if (!file_.is_open()) {
        throw std::runtime_error("Cannot create CSV file: " + path);
    }
    file_ << "cycle,time_us,timed_out\n";
    worker_ = std::thread([this] { run(); });
}

// Завершает работу фонового потока записи при разрушении объекта.
AsyncCsvWriter::~AsyncCsvWriter() {
    finish();
}

// Сигнализирует потоку о завершении и ждет полного сброса очереди в файл.
void AsyncCsvWriter::finish() {
    if (worker_.joinable()) {
        stopping_.store(true, std::memory_order_release);
        worker_.join();
        const uint64_t d = dropped_.load(std::memory_order_relaxed);
        if (d > 0) {
            std::cerr << "[WARN] CSV samples dropped because writer queue was full: "
                      << d << "\n";
        }
    }
}

// Снимает RT-приоритет и привязывает поток записи ко всем ядрам, кроме боевого RT-ядра.
void AsyncCsvWriter::isolate_worker_from_rt_cpu() noexcept {
#ifdef __linux__
    sched_param param{};
    param.sched_priority = 0;
    (void)::pthread_setschedparam(::pthread_self(), SCHED_OTHER, &param);

    if (excluded_rt_cpu_ >= 0) {
        const long nprocs = ::sysconf(_SC_NPROCESSORS_CONF);
        if (nprocs > 1) {
            cpu_set_t set;
            CPU_ZERO(&set);
            int added = 0;
            for (long c = 0; c < nprocs && c < CPU_SETSIZE; ++c) {
                if (c == excluded_rt_cpu_) continue;
                CPU_SET(static_cast<int>(c), &set);
                ++added;
            }
            if (added > 0) {
                (void)::sched_setaffinity(0, sizeof(set), &set);
            }
        }
    }
#else
    (void)excluded_rt_cpu_;
#endif
}

// Вычитывает записи из SPSC-очереди и блоками по 32 КБ записывает их на диск.
void AsyncCsvWriter::run() {
    isolate_worker_from_rt_cpu();
    std::string batch;
    batch.reserve(65536);
    char line_buf[96];

    for (;;) {
        size_t t = tail_.load(std::memory_order_relaxed);
        const size_t h = head_.load(std::memory_order_acquire);
        batch.clear();
        while (t != h) {
            const Sample& s = queue_[t & (kCapacity - 1)];
            const int n = std::snprintf(
                line_buf, sizeof(line_buf), "%llu,%.3f,%d\n",
                static_cast<unsigned long long>(s.cycle),
                s.time_us,
                s.timed_out ? 1 : 0);
            if (n > 0) {
                batch.append(line_buf, static_cast<size_t>(n));
            }
            ++t;
            if (batch.size() >= 32768) {
                file_.write(batch.data(), static_cast<std::streamsize>(batch.size()));
                batch.clear();
                tail_.store(t, std::memory_order_release);
            }
        }
        if (!batch.empty()) {
            file_.write(batch.data(), static_cast<std::streamsize>(batch.size()));
            batch.clear();
            tail_.store(t, std::memory_order_release);
        }
        if (stopping_.load(std::memory_order_acquire) &&
            tail_.load(std::memory_order_relaxed) == head_.load(std::memory_order_acquire)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    file_.flush();
}
