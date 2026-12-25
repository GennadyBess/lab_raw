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
    // Резервирует память под массив измерений длительностей циклов без аллокаций в работе.
    explicit Histogram(size_t reserve_count = 10000);

    // Записывает измеренную длительность цикла и флаг нарушения бюджета времени.
    void record(double duration_us, bool timed_out);
    // Вычисляет перцентили и выводит итоговую сводку и 16-интервальную гистограмму.
    void print_report(uint32_t target_us = 200) const;

    // Возвращает общее число зарегистрированных циклов.
    size_t total_count() const noexcept { return durations_us_.size(); }
    // Возвращает число циклов с таймаутом или превышением порога.
    size_t timeout_count() const noexcept { return timeout_count_; }

private:
    std::vector<double> durations_us_;
    size_t timeout_count_ = 0;
};

class AsyncCsvWriter {
public:
    // Открывает CSV-файл и запускает фоновый поток записи на не-RT ядрах CPU.
    explicit AsyncCsvWriter(const std::string& path, int excluded_rt_cpu = -1);
    // Дожидается сброса всех накопленных записей на диск при уничтожении объекта.
    ~AsyncCsvWriter();

    AsyncCsvWriter(const AsyncCsvWriter&) = delete;
    AsyncCsvWriter& operator=(const AsyncCsvWriter&) = delete;

    // Неблокирующе помещает результат цикла в lock-free SPSC кольцевую очередь.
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

    // Останавливает фоновый поток после полной записи оставшихся элементов очереди.
    void finish();

    // Возвращает путь к создаваемому CSV-файлу.
    const std::string& path() const noexcept { return filename_; }
    // Возвращает количество пропущенных записей при переполнении очереди.
    uint64_t dropped_count() const noexcept { return dropped_.load(std::memory_order_relaxed); }

private:
    struct Sample {
        uint64_t cycle = 0;
        double time_us = 0.0;
        bool timed_out = false;
    };

    // Переводит фоновый поток в SCHED_OTHER и исключает выполнение на боевом RT-ядре.
    void isolate_worker_from_rt_cpu() noexcept;
    // Основной цикл фонового потока, пакетно сбрасывающий строки измерений в CSV.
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
