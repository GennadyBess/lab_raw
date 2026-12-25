#include "config.hpp"
#include "exchange_loop.hpp"

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <iostream>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>

namespace {

std::atomic<bool> g_running{true};

// Обрабатывает сигналы SIGINT/SIGTERM, переводя флаг работы программы в false.
void signal_handler(int) {
    g_running.store(false, std::memory_order_relaxed);
}

// Блокирует память в ОЗУ, привязывает главный поток к ядру CPU и включает SCHED_FIFO.
void apply_realtime_settings(const AppConfig& cfg) {
    if (cfg.lock_memory && ::mlockall(MCL_CURRENT | MCL_FUTURE) != 0) {
        std::cerr << "[WARN] mlockall failed: " << std::strerror(errno) << "\n";
    }

#ifdef PR_SET_TIMERSLACK
    (void)::prctl(PR_SET_TIMERSLACK, 1UL, 0UL, 0UL, 0UL);
#endif

    if (cfg.cpu_affinity >= 0) {
        if (cfg.cpu_affinity >= CPU_SETSIZE) {
            std::cerr << "[WARN] cpu_affinity is outside CPU_SETSIZE; affinity skipped\n";
        } else {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(cfg.cpu_affinity, &set);
            if (::sched_setaffinity(0, sizeof(set), &set) != 0) {
                std::cerr << "[WARN] CPU affinity failed: " << std::strerror(errno) << "\n";
            }
        }
    }

    if (cfg.realtime_priority > 0) {
        sched_param param{};
        param.sched_priority = cfg.realtime_priority;
        if (::sched_setscheduler(0, SCHED_FIFO, &param) != 0) {
            std::cerr << "[WARN] SCHED_FIFO failed: " << std::strerror(errno) << "\n";
        }
    }
}

// Выводит краткую справку по поддерживаемым аргументам командной строки.
void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "Options:\n"
              << "  -c, --config <path>        INI config file (default: config.ini)\n"
              << "  --node-id <id>             Override node_id\n"
              << "  --expected-nodes <n>       Override expected_nodes\n"
              << "  --cycles <n>               Override num_cycles\n"
              << "  --payload-size <bytes>     Override payload_size\n"
              << "  --iface <name|ip>          Override interface name or IPv4 address\n"
              << "  --args-file <path|->       Load CLI arguments from file or stdin (for zzuf)\n"
              << "  --crash-test               Trigger intentional SIGSEGV for coredump/gdb test\n"
              << "  -h, --help                 Show this help message\n";
}

} // namespace

// Точка входа: загружает конфигурацию, инициализирует обмен, включает RT-режим и запускает цикл.
int main(int argc, char* argv[]) {
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    AppConfig cfg;
    std::string error;
    bool help_requested = false;
    if (!parse_cli_and_load_config(argc, argv, cfg, error, help_requested)) {
        std::cerr << "Configuration error: " << error << "\n";
        print_usage(argv[0]);
        return 1;
    }
    if (help_requested) {
        print_usage(argv[0]);
        return 0;
    }
    if (cfg.crash_test) {
        trigger_test_crash("CLI --crash-test");
    }

    print_config(cfg);

    ExchangeLoop loop(cfg);
    // Запускаем поток CSV и mmap-кольцо ДО привязки главного потока к RT-ядру и SCHED_FIFO.
    if (!loop.init()) {
        return 1;
    }

    apply_realtime_settings(cfg);
    return loop.run(g_running) ? 0 : 1;
}
