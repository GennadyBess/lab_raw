#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

struct AppConfig {
    // [node]
    uint32_t node_id = 1;
    uint32_t expected_nodes = 2;

    // [network]
    std::string interface_name;
    std::string interface_ip = "0.0.0.0";
    uint16_t ethertype = 0x88B5;
    std::string dst_mac = "ff:ff:ff:ff:ff:ff";
    int socket_rcvbuf_bytes = 4 * 1024 * 1024;
    int socket_sndbuf_bytes = 4 * 1024 * 1024;
    bool use_rx_ring = true;

    // [exchange]
    uint32_t num_cycles = 10000;
    uint32_t payload_size = 2048;
    uint16_t max_fragment_payload = 512;
    uint32_t cycle_timeout_us = 200;
    uint32_t cycle_period_us = 1000;
    int busy_poll_us = 50;
    bool use_mmsg = true;

    // [discovery]
    uint32_t heartbeat_interval_ms = 50;
    uint32_t neighbor_timeout_ms = 1000;
    uint32_t heartbeat_every_n_cycles = 20;
    bool stop_on_disconnect = false;

    // [realtime]
    int cpu_affinity = -1;
    int realtime_priority = 0;
    bool lock_memory = false;
    int spin_window_us = 220;

    // [logging]
    bool create_csv = true;
    std::string csv_path;

    // [testing / Lab 3]
    bool crash_test = false;
};

// Парсит текстовый MAC-адрес формата xx:xx:xx:xx:xx:xx в массив из 6 байт.
bool parse_mac_bytes(const std::string& mac, std::array<uint8_t, 6>& out);
// Проверяет строку IPv4-адреса и переводит ее в 32-битное число Big-Endian.
bool parse_ipv4_be(const std::string& ip, uint32_t& out_be);
// Загружает параметры конфигурации из INI-файла на диске.
bool load_config_from_ini(const std::string& path, AppConfig& cfg, std::string& error_msg);
// Загружает параметры конфигурации из буфера в памяти (для тестов и фаззинга).
bool load_config_from_buffer(const uint8_t* data, size_t size, AppConfig& cfg, std::string& error_msg);
// Разбирает флаги командной строки, читает INI-файл и проверяет конфигурацию.
bool parse_cli_and_load_config(int argc, char* argv[], AppConfig& cfg, std::string& error_msg, bool& help_requested);
// Проверяет допустимость диапазонов всех параметров конфигурации.
bool validate_config(const AppConfig& cfg, std::string& error_msg);
// Выводит текущую конфигурацию узла в стандартный поток вывода.
void print_config(const AppConfig& cfg);

// Намеренно вызывает SIGSEGV для проверки генерации core-дампа и анализа в gdb (--crash-test).
[[noreturn]] void trigger_test_crash(const char* context);
