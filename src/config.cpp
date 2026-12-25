#include "config.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

namespace {

// Преобразует 32-битное число из порядка байт хоста в сетевой (Big-Endian).
uint32_t host_to_be32(uint32_t v) noexcept {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return v;
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap32(v);
#else
    return ((v & 0xFF000000U) >> 24) | ((v & 0x00FF0000U) >> 8) |
           ((v & 0x0000FF00U) << 8) | ((v & 0x000000FFU) << 24);
#endif
}

// Обрезает пробельные символы по краям строки.
std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

// Переводит все ASCII-символы строки в нижний регистр.
std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

// Распознает булево значение (true/false, 1/0, yes/no, on/off).
bool parse_bool(const std::string& val, bool& out) {
    const std::string l = to_lower(trim(val));
    if (l == "true" || l == "1" || l == "yes" || l == "on") {
        out = true;
        return true;
    }
    if (l == "false" || l == "0" || l == "no" || l == "off") {
        out = false;
        return true;
    }
    return false;
}

// Безопасно парсит беззнаковое 32-битное число (включая hex с префиксом 0x).
bool parse_u32(const std::string& val, uint32_t& out) {
    try {
        size_t idx = 0;
        const std::string value = trim(val);
        if (value.empty() || value[0] == '-') return false;
        const unsigned long long parsed = std::stoull(value, &idx, 0);
        if (idx != value.size() || parsed > UINT32_MAX) return false;
        out = static_cast<uint32_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

// Безопасно парсит знаковое 32-битное десятичное число.
bool parse_i32(const std::string& val, int& out) {
    try {
        size_t idx = 0;
        const std::string value = trim(val);
        const int parsed = std::stoi(value, &idx, 10);
        if (idx != value.size()) return false;
        out = parsed;
        return true;
    } catch (...) {
        return false;
    }
}

// Построчно разбирает INI-конфигурацию из входного потока в структуру AppConfig.
bool load_config_from_stream(std::istream& stream, AppConfig& cfg, std::string& error_msg) {
    std::string line;
    std::string current_section;
    int line_num = 0;

    while (std::getline(stream, line)) {
        ++line_num;
        const size_t comment_pos = line.find_first_of(";#");
        if (comment_pos != std::string::npos) {
            line = line.substr(0, comment_pos);
        }
        line = trim(line);
        if (line.empty()) continue;

        if (line.front() == '[' && line.back() == ']') {
            current_section = to_lower(trim(line.substr(1, line.size() - 2)));
            continue;
        }

        const size_t eq_pos = line.find('=');
        if (eq_pos == std::string::npos) {
            error_msg = "Syntax error at line " + std::to_string(line_num) + ": missing '='";
            return false;
        }

        const std::string key = to_lower(trim(line.substr(0, eq_pos)));
        const std::string val = trim(line.substr(eq_pos + 1));

        uint32_t u32 = 0;
        int i32 = 0;
        bool b = false;

        if (current_section == "node" || current_section.empty()) {
            if (key == "node_id") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid node_id"; return false; }
                cfg.node_id = u32;
            } else if (key == "expected_nodes") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid expected_nodes"; return false; }
                cfg.expected_nodes = u32;
            }
        }
        if (current_section == "network" || current_section.empty()) {
            if (key == "interface" || key == "interface_name") {
                cfg.interface_name = val;
            } else if (key == "interface_ip") {
                cfg.interface_ip = val;
            } else if (key == "ethertype") {
                if (!parse_u32(val, u32) || u32 > 0xFFFFU) { error_msg = "Invalid ethertype"; return false; }
                cfg.ethertype = static_cast<uint16_t>(u32);
            } else if (key == "dst_mac") {
                cfg.dst_mac = val;
            } else if (key == "socket_rcvbuf_bytes") {
                if (!parse_i32(val, i32)) { error_msg = "Invalid socket_rcvbuf_bytes"; return false; }
                cfg.socket_rcvbuf_bytes = i32;
            } else if (key == "socket_sndbuf_bytes") {
                if (!parse_i32(val, i32)) { error_msg = "Invalid socket_sndbuf_bytes"; return false; }
                cfg.socket_sndbuf_bytes = i32;
            } else if (key == "use_rx_ring") {
                if (!parse_bool(val, b)) { error_msg = "Invalid use_rx_ring"; return false; }
                cfg.use_rx_ring = b;
            }
        }
        if (current_section == "exchange" || current_section.empty()) {
            if (key == "num_cycles") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid num_cycles"; return false; }
                cfg.num_cycles = u32;
            } else if (key == "payload_size") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid payload_size"; return false; }
                cfg.payload_size = u32;
            } else if (key == "max_fragment_payload") {
                if (!parse_u32(val, u32) || u32 > 65000) { error_msg = "Invalid max_fragment_payload"; return false; }
                cfg.max_fragment_payload = static_cast<uint16_t>(u32);
            } else if (key == "cycle_timeout_us" || key == "receive_timeout_us") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid cycle_timeout_us"; return false; }
                cfg.cycle_timeout_us = u32;
            } else if (key == "cycle_period_us") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid cycle_period_us"; return false; }
                cfg.cycle_period_us = u32;
            } else if (key == "busy_poll_us") {
                if (!parse_i32(val, i32)) { error_msg = "Invalid busy_poll_us"; return false; }
                cfg.busy_poll_us = i32;
            } else if (key == "use_mmsg") {
                if (!parse_bool(val, b)) { error_msg = "Invalid use_mmsg"; return false; }
                cfg.use_mmsg = b;
            } else if (key == "use_rx_ring") {
                if (!parse_bool(val, b)) { error_msg = "Invalid use_rx_ring"; return false; }
                cfg.use_rx_ring = b;
            }
        }
        if (current_section == "discovery" || current_section.empty()) {
            if (key == "heartbeat_interval_ms") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid heartbeat_interval_ms"; return false; }
                cfg.heartbeat_interval_ms = u32;
            } else if (key == "neighbor_timeout_ms") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid neighbor_timeout_ms"; return false; }
                cfg.neighbor_timeout_ms = u32;
            } else if (key == "heartbeat_every_n_cycles") {
                if (!parse_u32(val, u32)) { error_msg = "Invalid heartbeat_every_n_cycles"; return false; }
                cfg.heartbeat_every_n_cycles = u32;
            } else if (key == "stop_on_disconnect") {
                if (!parse_bool(val, b)) { error_msg = "Invalid stop_on_disconnect"; return false; }
                cfg.stop_on_disconnect = b;
            }
        }
        if (current_section == "realtime" || current_section.empty()) {
            if (key == "cpu_affinity") {
                if (!parse_i32(val, i32)) { error_msg = "Invalid cpu_affinity"; return false; }
                cfg.cpu_affinity = i32;
            } else if (key == "realtime_priority") {
                if (!parse_i32(val, i32)) { error_msg = "Invalid realtime_priority"; return false; }
                cfg.realtime_priority = i32;
            } else if (key == "lock_memory") {
                if (!parse_bool(val, b)) { error_msg = "Invalid lock_memory"; return false; }
                cfg.lock_memory = b;
            } else if (key == "spin_window_us") {
                if (!parse_i32(val, i32)) { error_msg = "Invalid spin_window_us"; return false; }
                cfg.spin_window_us = i32;
            }
        }
        if (current_section == "logging" || current_section.empty()) {
            if (key == "create_csv") {
                if (!parse_bool(val, b)) { error_msg = "Invalid create_csv"; return false; }
                cfg.create_csv = b;
            } else if (key == "csv_path") {
                cfg.csv_path = val;
            }
        }
    }

    return true;
}

// Считывает и разбивает на токены аргументы CLI из файла или потока (--args-file).
bool load_args_from_stream(std::istream& in, std::vector<std::string>& out_tokens, std::string& error_msg) {
    constexpr size_t kMaxArgBytes = 65536;
    constexpr size_t kMaxTokens = 256;

    std::string content;
    char chunk[1024];
    while (in.read(chunk, sizeof(chunk)) || in.gcount() > 0) {
        content.append(chunk, static_cast<size_t>(in.gcount()));
        if (content.size() > kMaxArgBytes) {
            error_msg = "CLI args file exceeds 64 KB limit";
            return false;
        }
    }

    std::string current;
    char quote = 0;
    for (size_t i = 0; i < content.size(); ++i) {
        const unsigned char uc = static_cast<unsigned char>(content[i]);
        if (uc == 0) {
            error_msg = "Null byte in CLI arguments";
            return false;
        }
        const char c = content[i];
        if (quote != 0) {
            if (c == quote) {
                quote = 0;
            } else {
                current.push_back(c);
            }
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            continue;
        }
        if (c == '#' || c == ';') {
            while (i < content.size() && content[i] != '\n') ++i;
            continue;
        }
        if (std::isspace(uc)) {
            if (!current.empty()) {
                out_tokens.push_back(std::move(current));
                current.clear();
                if (out_tokens.size() > kMaxTokens) {
                    error_msg = "Too many CLI arguments";
                    return false;
                }
            }
            continue;
        }
        current.push_back(c);
    }
    if (quote != 0) {
        error_msg = "Unterminated quote in CLI arguments";
        return false;
    }
    if (!current.empty()) {
        out_tokens.push_back(std::move(current));
    }
    return true;
}

// Собирает единый список аргументов CLI с учетом подстановки из --args-file.
bool expand_cli_tokens(int argc, char* argv[], std::vector<std::string>& tokens, std::string& error_msg) {
    tokens.clear();
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == nullptr) continue;
        const std::string arg = argv[i];
        if (arg == "--args-file") {
            if (i + 1 >= argc || argv[i + 1] == nullptr) {
                error_msg = "Missing value for --args-file";
                return false;
            }
            const std::string path = argv[++i];
            if (path == "-") {
                if (!load_args_from_stream(std::cin, tokens, error_msg)) return false;
            } else {
                std::ifstream f(path, std::ios::binary);
                if (!f.is_open()) {
                    error_msg = "Failed to open args file: " + path;
                    return false;
                }
                if (!load_args_from_stream(f, tokens, error_msg)) return false;
            }
        } else {
            tokens.push_back(arg);
        }
    }
    return true;
}

// Возвращает true, если указанный флаг командной строки требует следующего значения.
bool flag_takes_value(const std::string& arg) {
    return arg == "-c" || arg == "--config" || arg == "--node-id" ||
           arg == "--expected-nodes" || arg == "--cycles" ||
           arg == "--payload-size" || arg == "--iface";
}

} // namespace

// Парсит текстовый MAC-адрес формата xx:xx:xx:xx:xx:xx в массив из 6 байт.
bool parse_mac_bytes(const std::string& mac, std::array<uint8_t, 6>& out) {
    if (mac.size() != 17) return false;
    unsigned int b[6]{};
    char trailing = 0;
    const int matched = std::sscanf(
        mac.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x%c",
        &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &trailing);
    if (matched != 6) return false;
    for (int i = 0; i < 6; ++i) {
        if (i < 5 && mac[static_cast<size_t>(i) * 3 + 2] != ':') {
            return false;
        }
        if (b[i] > 0xFFU) return false;
        out[static_cast<size_t>(i)] = static_cast<uint8_t>(b[i]);
    }
    return true;
}

// Проверяет строку IPv4-адреса и переводит ее в 32-битное число Big-Endian.
bool parse_ipv4_be(const std::string& ip, uint32_t& out_be) {
    if (ip.empty() || ip.size() > 15) return false;
    uint32_t acc = 0;
    uint32_t cur = 0;
    int octets = 0;
    int digits = 0;

    for (size_t i = 0; i <= ip.size(); ++i) {
        const char c = (i < ip.size()) ? ip[i] : '.';
        if (c >= '0' && c <= '9') {
            if (digits > 0 && cur == 0) return false;
            cur = cur * 10U + static_cast<uint32_t>(c - '0');
            if (cur > 255U) return false;
            ++digits;
        } else if (c == '.') {
            if (digits == 0 || octets >= 4) return false;
            acc = (acc << 8) | cur;
            cur = 0;
            digits = 0;
            ++octets;
        } else {
            return false;
        }
    }
    if (octets != 4) return false;
    out_be = host_to_be32(acc);
    return true;
}

// Открывает INI-файл и загружает из него параметры в AppConfig.
bool load_config_from_ini(const std::string& path, AppConfig& cfg, std::string& error_msg) {
    std::ifstream file(path);
    if (!file.is_open()) {
        error_msg = "Failed to open config file: " + path;
        return false;
    }
    return load_config_from_stream(file, cfg, error_msg);
}

// Загружает параметры INI из произвольного байтового буфера в памяти.
bool load_config_from_buffer(const uint8_t* data, size_t size, AppConfig& cfg, std::string& error_msg) {
    if (!data && size > 0) {
        error_msg = "Null buffer";
        return false;
    }
    std::string content(reinterpret_cast<const char*>(data), size);
    std::istringstream iss(content);
    return load_config_from_stream(iss, cfg, error_msg);
}

// Проверяет корректность и совместимость всех полей конфигурации перед запуском.
bool validate_config(const AppConfig& cfg, std::string& error_msg) {
    if (cfg.node_id == 0 || cfg.node_id > 255) {
        error_msg = "node_id must be in [1, 255]";
        return false;
    }
    if (cfg.expected_nodes < 2 || cfg.expected_nodes > 256) {
        error_msg = "expected_nodes must be in [2, 256]";
        return false;
    }
    if (cfg.ethertype < 0x0600U) {
        error_msg = "ethertype must be >= 0x0600 (Ethernet II)";
        return false;
    }
    std::array<uint8_t, 6> mac{};
    if (!parse_mac_bytes(cfg.dst_mac, mac)) {
        error_msg = "dst_mac must be in xx:xx:xx:xx:xx:xx format";
        return false;
    }
    if (cfg.payload_size == 0 || cfg.payload_size > 102400) {
        error_msg = "payload_size must be in [1, 102400]";
        return false;
    }
    if (cfg.max_fragment_payload < 64 || cfg.max_fragment_payload > 8968) {
        error_msg = "max_fragment_payload must be in [64, 8968]";
        return false;
    }
    const uint32_t fragment_count =
        (cfg.payload_size + cfg.max_fragment_payload - 1U) / cfg.max_fragment_payload;
    if (fragment_count == 0 || fragment_count > UINT16_MAX) {
        error_msg = "payload requires an unsupported number of fragments";
        return false;
    }
    if (cfg.num_cycles == 0) {
        error_msg = "num_cycles must be > 0";
        return false;
    }
    if (cfg.cycle_timeout_us == 0 || cfg.cycle_timeout_us > 10000000U) {
        error_msg = "cycle_timeout_us must be in [1, 10000000]";
        return false;
    }
    if (cfg.cycle_period_us > 10000000U) {
        error_msg = "cycle_period_us must be <= 10000000";
        return false;
    }
    if (cfg.socket_rcvbuf_bytes < 65536 || cfg.socket_sndbuf_bytes < 65536) {
        error_msg = "socket buffers must be at least 65536 bytes";
        return false;
    }
    if (cfg.busy_poll_us < 0 || cfg.busy_poll_us > 1000) {
        error_msg = "busy_poll_us must be in [0, 1000]";
        return false;
    }
    if (cfg.spin_window_us < 0 || cfg.spin_window_us > 5000) {
        error_msg = "spin_window_us must be in [0, 5000]";
        return false;
    }
    if (cfg.heartbeat_interval_ms == 0 || cfg.neighbor_timeout_ms == 0) {
        error_msg = "heartbeat_interval_ms and neighbor_timeout_ms must be > 0";
        return false;
    }
    if (cfg.cpu_affinity < -1) {
        error_msg = "cpu_affinity must be -1 or a CPU index";
        return false;
    }
    if (cfg.realtime_priority < 0 || cfg.realtime_priority > 99) {
        error_msg = "realtime_priority must be in [0, 99]";
        return false;
    }

    uint32_t ip_be = 0;
    if (!parse_ipv4_be(cfg.interface_ip, ip_be)) {
        error_msg = "interface_ip must be a valid IPv4 address";
        return false;
    }

    return true;
}

// Выполняет двухпроходный разбор CLI, чтение INI-файла и финальную валидацию.
bool parse_cli_and_load_config(int argc, char* argv[], AppConfig& cfg, std::string& error_msg, bool& help_requested) {
    help_requested = false;
    std::vector<std::string> tokens;
    if (!expand_cli_tokens(argc, argv, tokens, error_msg)) {
        return false;
    }

    std::string config_path = "config.ini";

    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string& arg = tokens[i];
        if (arg == "-h" || arg == "--help") {
            help_requested = true;
            return true;
        }
        if (arg == "--crash-test") {
            cfg.crash_test = true;
        } else if (arg == "-c" || arg == "--config") {
            if (i + 1 >= tokens.size()) {
                error_msg = "Missing value for " + arg;
                return false;
            }
            config_path = tokens[++i];
        } else if (flag_takes_value(arg)) {
            if (i + 1 < tokens.size()) ++i;
        }
    }

    if (cfg.crash_test) {
        return true;
    }

    if (!load_config_from_ini(config_path, cfg, error_msg)) {
        return false;
    }

    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string& arg = tokens[i];
        if (arg == "-c" || arg == "--config") {
            if (i + 1 >= tokens.size()) { error_msg = "Missing value for " + arg; return false; }
            ++i;
        } else if (arg == "--node-id") {
            if (i + 1 >= tokens.size() || !parse_u32(tokens[++i], cfg.node_id)) {
                error_msg = "Invalid --node-id"; return false;
            }
        } else if (arg == "--expected-nodes") {
            if (i + 1 >= tokens.size() || !parse_u32(tokens[++i], cfg.expected_nodes)) {
                error_msg = "Invalid --expected-nodes"; return false;
            }
        } else if (arg == "--cycles") {
            if (i + 1 >= tokens.size() || !parse_u32(tokens[++i], cfg.num_cycles)) {
                error_msg = "Invalid --cycles"; return false;
            }
        } else if (arg == "--payload-size") {
            if (i + 1 >= tokens.size() || !parse_u32(tokens[++i], cfg.payload_size)) {
                error_msg = "Invalid --payload-size"; return false;
            }
        } else if (arg == "--iface") {
            if (i + 1 >= tokens.size()) { error_msg = "Missing --iface"; return false; }
            const std::string& val = tokens[++i];
            uint32_t ip_be = 0;
            if (parse_ipv4_be(val, ip_be)) {
                cfg.interface_ip = val;
                cfg.interface_name.clear();
            } else {
                cfg.interface_name = val;
            }
        } else if (arg == "--crash-test") {
            cfg.crash_test = true;
        } else {
            error_msg = "Unknown argument: " + arg;
            return false;
        }
    }

    return validate_config(cfg, error_msg);
}

// Печатает сводку активных параметров конфигурации узла в консоль.
void print_config(const AppConfig& cfg) {
    std::cout << "=== Configuration (RAW L2) ===\n"
              << "  node_id              : " << cfg.node_id << "\n"
              << "  expected_nodes       : " << cfg.expected_nodes << "\n"
              << "  interface            : " << (cfg.interface_name.empty() ? "(auto from " + cfg.interface_ip + ")" : cfg.interface_name) << "\n"
              << "  ethertype            : 0x" << std::hex << cfg.ethertype << std::dec << "\n"
              << "  dst_mac              : " << cfg.dst_mac << "\n"
              << "  use_rx_ring          : " << (cfg.use_rx_ring ? "true" : "false") << "\n"
              << "  num_cycles           : " << cfg.num_cycles << "\n"
              << "  payload_size         : " << cfg.payload_size << " bytes\n"
              << "  max_fragment_payload : " << cfg.max_fragment_payload << " bytes\n"
              << "  cycle_timeout_us     : " << cfg.cycle_timeout_us << " us\n"
              << "  cycle_period_us      : " << cfg.cycle_period_us << " us\n"
              << "  busy_poll_us         : " << cfg.busy_poll_us << " us\n"
              << "  use_mmsg             : " << (cfg.use_mmsg ? "true" : "false") << "\n"
              << "  spin_window_us       : " << cfg.spin_window_us << " us\n"
              << "  cpu_affinity         : " << cfg.cpu_affinity << "\n"
              << "  realtime_priority    : " << cfg.realtime_priority << "\n"
              << "  lock_memory          : " << (cfg.lock_memory ? "true" : "false") << "\n"
              << "  create_csv           : " << (cfg.create_csv ? "true" : "false") << "\n"
              << "==============================\n";
}

#if defined(__GNUC__) && !defined(__clang__)
#define LAB3_NOOPT __attribute__((noinline, optimize("O0")))
#elif defined(__GNUC__) || defined(__clang__)
#define LAB3_NOOPT __attribute__((noinline))
#else
#define LAB3_NOOPT
#endif

namespace {
// Имитирует запись по нулевому указателю для сохранения кадра стека в core-дампе.
[[noreturn]] LAB3_NOOPT void simulate_null_packet_deref(volatile uint32_t* faulty_packet_ptr,
                                                        uint32_t cycle_marker) {
    *faulty_packet_ptr = cycle_marker;
    std::abort();
}
} // namespace

// Запускает тестовое аварийное падение SIGSEGV по ключу --crash-test.
[[noreturn]] LAB3_NOOPT void trigger_test_crash(const char* context) {
    std::cerr << "[CrashTest] Triggering intentional SIGSEGV ("
              << (context != nullptr ? context : "test") << ")...\n";
    volatile uint32_t* null_packet = nullptr;
    simulate_null_packet_deref(null_packet, 0xDEADBEEFU);
}
