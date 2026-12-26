#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

namespace proto {

constexpr uint16_t kMagic = 0x4D43; // "MC"
constexpr uint8_t kVersion = 2;
constexpr size_t kHeaderSize = 32;

enum class PacketType : uint8_t {
    HEARTBEAT = 1,
    DATA_FRAG = 2,
    CYCLE_ACK = 3
};

enum class NodeState : uint8_t {
    DISCOVERING = 0,
    READY = 1,
    RUNNING = 2,
    DONE = 3
};

// Precomputed big-endian 32-bit prefix: magic (0x4D43) | version (0x02) | DATA_FRAG (0x02).
constexpr uint32_t kDataFragPrefix =
    (static_cast<uint32_t>(kMagic) << 16) |
    (static_cast<uint32_t>(kVersion) << 8) |
    static_cast<uint32_t>(PacketType::DATA_FRAG);

struct PacketHeader {
    uint16_t magic = kMagic;
    uint8_t version = kVersion;
    uint8_t type = 0;
    uint32_t node_id = 0;
    uint32_t cycle_id = 0;
    uint16_t frag_index = 0;
    uint16_t frag_count = 0;
    uint32_t total_size = 0;
    uint16_t payload_len = 0;
    uint16_t flags = 0;        // HEARTBEAT: low byte = NodeState; DATA_FRAG: fragment stride
    uint64_t timestamp_ns = 0; // Optional timing metadata in ns
};

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
inline uint16_t bswap16(uint16_t v) noexcept { return v; }
inline uint32_t bswap32(uint32_t v) noexcept { return v; }
inline uint64_t bswap64(uint64_t v) noexcept { return v; }
#elif defined(__GNUC__) || defined(__clang__)
// Меняет порядок байт в 16/32/64-битных целых числах (инструкции BSWAP).
inline uint16_t bswap16(uint16_t v) noexcept { return __builtin_bswap16(v); }
inline uint32_t bswap32(uint32_t v) noexcept { return __builtin_bswap32(v); }
inline uint64_t bswap64(uint64_t v) noexcept { return __builtin_bswap64(v); }
#else
inline uint16_t bswap16(uint16_t v) noexcept { return static_cast<uint16_t>((v >> 8) | (v << 8)); }
inline uint32_t bswap32(uint32_t v) noexcept {
    return ((v & 0xFF000000U) >> 24) | ((v & 0x00FF0000U) >> 8) |
           ((v & 0x0000FF00U) << 8) | ((v & 0x000000FFU) << 24);
}
inline uint64_t bswap64(uint64_t v) noexcept {
    return (static_cast<uint64_t>(bswap32(static_cast<uint32_t>(v & 0xFFFFFFFFULL))) << 32) |
           static_cast<uint64_t>(bswap32(static_cast<uint32_t>(v >> 32)));
}
#endif

// Записывает 16-битное число в буфер в сетевом порядке байт (Big-Endian).
inline void write_u16_be(uint8_t* dst, uint16_t v) noexcept {
    const uint16_t be = bswap16(v);
    std::memcpy(dst, &be, sizeof(be));
}

// Записывает 32-битное число в буфер в сетевом порядке байт (Big-Endian).
inline void write_u32_be(uint8_t* dst, uint32_t v) noexcept {
    const uint32_t be = bswap32(v);
    std::memcpy(dst, &be, sizeof(be));
}

// Записывает 64-битное число в буфер в сетевом порядке байт (Big-Endian).
inline void write_u64_be(uint8_t* dst, uint64_t v) noexcept {
    const uint64_t be = bswap64(v);
    std::memcpy(dst, &be, sizeof(be));
}

// Считывает 16-битное число Big-Endian из буфера в порядок байт хоста.
inline uint16_t read_u16_be(const uint8_t* src) noexcept {
    uint16_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return bswap16(be);
}

// Считывает 32-битное число Big-Endian из буфера в порядок байт хоста.
inline uint32_t read_u32_be(const uint8_t* src) noexcept {
    uint32_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return bswap32(be);
}

// Считывает 64-битное число Big-Endian из буфера в порядок байт хоста.
inline uint64_t read_u64_be(const uint8_t* src) noexcept {
    uint64_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return bswap64(be);
}

// Сериализует структуру заголовка PacketHeader в 32-байтный буфер кадра.
inline void encode_header(const PacketHeader& hdr, uint8_t* out_buf) noexcept {
    write_u16_be(out_buf + 0, hdr.magic);
    out_buf[2] = hdr.version;
    out_buf[3] = hdr.type;
    write_u32_be(out_buf + 4, hdr.node_id);
    write_u32_be(out_buf + 8, hdr.cycle_id);
    write_u16_be(out_buf + 12, hdr.frag_index);
    write_u16_be(out_buf + 14, hdr.frag_count);
    write_u32_be(out_buf + 16, hdr.total_size);
    write_u16_be(out_buf + 20, hdr.payload_len);
    write_u16_be(out_buf + 22, hdr.flags);
    write_u64_be(out_buf + 24, hdr.timestamp_ns);
}

// Декодирует и проверяет полный 32-байтный заголовок пакета MC v2.
inline bool decode_header(const uint8_t* buf, size_t len, PacketHeader& hdr) noexcept {
    if (len < kHeaderSize) return false;
    hdr.magic = read_u16_be(buf + 0);
    if (hdr.magic != kMagic) return false;
    hdr.version = buf[2];
    if (hdr.version != kVersion) return false;
    hdr.type = buf[3];
    hdr.node_id = read_u32_be(buf + 4);
    hdr.cycle_id = read_u32_be(buf + 8);
    hdr.frag_index = read_u16_be(buf + 12);
    hdr.frag_count = read_u16_be(buf + 14);
    hdr.total_size = read_u32_be(buf + 16);
    hdr.payload_len = read_u16_be(buf + 20);
    hdr.flags = read_u16_be(buf + 22);
    hdr.timestamp_ns = read_u64_be(buf + 24);
    return len >= kHeaderSize + hdr.payload_len;
}

// Быстро декодирует заголовок DATA_FRAG с проверкой префикса за одно 32-битное чтение.
inline bool decode_data_header_fast(const uint8_t* buf, size_t len, PacketHeader& hdr) noexcept {
    if (len < kHeaderSize || read_u32_be(buf) != kDataFragPrefix) return false;
    hdr.magic = kMagic;
    hdr.version = kVersion;
    hdr.type = static_cast<uint8_t>(PacketType::DATA_FRAG);
    hdr.node_id = read_u32_be(buf + 4);
    hdr.cycle_id = read_u32_be(buf + 8);
    hdr.frag_index = read_u16_be(buf + 12);
    hdr.frag_count = read_u16_be(buf + 14);
    hdr.total_size = read_u32_be(buf + 16);
    hdr.payload_len = read_u16_be(buf + 20);
    hdr.flags = read_u16_be(buf + 22);
    hdr.timestamp_ns = 0ULL;
    return len >= kHeaderSize + hdr.payload_len;
}

} // namespace proto

// ============================================================================
// Fragmentation, 2-Slot Reassembly & On-the-Fly Payload Processing
// ============================================================================

// Вычисляет 64-битную перемешивающую свертку одного принятого фрагмента «на лету».
inline uint64_t process_fragment_chunk(uint32_t node_id,
                                       uint32_t cycle_id,
                                       uint16_t frag_index,
                                       const uint8_t* data,
                                       uint16_t size) noexcept {
    if (data == nullptr || size == 0) {
        return 0ULL;
    }

    uint64_t acc = (static_cast<uint64_t>(node_id) << 32) ^
                   (static_cast<uint64_t>(cycle_id) << 16) ^
                   static_cast<uint64_t>(frag_index);
    uint16_t offset = 0;
    while (offset + sizeof(uint64_t) <= size) {
        uint64_t word = 0;
        std::memcpy(&word, data + offset, sizeof(word));
        acc ^= word + 0x9E3779B97F4A7C15ULL + (acc << 6) + (acc >> 2);
        offset = static_cast<uint16_t>(offset + sizeof(uint64_t));
    }
    while (offset < size) {
        acc ^= static_cast<uint64_t>(data[offset]) + 0x9E3779B97F4A7C15ULL + (acc << 6) + (acc >> 2);
        ++offset;
    }
    return acc;
}

// Вычисляет контрольную 64-битную свертку по целому собранному буферу сообщения.
uint64_t process_received_data_stub(uint32_t node_id,
                                    uint32_t cycle_id,
                                    const uint8_t* data,
                                    uint32_t size) noexcept;

// Разбивает блок данных на массив пакетов MC v2 заданного максимального размера.
void fragment_payload(uint32_t node_id,
                      uint32_t cycle_id,
                      const uint8_t* data,
                      uint32_t data_size,
                      uint16_t max_frag_payload,
                      std::vector<std::vector<uint8_t>>& out_packets);

class ReassemblyBuffer {
public:
    // Инициализирует параметры двухслотового буфера сборки под размер сообщения и фрагмента.
    explicit ReassemblyBuffer(uint32_t max_payload_size,
                              uint16_t fragment_stride);

    // Предварительно выделяет два слота памяти сборки для указанного соседнего узла.
    void prepare_peer(uint32_t node_id);
    // Сбрасывает состояние всех подготовленных слотов сборки.
    void clear_all() noexcept;

    // Универсальный метод добавления фрагмента с полной проверкой полей заголовка.
    bool feed_fragment(const proto::PacketHeader& hdr,
                       const uint8_t* payload,
                       uint32_t current_cycle);

    // Быстро укладывает фрагмент в слот цикла, считает его свертку и сообщает о полной сборке.
    inline bool feed_fast(uint32_t node_id,
                          uint32_t cycle_id,
                          uint16_t frag_index,
                          uint16_t payload_len,
                          const uint8_t* payload,
                          uint32_t current_cycle) noexcept {
        if (node_id == 0 || node_id >= kNodeSlots || !prepared_[node_id] ||
            payload == nullptr || fragment_stride_ == 0 ||
            cycle_id < current_cycle || cycle_id > current_cycle + 1U ||
            frag_index >= max_fragment_count_) {
            return false;
        }

        const uint64_t offset64 = static_cast<uint64_t>(frag_index) * fragment_stride_;
        if (offset64 >= max_payload_size_) {
            return false;
        }
        const uint32_t offset = static_cast<uint32_t>(offset64);
        const uint32_t expected_len = std::min<uint32_t>(
            fragment_stride_, max_payload_size_ - offset);
        if (payload_len != expected_len) {
            return false;
        }

        Slot& slot = slots_[node_id][cycle_id & 1U];
        if (slot.cycle_id != cycle_id) {
            slot.cycle_id = cycle_id;
            slot.total_size = max_payload_size_;
            slot.fragment_count = max_fragment_count_;
            slot.received_count = 0;
            slot.complete = false;
            slot.seen_mask = 0;
            slot.digest = 0;
            if (max_fragment_count_ > 64) {
                std::fill(slot.received_mask.begin(),
                          slot.received_mask.begin() + max_fragment_count_, 0);
            }
        }

        if (slot.complete) return false;

        if (max_fragment_count_ <= 64) {
            const uint64_t bit = 1ULL << frag_index;
            if ((slot.seen_mask & bit) != 0) return false;
            slot.seen_mask |= bit;
        } else {
            if (slot.received_mask[frag_index] != 0) return false;
            slot.received_mask[frag_index] = 1;
        }

        uint8_t* dst = slot.payload.data() + offset;
        std::memcpy(dst, payload, payload_len);
        slot.digest ^= process_fragment_chunk(node_id, cycle_id, frag_index, dst, payload_len);
        ++slot.received_count;
        if (slot.received_count == max_fragment_count_) {
            slot.complete = true;
            return true;
        }
        return false;
    }

    // Проверяет, собраны ли все фрагменты от узла node_id за цикл cycle_id.
    inline bool is_complete(uint32_t node_id, uint32_t cycle_id) const noexcept {
        if (node_id == 0 || node_id >= kNodeSlots || !prepared_[node_id]) return false;
        const Slot& slot = slots_[node_id][cycle_id & 1U];
        return slot.cycle_id == cycle_id && slot.complete;
    }

    // Проверяет, поступил ли хотя бы один фрагмент от узла node_id за цикл cycle_id.
    inline bool has_any_fragment(uint32_t node_id, uint32_t cycle_id) const noexcept {
        if (node_id == 0 || node_id >= kNodeSlots || !prepared_[node_id]) return false;
        const Slot& slot = slots_[node_id][cycle_id & 1U];
        return slot.cycle_id == cycle_id && slot.received_count > 0;
    }

    // Возвращает готовую 64-битную свертку собранного сообщения узла за цикл cycle_id.
    inline uint64_t digest(uint32_t node_id, uint32_t cycle_id) const noexcept {
        if (!is_complete(node_id, cycle_id)) return 0ULL;
        return slots_[node_id][cycle_id & 1U].digest;
    }

    // Возвращает указатель на собранный массив данных соседа (или nullptr, если сборка не завершена).
    const uint8_t* data(uint32_t node_id, uint32_t cycle_id) const noexcept;
    // Возвращает размер собранного сообщения соседа в байтах.
    uint32_t size(uint32_t node_id, uint32_t cycle_id) const noexcept;
    // Возвращает расчетное число фрагментов на одно полное сообщение.
    uint16_t max_fragment_count() const noexcept { return max_fragment_count_; }

private:
    struct Slot {
        uint32_t cycle_id = UINT32_MAX;
        uint32_t total_size = 0;
        uint64_t seen_mask = 0;
        uint64_t digest = 0;
        uint16_t fragment_count = 0;
        uint16_t received_count = 0;
        bool complete = false;
        std::vector<uint8_t> received_mask;
        std::vector<uint8_t> payload;
    };

    static constexpr uint32_t kNodeSlots = 256;
    std::array<std::array<Slot, 2>, kNodeSlots> slots_{};
    uint32_t max_payload_size_;
    uint16_t fragment_stride_;
    uint16_t max_fragment_count_;
    std::array<uint8_t, kNodeSlots> prepared_{};
};

// ============================================================================
// Neighbor Discovery
// ============================================================================

struct NeighborInfo {
    uint32_t node_id = 0;
    proto::NodeState state = proto::NodeState::DISCOVERING;
    std::chrono::steady_clock::time_point last_seen{};
    bool known = false;
    bool alive = false;
};

class NeighborDiscovery {
public:
    using Clock = std::chrono::steady_clock;
    using EventCallback = std::function<void(uint32_t node_id, bool connected)>;

    // Создает таблицу отслеживания соседей с заданным числом узлов и таймаутом.
    NeighborDiscovery(uint32_t self_id,
                      uint32_t expected_nodes,
                      uint32_t timeout_ms,
                      EventCallback on_event = nullptr);

    // Обновляет состояние и время последней активности соседа при приеме пакета.
    void on_packet(uint32_t node_id, proto::NodeState state, Clock::time_point now);
    // Помечает соседей отключенными при превышении таймаута молчания.
    size_t check_timeouts(Clock::time_point now);

    // Возвращает количество активных обнаруженных соседних узлов.
    size_t active_count() const noexcept;
    // Возвращает количество соседей, достигших состояния READY или выше.
    size_t ready_or_running_count() const noexcept;
    // Возвращает отсортированный список идентификаторов всех живых соседей.
    std::vector<uint32_t> active_node_ids() const;

    // Проверяет, обнаружены ли все ожидаемые участники кластера.
    bool all_expected_discovered() const noexcept;
    // Проверяет, подтвердили ли все участники готовность буферов (READY).
    bool all_expected_ready() const noexcept;
    // Проверяет, перешли ли все участники к запуску рабочего обмена (RUNNING).
    bool all_expected_running() const noexcept;

private:
    uint32_t self_id_;
    uint32_t expected_nodes_;
    std::chrono::milliseconds timeout_;
    EventCallback on_event_;
    std::array<NeighborInfo, 256> neighbors_{};
};
