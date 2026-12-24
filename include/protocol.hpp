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
    DATA_FRAG = 2
};

enum class NodeState : uint8_t {
    DISCOVERING = 0,
    READY = 1,
    RUNNING = 2,
    DONE = 3,
    SYNCED = 4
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
    uint16_t flags = 0;        // HEARTBEAT: low byte = NodeState, high byte = SyncOp
    uint64_t timestamp_ns = 0; // SYNCED / DATA_FRAG[0]: timing metadata in ns
};

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
inline uint16_t bswap16(uint16_t v) noexcept { return v; }
inline uint32_t bswap32(uint32_t v) noexcept { return v; }
inline uint64_t bswap64(uint64_t v) noexcept { return v; }
#elif defined(__GNUC__) || defined(__clang__)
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

inline void write_u16_be(uint8_t* dst, uint16_t v) noexcept {
    const uint16_t be = bswap16(v);
    std::memcpy(dst, &be, sizeof(be));
}

inline void write_u32_be(uint8_t* dst, uint32_t v) noexcept {
    const uint32_t be = bswap32(v);
    std::memcpy(dst, &be, sizeof(be));
}

inline void write_u64_be(uint8_t* dst, uint64_t v) noexcept {
    const uint64_t be = bswap64(v);
    std::memcpy(dst, &be, sizeof(be));
}

inline uint16_t read_u16_be(const uint8_t* src) noexcept {
    uint16_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return bswap16(be);
}

inline uint32_t read_u32_be(const uint8_t* src) noexcept {
    uint32_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return bswap32(be);
}

inline uint64_t read_u64_be(const uint8_t* src) noexcept {
    uint64_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return bswap64(be);
}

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

// Fast-path decoder for hot DATA_FRAG loop: validates magic+version+DATA_FRAG in one u32 load.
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
    hdr.timestamp_ns = (hdr.frag_index == 0) ? read_u64_be(buf + 24) : 0ULL;
    return len >= kHeaderSize + hdr.payload_len;
}

} // namespace proto

// ============================================================================
// Fragmentation, 2-Slot Reassembly & Payload Processing
// ============================================================================

void fragment_payload(uint32_t node_id,
                      uint32_t cycle_id,
                      const uint8_t* data,
                      uint32_t data_size,
                      uint16_t max_frag_payload,
                      std::vector<std::vector<uint8_t>>& out_packets);

class ReassemblyBuffer {
public:
    explicit ReassemblyBuffer(uint32_t max_payload_size,
                              uint16_t fragment_stride);

    void prepare_peer(uint32_t node_id);

    bool feed_fragment(const proto::PacketHeader& hdr,
                       const uint8_t* payload,
                       uint32_t current_cycle);

    inline bool feed_fast(uint32_t node_id,
                          uint32_t cycle_id,
                          uint16_t frag_index,
                          uint16_t payload_len,
                          const uint8_t* payload,
                          uint32_t current_cycle) noexcept {
        if (cycle_id < current_cycle || cycle_id > current_cycle + 1U) {
            return false;
        }
        const uint32_t offset = static_cast<uint32_t>(frag_index) * fragment_stride_;
        const uint32_t expected_len = std::min<uint32_t>(fragment_stride_, max_payload_size_ - offset);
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

        std::memcpy(slot.payload.data() + offset, payload, payload_len);
        ++slot.received_count;
        if (slot.received_count == max_fragment_count_) {
            slot.complete = true;
            return true;
        }
        return false;
    }

    inline bool is_complete(uint32_t node_id, uint32_t cycle_id) const noexcept {
        if (node_id == 0 || node_id >= kNodeSlots || !prepared_[node_id]) return false;
        const Slot& slot = slots_[node_id][cycle_id & 1U];
        return slot.cycle_id == cycle_id && slot.complete;
    }

    const uint8_t* data(uint32_t node_id, uint32_t cycle_id) const noexcept;
    uint32_t size(uint32_t node_id, uint32_t cycle_id) const noexcept;
    uint16_t max_fragment_count() const noexcept { return max_fragment_count_; }

private:
    struct Slot {
        uint32_t cycle_id = UINT32_MAX;
        uint32_t total_size = 0;
        uint64_t seen_mask = 0;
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

uint64_t process_received_data_stub(uint32_t node_id,
                                    uint32_t cycle_id,
                                    const uint8_t* data,
                                    uint32_t size) noexcept;

// ============================================================================
// Neighbor Discovery & Clock Phase Alignment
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

    NeighborDiscovery(uint32_t self_id,
                      uint32_t expected_nodes,
                      uint32_t timeout_ms,
                      EventCallback on_event = nullptr);

    void on_packet(uint32_t node_id, proto::NodeState state, Clock::time_point now);
    size_t check_timeouts(Clock::time_point now);

    size_t active_count() const noexcept;
    size_t ready_or_running_count() const noexcept;
    std::vector<uint32_t> active_node_ids() const;

    bool all_expected_discovered() const noexcept;
    bool all_expected_ready() const noexcept;
    bool all_expected_running() const noexcept;
    bool all_expected_synchronized() const noexcept;

private:
    uint32_t self_id_;
    uint32_t expected_nodes_;
    std::chrono::milliseconds timeout_;
    EventCallback on_event_;
    std::array<NeighborInfo, 256> neighbors_{};
};

class ClockSyncServo {
public:
    static constexpr size_t kWindowSize = 16;
    static constexpr int64_t kMaxStepNs = 3000;
    static constexpr int64_t kDeadbandNs = 300;
    static constexpr int64_t kOutlierRejectNs = 500000;

    void reset(int64_t one_way_delay_ns) noexcept {
        one_way_delay_ns_ = std::max<int64_t>(0, one_way_delay_ns);
        count_ = 0;
        pos_ = 0;
        samples_.fill(0);
    }

    int64_t observe_and_adjust(int64_t rx_minus_scheduled_ns,
                               int64_t coord_tx_lateness_ns) noexcept {
        const int64_t err_ns = rx_minus_scheduled_ns - coord_tx_lateness_ns - one_way_delay_ns_;
        if (err_ns > kOutlierRejectNs || err_ns < -kOutlierRejectNs) {
            return 0;
        }

        samples_[pos_] = err_ns;
        pos_ = (pos_ + 1) % kWindowSize;
        if (count_ < kWindowSize) ++count_;

        int64_t min_err = samples_[0];
        for (size_t i = 1; i < count_; ++i) {
            if (samples_[i] < min_err) min_err = samples_[i];
        }

        if (min_err >= -kDeadbandNs && min_err <= kDeadbandNs) {
            return 0;
        }

        const int64_t raw_step = min_err / 3;
        const int64_t adj = std::clamp<int64_t>(
            raw_step != 0 ? raw_step : (min_err > 0 ? 1 : -1),
            -kMaxStepNs, kMaxStepNs);

        for (size_t i = 0; i < count_; ++i) {
            samples_[i] -= adj;
        }
        return adj;
    }

    int64_t one_way_delay_ns() const noexcept { return one_way_delay_ns_; }

private:
    int64_t one_way_delay_ns_ = 0;
    size_t count_ = 0;
    size_t pos_ = 0;
    std::array<int64_t, kWindowSize> samples_{};
};
