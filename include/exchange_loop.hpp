#pragma once

#include "config.hpp"
#include "protocol.hpp"
#include "raw_socket.hpp"
#include "telemetry.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <vector>

class ExchangeLoop {
public:
    explicit ExchangeLoop(const AppConfig& cfg);

    // Initializes socket and background CSV thread BEFORE main thread applies SCHED_FIFO/affinity.
    bool init();
    bool run(std::atomic<bool>& running);

private:
    using SteadyClock = std::chrono::steady_clock;

    static constexpr size_t kRxBatchSize = 64;
    static constexpr size_t kHotRxBatchSize = 32;
    static constexpr uint32_t kSyncSamples = 8;

    enum SyncOp : uint8_t {
        kSyncOpReady     = 0,
        kSyncOpPing      = 1,
        kSyncOpPong      = 2,
        kSyncOpCommit    = 3,
        kSyncOpCommitAck = 4,
        kSyncOpGo        = 5
    };

    void send_heartbeat(proto::NodeState state,
                        uint32_t cycle_id,
                        uint64_t timestamp_ns = 0,
                        uint16_t frag_index = 0,
                        uint16_t frag_count = 0,
                        uint32_t total_size = 0,
                        uint8_t sync_sub_op = 0) noexcept;

    bool prepare_peer_buffers();
    bool run_barrier(std::atomic<bool>& running);
    size_t count_complete_peers(uint32_t cycle_id) const noexcept;
    bool synchronize_start(std::atomic<bool>& running);
    bool run_cycles(std::atomic<bool>& running);
    void process_cycle_data(uint32_t sequence) noexcept;

    AppConfig cfg_;
    RawSocket socket_;
    NeighborDiscovery discovery_;
    ReassemblyBuffer reassembler_;
    ClockSyncServo clock_servo_;
    Histogram histogram_;

    std::vector<uint8_t> tx_payload_;
    RawSocket::PreparedTxFrames tx_frames_;
    uint16_t expected_chunks_ = 0;

    std::vector<uint32_t> peer_ids_;
    std::array<uint8_t, 256> expected_peer_mask_{};
    uint32_t coordinator_id_ = 0;
    int64_t first_release_ns_ = 0;
    volatile uint64_t processed_sink_ = 0;

    std::unique_ptr<AsyncCsvWriter> csv_writer_;
};
