#include "exchange_loop.hpp"

#include <algorithm>
#include <cerrno>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <random>

namespace {

inline int64_t now_ns() noexcept {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

inline void sleep_until_ns(int64_t target_ns, const std::atomic<bool>& running) noexcept {
    if (target_ns <= 0) return;
    timespec ts{};
    ts.tv_sec = static_cast<time_t>(target_ns / 1000000000LL);
    ts.tv_nsec = static_cast<long>(target_ns % 1000000000LL);
    while (::clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr) == EINTR) {
        if (!running.load(std::memory_order_relaxed)) break;
    }
}

} // namespace

ExchangeLoop::ExchangeLoop(const AppConfig& cfg)
    : cfg_(cfg),
      discovery_(cfg.node_id, cfg.expected_nodes, cfg.neighbor_timeout_ms),
      reassembler_(cfg.payload_size, cfg.max_fragment_payload),
      histogram_(cfg.num_cycles) {
    tx_payload_.resize(cfg_.payload_size, 0);
    std::mt19937 rng(static_cast<unsigned>(cfg_.node_id));
    for (auto& b : tx_payload_) {
        b = static_cast<uint8_t>(rng());
    }
    expected_chunks_ = reassembler_.max_fragment_count();
}

bool ExchangeLoop::init() {
    std::string err;
    if (!socket_.init(cfg_, err)) {
        std::cerr << "[Error] Raw socket init failed: " << err << "\n";
        return false;
    }

    std::cout << "[Node " << cfg_.node_id << "] Raw L2 socket ready on "
              << socket_.interface_name() << " (ethertype=0x"
              << std::hex << cfg_.ethertype << std::dec
              << ", dst=" << cfg_.dst_mac
              << ", rx_ring=" << (socket_.rx_ring_enabled() ? "TPACKET_V2" : "recvmmsg")
              << ")\n";

    if (cfg_.create_csv) {
        const std::string csv_path = cfg_.csv_path.empty()
            ? ("cycles_node_" + std::to_string(cfg_.node_id) + ".csv")
            : cfg_.csv_path;
        csv_writer_ = std::make_unique<AsyncCsvWriter>(csv_path, cfg_.cpu_affinity);
        std::cout << "[Node " << cfg_.node_id << "] CSV logging to " << csv_path << "\n";
    }

    socket_.prepare_tx_frames(cfg_.node_id, tx_payload_, cfg_.max_fragment_payload, tx_frames_);
    return true;
}

bool ExchangeLoop::run(std::atomic<bool>& running) {
    if (!run_barrier(running) || !running.load(std::memory_order_relaxed)) {
        if (csv_writer_) csv_writer_->finish();
        return false;
    }

    if (peer_ids_.size() != static_cast<size_t>(cfg_.expected_nodes - 1U)) {
        std::cerr << "[Error] Discovery barrier completed without all expected peers\n";
        if (csv_writer_) csv_writer_->finish();
        return false;
    }

    std::cout << "[Barrier] Active peers:";
    for (uint32_t id : peer_ids_) std::cout << ' ' << id;
    std::cout << " (coordinator=" << coordinator_id_ << ")\n";

    const bool ok = run_cycles(running);
    if (csv_writer_) csv_writer_->finish();
    send_heartbeat(proto::NodeState::DONE, cfg_.num_cycles);
    histogram_.print_report(cfg_.cycle_timeout_us);
    return ok;
}

void ExchangeLoop::send_heartbeat(proto::NodeState state,
                                  uint32_t cycle_id,
                                  uint64_t timestamp_ns,
                                  uint16_t frag_index,
                                  uint16_t frag_count,
                                  uint32_t total_size,
                                  uint8_t sync_sub_op) noexcept {
    uint8_t buffer[proto::kHeaderSize];
    proto::PacketHeader header{};
    header.type = static_cast<uint8_t>(proto::PacketType::HEARTBEAT);
    header.node_id = cfg_.node_id;
    header.cycle_id = cycle_id;
    header.frag_index = frag_index;
    header.frag_count = frag_count;
    header.total_size = total_size;
    header.payload_len = 0;
    header.flags = static_cast<uint16_t>(
        (static_cast<uint16_t>(sync_sub_op) << 8) | static_cast<uint16_t>(state));
    header.timestamp_ns = timestamp_ns;
    proto::encode_header(header, buffer);
    (void)socket_.send_packet(buffer, sizeof(buffer));
}

bool ExchangeLoop::prepare_peer_buffers() {
    if (!peer_ids_.empty()) return true;
    if (!discovery_.all_expected_discovered()) return false;

    peer_ids_ = discovery_.active_node_ids();
    std::sort(peer_ids_.begin(), peer_ids_.end());
    const size_t expected_peers = static_cast<size_t>(cfg_.expected_nodes - 1U);
    if (peer_ids_.size() < expected_peers) {
        peer_ids_.clear();
        return false;
    }

    peer_ids_.resize(expected_peers);
    expected_peer_mask_.fill(0);
    coordinator_id_ = cfg_.node_id;
    for (uint32_t id : peer_ids_) {
        expected_peer_mask_[id] = 1;
        reassembler_.prepare_peer(id);
        coordinator_id_ = std::min(coordinator_id_, id);
    }
    return true;
}

bool ExchangeLoop::run_barrier(std::atomic<bool>& running) {
    std::cout << "[Barrier] Waiting for " << cfg_.expected_nodes
              << " nodes (self + " << (cfg_.expected_nodes - 1U) << " peers)...\n";

    proto::NodeState local_state = proto::NodeState::DISCOVERING;
    auto last_heartbeat = SteadyClock::now() - std::chrono::milliseconds(cfg_.heartbeat_interval_ms);

    while (running.load(std::memory_order_relaxed)) {
        const auto now = SteadyClock::now();
        if (now - last_heartbeat >= std::chrono::milliseconds(cfg_.heartbeat_interval_ms)) {
            send_heartbeat(local_state, 0);
            last_heartbeat = now;
        }

        if (local_state == proto::NodeState::DISCOVERING &&
            discovery_.all_expected_discovered()) {
            if (!prepare_peer_buffers()) continue;

            local_state = proto::NodeState::READY;
            std::cout << "[Barrier] All expected nodes discovered; entering READY\n";
            send_heartbeat(local_state, 0);
            last_heartbeat = SteadyClock::now();
        }

        if (local_state == proto::NodeState::READY && discovery_.all_expected_ready()) {
            local_state = proto::NodeState::RUNNING;
            send_heartbeat(local_state, 0);
            last_heartbeat = SteadyClock::now();
            std::cout << "[Barrier] All nodes READY; entering RUNNING barrier\n";
        }

        if (local_state == proto::NodeState::RUNNING && discovery_.all_expected_running()) {
            std::cout << "[Barrier] Synchronized. Starting " << cfg_.num_cycles
                      << " cycles; cycle budget=" << cfg_.cycle_timeout_us << " us\n";
            return true;
        }

        (void)socket_.wait_readable(local_state != proto::NodeState::RUNNING ? 5 : 1);
        while (socket_.poll_rx(kRxBatchSize, [&](const uint8_t* pkt, size_t len) {
            proto::PacketHeader hdr{};
            if (!proto::decode_header(pkt, len, hdr)) return;
            if (hdr.node_id == 0 || hdr.node_id >= 256U || hdr.node_id == cfg_.node_id) return;

            if (hdr.type == static_cast<uint8_t>(proto::PacketType::HEARTBEAT)) {
                const auto state = static_cast<proto::NodeState>(hdr.flags & 0xFFU);
                discovery_.on_packet(hdr.node_id, state, SteadyClock::now());
                (void)prepare_peer_buffers();
            } else if (hdr.type == static_cast<uint8_t>(proto::PacketType::DATA_FRAG) &&
                       !peer_ids_.empty() && expected_peer_mask_[hdr.node_id] != 0) {
                (void)reassembler_.feed_fragment(hdr, pkt + proto::kHeaderSize, 0U);
            }
        }) > 0) {}

        discovery_.check_timeouts(SteadyClock::now());
    }
    return false;
}

size_t ExchangeLoop::count_complete_peers(uint32_t cycle_id) const noexcept {
    size_t count = 0;
    for (uint32_t node_id : peer_ids_) {
        if (reassembler_.is_complete(node_id, cycle_id)) ++count;
    }
    return count;
}

bool ExchangeLoop::synchronize_start(std::atomic<bool>& running) {
    constexpr int64_t kSyncTimeoutNs = 5000000000LL;
    constexpr int64_t kWarmupRetryNs = 1500000LL;
    constexpr int64_t kPingTimeoutNs = 1500000LL;
    constexpr int64_t kCommitRetryNs = 1000000LL;
    constexpr int64_t kLeadTimeNs    = 40000000LL;

    const bool is_coordinator = (cfg_.node_id == coordinator_id_);
    const int64_t sync_deadline_ns = now_ns() + kSyncTimeoutNs;

    tx_frames_.set_cycle_metadata(0U, 0ULL);
    int64_t next_warmup_tx_ns = 0;
    bool local_cycle0_complete = false;

    struct PeerPtpState {
        bool peer_ready = false;
        bool commit_acked = false;
        std::array<int64_t, kSyncSamples + 1> t1_ns{};
        std::array<int64_t, kSyncSamples + 1> path_rtt_ns{};
        std::array<bool, kSyncSamples + 1> valid{};
        uint16_t best_round = 1;
        int64_t best_one_way_ns = 0;
    };
    std::array<PeerPtpState, 256> ptp{};

    size_t active_peer_idx = 0;
    uint32_t active_round = 0;
    bool ping_in_flight = false;
    int64_t ping_deadline_ns = 0;
    bool measuring_done = false;
    bool commit_anchor_chosen = false;
    int64_t next_commit_tx_ns = 0;
    int64_t next_ready_tx_ns = 0;

    std::array<int64_t, kSyncSamples + 1> peer_t2_ns{};
    std::array<bool, kSyncSamples + 1> peer_t2_valid{};
    bool peer_committed = false;
    bool peer_go_received = false;

    std::cout << "[Sync] Warmup & 4-timestamp PTP alignment across "
              << peer_ids_.size() << " peer(s)...\n";

    while (running.load(std::memory_order_relaxed)) {
        const int64_t cur_ns = now_ns();
        if (cur_ns >= sync_deadline_ns) {
            std::cerr << "[Error] Startup synchronization timed out.\n";
            return false;
        }

        bool all_peers_ready = local_cycle0_complete;
        if (is_coordinator && all_peers_ready) {
            for (uint32_t pid : peer_ids_) {
                if (!ptp[pid].peer_ready) {
                    all_peers_ready = false;
                    break;
                }
            }
        }

        if ((!local_cycle0_complete || (is_coordinator && !all_peers_ready) ||
             (!is_coordinator && !peer_committed && active_round == 0)) &&
            cur_ns >= next_warmup_tx_ns) {
            (void)socket_.send_prepared(tx_frames_);
            next_warmup_tx_ns = cur_ns + kWarmupRetryNs;
        }

        while (socket_.poll_rx(kRxBatchSize, [&](const uint8_t* pkt, size_t len) {
            const int64_t rx_ns = now_ns();
            proto::PacketHeader hdr{};
            if (!proto::decode_header(pkt, len, hdr)) return;
            if (hdr.node_id == 0 || hdr.node_id >= 256U ||
                hdr.node_id == cfg_.node_id || expected_peer_mask_[hdr.node_id] == 0) {
                return;
            }

            if (hdr.type == static_cast<uint8_t>(proto::PacketType::DATA_FRAG)) {
                (void)reassembler_.feed_fragment(hdr, pkt + proto::kHeaderSize, 0U);
                return;
            }

            if (hdr.type != static_cast<uint8_t>(proto::PacketType::HEARTBEAT)) return;
            const auto state = static_cast<proto::NodeState>(hdr.flags & 0xFFU);
            const auto sub_op = static_cast<uint8_t>((hdr.flags >> 8) & 0xFFU);
            discovery_.on_packet(hdr.node_id, state, SteadyClock::now());

            if (state != proto::NodeState::SYNCED) return;

            if (is_coordinator) {
                ptp[hdr.node_id].peer_ready = true;
                if (sub_op == kSyncOpPong &&
                    ping_in_flight &&
                    active_peer_idx < peer_ids_.size() &&
                    hdr.node_id == peer_ids_[active_peer_idx] &&
                    hdr.cycle_id == active_round &&
                    active_round >= 1 && active_round <= kSyncSamples) {
                    const int64_t raw_rtt = rx_ns - ptp[hdr.node_id].t1_ns[active_round];
                    const int64_t residence = static_cast<int64_t>(hdr.timestamp_ns);
                    const int64_t path_rtt = std::max<int64_t>(0, raw_rtt - residence);
                    ptp[hdr.node_id].path_rtt_ns[active_round] = path_rtt;
                    ptp[hdr.node_id].valid[active_round] = true;
                    ping_in_flight = false;
                } else if (sub_op == kSyncOpCommitAck && commit_anchor_chosen) {
                    ptp[hdr.node_id].commit_acked = true;
                }
            } else if (hdr.node_id == coordinator_id_) {
                if (sub_op == kSyncOpPing && hdr.frag_index == cfg_.node_id &&
                    hdr.cycle_id >= 1 && hdr.cycle_id <= kSyncSamples) {
                    active_round = hdr.cycle_id;
                    peer_t2_ns[hdr.cycle_id] = rx_ns;
                    peer_t2_valid[hdr.cycle_id] = true;
                    const int64_t t3_ns = now_ns();
                    const uint64_t residence_ns = static_cast<uint64_t>(
                        std::max<int64_t>(0, t3_ns - rx_ns));
                    send_heartbeat(proto::NodeState::SYNCED, hdr.cycle_id,
                                   residence_ns, static_cast<uint16_t>(cfg_.node_id),
                                   1, 0, kSyncOpPong);
                } else if (sub_op == kSyncOpCommit && hdr.frag_index == cfg_.node_id) {
                    const uint16_t best_r = hdr.frag_count;
                    if (best_r >= 1 && best_r <= kSyncSamples && peer_t2_valid[best_r]) {
                        first_release_ns_ = peer_t2_ns[best_r] +
                                            static_cast<int64_t>(hdr.timestamp_ns);
                        clock_servo_.reset(static_cast<int64_t>(hdr.total_size));
                        peer_committed = true;
                        send_heartbeat(proto::NodeState::SYNCED, kSyncSamples + 1U,
                                       0, static_cast<uint16_t>(cfg_.node_id),
                                       best_r, 0, kSyncOpCommitAck);
                    }
                } else if (sub_op == kSyncOpGo && peer_committed) {
                    peer_go_received = true;
                }
            }
        }) > 0) {}

        if (!local_cycle0_complete && count_complete_peers(0U) == peer_ids_.size()) {
            local_cycle0_complete = true;
        }
        if (!local_cycle0_complete) {
            cpu_relax();
            continue;
        }

        if (!is_coordinator) {
            if (!peer_committed && active_round == 0 && now_ns() >= next_ready_tx_ns) {
                send_heartbeat(proto::NodeState::SYNCED, 1U, 0,
                               static_cast<uint16_t>(cfg_.node_id), 0, 0, kSyncOpReady);
                next_ready_tx_ns = now_ns() + kCommitRetryNs;
            }
            if (peer_committed &&
                (peer_go_received || now_ns() >= first_release_ns_ - 5000000LL)) {
                std::cout << "[Sync] Locked to coordinator " << coordinator_id_
                          << " (one-way path="
                          << (static_cast<double>(clock_servo_.one_way_delay_ns()) * 1e-3)
                          << " us).\n";
                return true;
            }
            cpu_relax();
            continue;
        }

        bool everyone_ready = true;
        for (uint32_t pid : peer_ids_) {
            if (!ptp[pid].peer_ready) {
                everyone_ready = false;
                break;
            }
        }
        if (!everyone_ready) {
            cpu_relax();
            continue;
        }

        if (!measuring_done) {
            const int64_t t_now = now_ns();
            if (ping_in_flight) {
                if (t_now < ping_deadline_ns) {
                    cpu_relax();
                    continue;
                }
                const uint32_t pid = peer_ids_[active_peer_idx];
                ptp[pid].t1_ns[active_round] = now_ns();
                send_heartbeat(proto::NodeState::SYNCED, active_round, 0,
                               static_cast<uint16_t>(pid), 0, 0, kSyncOpPing);
                ping_deadline_ns = ptp[pid].t1_ns[active_round] + kPingTimeoutNs;
                continue;
            }

            if (active_round < kSyncSamples) {
                ++active_round;
            } else {
                const uint32_t finished_pid = peer_ids_[active_peer_idx];
                int64_t best_rtt = INT64_MAX;
                uint16_t best_r = 0;
                for (uint16_t r = 1; r <= kSyncSamples; ++r) {
                    if (ptp[finished_pid].valid[r] &&
                        ptp[finished_pid].path_rtt_ns[r] < best_rtt) {
                        best_rtt = ptp[finished_pid].path_rtt_ns[r];
                        best_r = r;
                    }
                }
                if (best_r == 0) {
                    active_round = 1;
                } else {
                    ptp[finished_pid].best_round = best_r;
                    ptp[finished_pid].best_one_way_ns = best_rtt / 2;
                    ++active_peer_idx;
                    active_round = 1;
                    if (active_peer_idx >= peer_ids_.size()) {
                        measuring_done = true;
                    }
                }
            }

            if (!measuring_done) {
                const uint32_t pid = peer_ids_[active_peer_idx];
                ptp[pid].t1_ns[active_round] = now_ns();
                send_heartbeat(proto::NodeState::SYNCED, active_round, 0,
                               static_cast<uint16_t>(pid), 0, 0, kSyncOpPing);
                ping_in_flight = true;
                ping_deadline_ns = ptp[pid].t1_ns[active_round] + kPingTimeoutNs;
            }
            continue;
        }

        if (!commit_anchor_chosen) {
            first_release_ns_ = now_ns() + kLeadTimeNs;
            commit_anchor_chosen = true;
            next_commit_tx_ns = 0;
        }

        bool all_acked = true;
        for (uint32_t pid : peer_ids_) {
            if (!ptp[pid].commit_acked) {
                all_acked = false;
                break;
            }
        }

        if (all_acked) {
            for (int k = 0; k < 3; ++k) {
                send_heartbeat(proto::NodeState::SYNCED, kSyncSamples + 2U,
                               0, 0, 0, 0, kSyncOpGo);
            }
            std::cout << "[Sync] All peers PTP-aligned:";
            for (uint32_t pid : peer_ids_) {
                std::cout << " peer" << pid << "="
                          << std::fixed << std::setprecision(2)
                          << (static_cast<double>(ptp[pid].best_one_way_ns) * 1e-3)
                          << "us";
            }
            std::cout << "\n";
            return true;
        }

        if (now_ns() >= next_commit_tx_ns) {
            for (uint32_t pid : peer_ids_) {
                if (ptp[pid].commit_acked) continue;
                const uint16_t br = ptp[pid].best_round;
                const int64_t coord_at_peer_t2 =
                    ptp[pid].t1_ns[br] + ptp[pid].best_one_way_ns;
                const uint64_t delta_ns = static_cast<uint64_t>(
                    std::max<int64_t>(1000000LL, first_release_ns_ - coord_at_peer_t2));
                const uint32_t tau_u32 = static_cast<uint32_t>(
                    std::min<int64_t>(UINT32_MAX, ptp[pid].best_one_way_ns));
                send_heartbeat(proto::NodeState::SYNCED, kSyncSamples + 1U,
                               delta_ns, static_cast<uint16_t>(pid),
                               br, tau_u32, kSyncOpCommit);
            }
            next_commit_tx_ns = now_ns() + kCommitRetryNs;
        }

        cpu_relax();
    }
    return false;
}

bool ExchangeLoop::run_cycles(std::atomic<bool>& running) {
    if (!synchronize_start(running)) return false;

    {
        volatile uint8_t stack_touch[65536]{};
        stack_touch[0] = 1;
        stack_touch[sizeof(stack_touch) - 1] = 1;
        (void)stack_touch;
    }

    const size_t expected_peers = peer_ids_.size();
    const bool is_coordinator = (cfg_.node_id == coordinator_id_);
    const int64_t period_ns = static_cast<int64_t>(cfg_.cycle_period_us) * 1000LL;
    const int64_t spin_ns = (period_ns > 0)
        ? std::min<int64_t>(static_cast<int64_t>(cfg_.spin_window_us) * 1000LL, period_ns)
        : 0LL;
    const int64_t budget_ns = static_cast<int64_t>(cfg_.cycle_timeout_us) * 1000LL;
    const int64_t wait_window_ns = (cfg_.cycle_period_us > cfg_.cycle_timeout_us + 50U)
        ? static_cast<int64_t>(cfg_.cycle_period_us - 50U) * 1000LL
        : budget_ns;

    int64_t next_release_ns = first_release_ns_;
    int64_t incomplete_streak_ns = 0;

    for (uint32_t iteration = 0;
         iteration < cfg_.num_cycles && running.load(std::memory_order_relaxed);
         ++iteration) {
        const uint32_t sequence = iteration + 1U;
        const int64_t scheduled_release_ns = next_release_ns;

        if (period_ns > 0) {
            const int64_t cur = now_ns();
            if (cur < scheduled_release_ns) {
                const int64_t spin_start_ns = scheduled_release_ns - spin_ns;
                if (cur < spin_start_ns) {
                    sleep_until_ns(spin_start_ns, running);
                }
                while (now_ns() < scheduled_release_ns) {
                    cpu_relax();
                }
            }
        }

        const int64_t start_ns = now_ns();
        const uint64_t coord_lateness_ns =
            (is_coordinator && period_ns > 0 && start_ns > scheduled_release_ns)
            ? static_cast<uint64_t>(start_ns - scheduled_release_ns)
            : 0ULL;

        tx_frames_.set_cycle_metadata(sequence, coord_lateness_ns);
        const bool send_ok = socket_.send_prepared(tx_frames_);

        size_t complete_count = 0;
        for (uint32_t peer_id : peer_ids_) {
            if (reassembler_.is_complete(peer_id, sequence)) {
                ++complete_count;
            }
        }

        const int64_t budget_deadline_ns = start_ns + budget_ns;
        const int64_t wait_deadline_ns = start_ns + wait_window_ns;

        bool observed_coord_frag0 = false;
        int64_t coord_frag0_rx_ns = 0;
        int64_t coord_frag0_tx_lateness_ns = 0;

        while (complete_count < expected_peers &&
               now_ns() < wait_deadline_ns &&
               running.load(std::memory_order_relaxed)) {
            const size_t processed = socket_.poll_rx(
                kHotRxBatchSize, [&](const uint8_t* pkt, size_t pkt_len) noexcept {
                    proto::PacketHeader hdr;
                    if (!proto::decode_data_header_fast(pkt, pkt_len, hdr)) return;

                    const uint32_t node = hdr.node_id;
                    if (node >= 256U || expected_peer_mask_[node] == 0) return;
                    if (hdr.total_size != cfg_.payload_size ||
                        hdr.frag_count != expected_chunks_ ||
                        hdr.frag_index >= expected_chunks_) {
                        return;
                    }

                    if (!is_coordinator && !observed_coord_frag0 &&
                        node == coordinator_id_ &&
                        hdr.cycle_id == sequence &&
                        hdr.frag_index == 0) {
                        coord_frag0_rx_ns = now_ns();
                        coord_frag0_tx_lateness_ns = static_cast<int64_t>(hdr.timestamp_ns);
                        observed_coord_frag0 = true;
                    }

                    if (reassembler_.feed_fast(node, hdr.cycle_id, hdr.frag_index,
                                               hdr.payload_len, pkt + proto::kHeaderSize,
                                               sequence)) {
                        if (hdr.cycle_id == sequence) {
                            ++complete_count;
                        }
                    }
                });

            if (processed == 0) {
                cpu_relax();
            }
        }

        process_cycle_data(sequence);

        const int64_t cycle_end_ns = now_ns();
        const double total_time_us = static_cast<double>(cycle_end_ns - start_ns) * 1e-3;
        const bool timed_out = (!send_ok) ||
                               (complete_count < expected_peers) ||
                               (cycle_end_ns > budget_deadline_ns);

        histogram_.record(total_time_us, timed_out);
        if (csv_writer_) csv_writer_->add(sequence, total_time_us, timed_out);

        if (complete_count == expected_peers) {
            incomplete_streak_ns = 0;
        } else {
            incomplete_streak_ns += (period_ns > 0)
                ? period_ns
                : std::max<int64_t>(1, cycle_end_ns - start_ns);
            if (cfg_.stop_on_disconnect &&
                incomplete_streak_ns >= static_cast<int64_t>(cfg_.neighbor_timeout_ms) * 1000000LL) {
                std::cerr << "[WARN] Neighbor timeout (" << cfg_.neighbor_timeout_ms
                          << " ms) exceeded at cycle " << sequence << "; stopping.\n";
                return false;
            }
        }

        if (period_ns > 0) {
            int64_t servo_adj_ns = 0;
            if (!is_coordinator && observed_coord_frag0) {
                servo_adj_ns = clock_servo_.observe_and_adjust(
                    coord_frag0_rx_ns - scheduled_release_ns,
                    coord_frag0_tx_lateness_ns);
            }
            next_release_ns += period_ns + servo_adj_ns;
            const int64_t cur_ns = now_ns();
            if (next_release_ns < cur_ns) {
                const int64_t behind = cur_ns - next_release_ns;
                const int64_t skip = (behind / period_ns) + 1;
                next_release_ns += skip * period_ns;
            }
        }
    }

    return true;
}

void ExchangeLoop::process_cycle_data(uint32_t sequence) noexcept {
    uint64_t cycle_acc = 0;
    for (uint32_t peer_id : peer_ids_) {
        const uint32_t payload_size = reassembler_.size(peer_id, sequence);
        if (payload_size > 0) {
            const uint8_t* payload = reassembler_.data(peer_id, sequence);
            cycle_acc ^= process_received_data_stub(peer_id, sequence, payload, payload_size);
        }
    }
    processed_sink_ = cycle_acc;
}
