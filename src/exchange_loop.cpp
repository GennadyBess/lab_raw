#include "exchange_loop.hpp"

#include <algorithm>
#include <cerrno>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <random>

namespace {

// Считывает текущее монотонное время CLOCK_MONOTONIC в наносекундах (через vDSO).
inline int64_t now_ns() noexcept {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

// Усыпляет поток до абсолютной наносекундной отметки времени по CLOCK_MONOTONIC.
inline void sleep_until_ns(int64_t target_ns, const std::atomic<bool>& running) noexcept {
    if (target_ns <= 0) return;
    timespec ts{};
    ts.tv_sec = static_cast<time_t>(target_ns / 1000000000LL);
    ts.tv_nsec = static_cast<long>(target_ns % 1000000000LL);
    while (::clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr) == EINTR) {
        if (!running.load(std::memory_order_relaxed)) break;
    }
}

// Проверяет, является ли пакет маяком завершения HEARTBEAT(DONE) от инициатора кольца.
inline bool is_done_heartbeat_from(const uint8_t* pkt,
                                   size_t pkt_len,
                                   uint32_t expected_sender) noexcept {
    proto::PacketHeader hdr{};
    if (!proto::decode_header(pkt, pkt_len, hdr)) return false;
    if (hdr.type != static_cast<uint8_t>(proto::PacketType::HEARTBEAT)) return false;
    const auto state = static_cast<proto::NodeState>(hdr.flags & 0xFFU);
    return hdr.node_id == expected_sender && state == proto::NodeState::DONE;
}

// Проверяет короткое подтверждение завершенного цикла от инициатора кольца.
inline bool is_cycle_ack_from(const uint8_t* pkt,
                              size_t pkt_len,
                              uint32_t expected_sender,
                              uint32_t expected_cycle) noexcept {
    proto::PacketHeader hdr{};
    return proto::decode_header(pkt, pkt_len, hdr) &&
           hdr.type == static_cast<uint8_t>(proto::PacketType::CYCLE_ACK) &&
           hdr.node_id == expected_sender && hdr.cycle_id == expected_cycle;
}

} // namespace

// Инициализирует подсистемы обмена и заполняет передаваемый блок детерминированными данными.
ExchangeLoop::ExchangeLoop(const AppConfig& cfg)
    : cfg_(cfg),
      discovery_(cfg.node_id, cfg.expected_nodes, cfg.neighbor_timeout_ms),
      reassembler_(cfg.payload_size, cfg.max_fragment_payload),
      histogram_(cfg.num_cycles) {
    peer_ring_idx_.fill(-1);
    tx_payload_.resize(cfg_.payload_size, 0);
    std::mt19937 rng(static_cast<unsigned>(cfg_.node_id));
    for (auto& b : tx_payload_) {
        b = static_cast<uint8_t>(rng());
    }
    expected_chunks_ = reassembler_.max_fragment_count();
}

// Открывает RAW-сокет, запускает поток CSV-логгера и предсобирает исходящие Ethernet-кадры.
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
              << ", chunks=" << expected_chunks_ << "x" << cfg_.max_fragment_payload << "B)\n";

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

// Проводит узел через барьер старта, запускает эстафетный обмен и печатает итоговый отчет.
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

    std::cout << "[Barrier] Relay ring:";
    for (uint32_t id : ordered_nodes_) {
        std::cout << ' ' << id << " ->";
    }
    std::cout << ' ' << initiator_id_
              << " (self=" << cfg_.node_id
              << ", pos=" << (my_ring_idx_ + 1U) << "/" << ordered_nodes_.size() << ")\n";

    const bool ok = run_cycles(running);
    for (int k = 0; k < 3; ++k) {
        send_heartbeat(proto::NodeState::DONE, cfg_.num_cycles);
    }
    if (csv_writer_) csv_writer_->finish();
    if (my_ring_idx_ == 0) {
        histogram_.print_report(cfg_.cycle_timeout_us);
    } else {
        std::cout << "\n[Timing] Full end-to-end cycle time is measured only by initiator node "
                  << initiator_id_ << ". This node records relay/recovery state, not a second global timer.\n";
    }

    const uint32_t rx_drops = socket_.read_rx_drop_count();
    std::cout << "\n---------------- Link I/O Diagnostics ----------------\n"
              << "  AF_PACKET RX drops : " << rx_drops << "\n"
              << "  TX transient retries : " << socket_.tx_retry_count() << "\n"
              << "  TX send errors : " << socket_.tx_error_count() << "\n"
              << "-------------------------------------------------------\n";
    if (rx_drops > 0) {
        std::cerr << "[WARN] The kernel dropped " << rx_drops
                  << " packets on this AF_PACKET socket; increase receive capacity or inspect NIC load.\n";
    }
    if (socket_.tx_error_count() > 0) {
        std::cerr << "[WARN] Some Ethernet frame batches could not be fully queued for transmission.\n";
    }
    return ok;
}

// Формирует и отправляет служебный кадр HEARTBEAT с указанным состоянием узла.
void ExchangeLoop::send_heartbeat(proto::NodeState state, uint32_t cycle_id) noexcept {
    uint8_t buffer[proto::kHeaderSize];
    proto::PacketHeader header{};
    header.type = static_cast<uint8_t>(proto::PacketType::HEARTBEAT);
    header.node_id = cfg_.node_id;
    header.cycle_id = cycle_id;
    header.payload_len = 0;
    header.flags = static_cast<uint16_t>(state);
    proto::encode_header(header, buffer);
    (void)socket_.send_packet(buffer, sizeof(buffer));
}

// Подтверждает последнему узлу, что инициатор получил все сообщения текущего круга.
void ExchangeLoop::send_cycle_ack(uint32_t cycle_id) noexcept {
    uint8_t buffer[proto::kHeaderSize];
    proto::PacketHeader header{};
    header.type = static_cast<uint8_t>(proto::PacketType::CYCLE_ACK);
    header.node_id = cfg_.node_id;
    header.cycle_id = cycle_id;
    header.payload_len = 0;
    proto::encode_header(header, buffer);

    // Несколько маленьких копий делают сам ACK устойчивым к единичной потере кадра.
    for (int attempt = 0; attempt < 3; ++attempt) {
        (void)socket_.send_packet(buffer, sizeof(buffer));
    }
}

// Подготавливает слоты сборки соседей и вычисляет порядок узлов в эстафетном кольце.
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
    for (uint32_t id : peer_ids_) {
        expected_peer_mask_[id] = 1;
        reassembler_.prepare_peer(id);
    }

    ordered_nodes_ = peer_ids_;
    ordered_nodes_.push_back(cfg_.node_id);
    std::sort(ordered_nodes_.begin(), ordered_nodes_.end());

    peer_ring_idx_.fill(-1);
    for (size_t idx = 0; idx < ordered_nodes_.size(); ++idx) {
        const uint32_t id = ordered_nodes_[idx];
        peer_ring_idx_[id] = static_cast<int16_t>(idx);
        if (id == cfg_.node_id) {
            my_ring_idx_ = idx;
        }
    }
    initiator_id_ = ordered_nodes_.front();
    return true;
}

// Ожидает обнаружения и готовности всех участников кластера перед началом обмена.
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
                      << " sequential relay cycles; budget=" << cfg_.cycle_timeout_us << " us\n";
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

// Считает количество соседей с полностью собранным сообщением за указанный цикл.
size_t ExchangeLoop::count_complete_peers(uint32_t cycle_id) const noexcept {
    size_t count = 0;
    for (uint32_t node_id : peer_ids_) {
        if (reassembler_.is_complete(node_id, cycle_id)) ++count;
    }
    return count;
}

// Считает количество предшественников по кольцу, чьи данные за цикл уже собраны и обработаны.
size_t ExchangeLoop::count_complete_predecessors(uint32_t cycle_id) const noexcept {
    size_t count = 0;
    for (size_t idx = 0; idx < my_ring_idx_; ++idx) {
        if (reassembler_.is_complete(ordered_nodes_[idx], cycle_id)) {
            ++count;
        }
    }
    return count;
}

// Выполняет пробный эстафетный круг (cycle_id = 0) для прогрева кэшей, кольца и коммутатора.
bool ExchangeLoop::warmup_relay(std::atomic<bool>& running) {
    constexpr int64_t kWarmupTimeoutNs = 5000000000LL;
    constexpr int64_t kInitiatorRetryNs = 2000000LL;
    constexpr int64_t kFollowerRetryCooldownNs = 800000LL;
    constexpr int64_t kPostWarmupSettleNs = 1000000LL;

    const bool is_initiator = (my_ring_idx_ == 0);
    const int64_t deadline_ns = now_ns() + kWarmupTimeoutNs;

    tx_frames_.set_cycle_metadata(0U, 0ULL);
    int64_t next_initiator_tx_ns = 0;
    int64_t last_follower_tx_ns = 0;
    bool follower_sent_once = false;
    bool saw_initiator_retry = false;
    early_cycle1_rx_ns_ = 0;

    while (running.load(std::memory_order_relaxed)) {
        const int64_t cur_ns = now_ns();
        if (cur_ns >= deadline_ns) {
            std::cerr << "[Error] Relay warmup (cycle 0) timed out.\n";
            return false;
        }

        if (is_initiator && cur_ns >= next_initiator_tx_ns) {
            (void)socket_.send_prepared(tx_frames_);
            next_initiator_tx_ns = cur_ns + kInitiatorRetryNs;
        }

        while (socket_.poll_rx(kRxBatchSize, [&](const uint8_t* pkt, size_t len) noexcept {
            proto::PacketHeader hdr{};
            if (!proto::decode_data_header_fast(pkt, len, hdr)) return;
            const uint32_t node = hdr.node_id;
            if (node == 0 || node >= 256U || expected_peer_mask_[node] == 0) return;
            if (hdr.total_size != cfg_.payload_size ||
                hdr.frag_count != expected_chunks_ ||
                hdr.frag_index >= expected_chunks_) {
                return;
            }

            if (hdr.cycle_id == 0U) {
                if (!is_initiator && node == initiator_id_ && hdr.frag_index == 0U && follower_sent_once) {
                    saw_initiator_retry = true;
                }
                (void)reassembler_.feed_fast(node, 0U, hdr.frag_index,
                                             hdr.payload_len, pkt + proto::kHeaderSize, 0U);
            } else if (!is_initiator && hdr.cycle_id == 1U) {
                if (early_cycle1_rx_ns_ == 0) {
                    early_cycle1_rx_ns_ = now_ns();
                }
                (void)reassembler_.feed_fast(node, 1U, hdr.frag_index,
                                             hdr.payload_len, pkt + proto::kHeaderSize, 0U);
            }
        }) > 0) {}

        if (!is_initiator) {
            if (early_cycle1_rx_ns_ != 0) {
                tx_frames_.set_cycle_metadata(1U, 0ULL);
                return true;
            }

            if (count_complete_predecessors(0U) == my_ring_idx_) {
                const int64_t t_tx = now_ns();
                if (!follower_sent_once ||
                    (saw_initiator_retry &&
                     count_complete_peers(0U) < peer_ids_.size() &&
                     t_tx - last_follower_tx_ns >= kFollowerRetryCooldownNs)) {
                    (void)socket_.send_prepared(tx_frames_);
                    follower_sent_once = true;
                    saw_initiator_retry = false;
                    last_follower_tx_ns = t_tx;
                }
            }

            if (follower_sent_once && count_complete_peers(0U) == peer_ids_.size()) {
                tx_frames_.set_cycle_metadata(1U, 0ULL);
                return true;
            }
        } else {
            if (count_complete_peers(0U) == peer_ids_.size()) {
                const int64_t settle_until = now_ns() + kPostWarmupSettleNs;
                while (now_ns() < settle_until && running.load(std::memory_order_relaxed)) {
                    (void)socket_.poll_rx(kRxBatchSize, [](const uint8_t*, size_t) noexcept {});
                    cpu_relax();
                }
                first_release_ns_ = now_ns() + 200000LL;
                return true;
            }
        }

        cpu_relax();
    }
    return false;
}

// Прогревает страницы стека, запускает прогрев кольца и передает управление циклу обмена.
bool ExchangeLoop::run_cycles(std::atomic<bool>& running) {
    {
        volatile uint8_t stack_touch[65536]{};
        stack_touch[0] = 1;
        stack_touch[sizeof(stack_touch) - 1] = 1;
        (void)stack_touch;
    }

    if (!warmup_relay(running)) return false;

    const int64_t period_ns = static_cast<int64_t>(cfg_.cycle_period_us) * 1000LL;
    const int64_t spin_ns = (period_ns > 0)
        ? std::min<int64_t>(static_cast<int64_t>(cfg_.spin_window_us) * 1000LL, period_ns)
        : 0LL;
    const int64_t budget_ns = static_cast<int64_t>(cfg_.cycle_timeout_us) * 1000LL;
    // cycle_timeout_us — жесткая граница активного замера и ожидания ответа.
    // Раньше использовалось почти полное окно периода (например, 950 мкс при бюджете 200 мкс),
    // из-за чего цикл продолжал ждать пакеты значительно дольше заданного лимита.
    const int64_t wait_window_ns = budget_ns;

    if (my_ring_idx_ == 0) {
        return run_initiator_cycles(running, period_ns, spin_ns, budget_ns, wait_window_ns);
    }
    return run_follower_cycles(running, period_ns, budget_ns, wait_window_ns);
}

// Ведет эстафету на первом узле: старт такта -> отправка -> прием и обработка всех -> конец цикла.
bool ExchangeLoop::run_initiator_cycles(std::atomic<bool>& running,
                                        int64_t period_ns,
                                        int64_t spin_ns,
                                        int64_t budget_ns,
                                        int64_t wait_window_ns) {
    const size_t expected_peers = peer_ids_.size();
    const int64_t disconnect_limit_ns =
        static_cast<int64_t>(cfg_.neighbor_timeout_ms) * 1000000LL;

    int64_t next_release_ns = first_release_ns_;
    int64_t incomplete_streak_ns = 0;

    for (uint32_t sequence = 1U;
         sequence <= cfg_.num_cycles && running.load(std::memory_order_relaxed);
         ++sequence) {
        tx_frames_.set_cycle_metadata(sequence, 0ULL);

        if (period_ns > 0) {
            const int64_t cur = now_ns();
            if (cur < next_release_ns) {
                const int64_t spin_start_ns = next_release_ns - spin_ns;
                if (cur < spin_start_ns) {
                    sleep_until_ns(spin_start_ns, running);
                }
                while (now_ns() < next_release_ns) {
                    cpu_relax();
                }
            }
        }

        const int64_t start_ns = now_ns();
        bool send_ok = socket_.send_prepared(tx_frames_);
        // Полный кадр последнего узла подтверждает, что все участники кольца
        // получили сообщения всех предыдущих узлов, включая сообщение инициатора.
        const uint32_t successor_id = ordered_nodes_.back();
        const int64_t retry_interval_ns = std::max<int64_t>(1000LL, budget_ns / 3LL);
        int64_t next_retry_ns = start_ns + retry_interval_ns;
        uint32_t retry_count = 0;

        size_t complete_count = 0;
        uint64_t cycle_acc = 0;
        for (uint32_t pid : peer_ids_) {
            if (reassembler_.is_complete(pid, sequence)) {
                ++complete_count;
                cycle_acc ^= reassembler_.digest(pid, sequence);
            }
        }

        const int64_t budget_deadline_ns = start_ns + budget_ns;
        const int64_t wait_deadline_ns = start_ns + wait_window_ns;

        while (complete_count < expected_peers) {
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

                    if (reassembler_.feed_fast(node, hdr.cycle_id, hdr.frag_index,
                                               hdr.payload_len, pkt + proto::kHeaderSize,
                                               sequence)) {
                        if (hdr.cycle_id == sequence) {
                            ++complete_count;
                            cycle_acc ^= reassembler_.digest(node, sequence);
                        }
                    }
                });

            if (complete_count >= expected_peers) break;

            const int64_t after_poll_ns = now_ns();
            // Полный кадр последнего узла кольца подтверждает прохождение всех предыдущих
            // передач по эстафете. Пока этого подтверждения нет, повторяем свой набор кадров
            // ограниченное число раз в пределах бюджета цикла.
            if (!reassembler_.is_complete(successor_id, sequence) &&
                retry_count < 2U && after_poll_ns >= next_retry_ns &&
                after_poll_ns < wait_deadline_ns) {
                send_ok = socket_.send_prepared(tx_frames_) || send_ok;
                ++retry_count;
                next_retry_ns = after_poll_ns + retry_interval_ns;
            }

            if (processed == 0) cpu_relax();
            // Проверяем deadline после каждого опроса, а не раз в 64 пустых итерации:
            // иначе 200-мкс бюджет мог незаметно превышаться на хвосте активного ожидания.
            if (!running.load(std::memory_order_relaxed) ||
                after_poll_ns >= wait_deadline_ns) {
                break;
            }
        }

        processed_sink_ = cycle_acc;

        const int64_t cycle_end_ns = now_ns();
        const double total_time_us = static_cast<double>(cycle_end_ns - start_ns) * 1e-3;
        const bool timed_out = (!send_ok) ||
                               (complete_count < expected_peers) ||
                               (cycle_end_ns > budget_deadline_ns);

        histogram_.record(total_time_us, timed_out);
        if (csv_writer_) csv_writer_->add(sequence, total_time_us, timed_out);

        // ACK отправляется уже после фиксации cycle_end_ns, поэтому не входит в замер.
        if (complete_count == expected_peers) {
            send_cycle_ack(sequence);
        }

        if (complete_count == expected_peers) {
            incomplete_streak_ns = 0;
        } else {
            incomplete_streak_ns += (period_ns > 0)
                ? period_ns
                : std::max<int64_t>(1, cycle_end_ns - start_ns);
            if (cfg_.stop_on_disconnect && incomplete_streak_ns >= disconnect_limit_ns) {
                std::cerr << "[WARN] Neighbor timeout (" << cfg_.neighbor_timeout_ms
                          << " ms) exceeded at cycle " << sequence << "; stopping.\n";
                return false;
            }
        }

        if (period_ns > 0) {
            next_release_ns += period_ns;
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

// Ведет эстафету на ведомом узле: горячий опрос -> прием и обработка предшественников -> отправка.
bool ExchangeLoop::run_follower_cycles(std::atomic<bool>& running,
                                       int64_t period_ns,
                                       int64_t budget_ns,
                                       int64_t wait_window_ns) {
    const size_t expected_peers = peer_ids_.size();
    const bool is_last_node = (my_ring_idx_ + 1U == ordered_nodes_.size());
    // Для любого ведомого (кроме последнего) кадр последнего участника —
    // групповое подтверждение приема всех предыдущих сообщений.
    const uint32_t successor_id = is_last_node
        ? initiator_id_
        : ordered_nodes_.back();
    const int64_t retry_interval_ns = std::max<int64_t>(1000LL, budget_ns / 3LL);
    const int64_t disconnect_limit_ns =
        static_cast<int64_t>(cfg_.neighbor_timeout_ms) * 1000000LL;
    const int64_t idle_step_ns = std::max<int64_t>(period_ns > 0 ? period_ns * 2 : 2000000LL, 2000000LL);

    int64_t early_next_rx_ns = early_cycle1_rx_ns_;
    int64_t incomplete_streak_ns = 0;
    bool peer_done = false;

    std::vector<uint8_t> catchup_payload(cfg_.max_fragment_payload, 0);
    proto::PacketHeader catchup_hdr{};
    bool has_catchup_pkt = false;

    uint32_t sequence = 1U;
    while (sequence <= cfg_.num_cycles &&
           !peer_done &&
           running.load(std::memory_order_relaxed)) {
        tx_frames_.set_cycle_metadata(sequence, 0ULL);

        int64_t start_ns = early_next_rx_ns;
        early_next_rx_ns = 0;

        size_t complete_count = 0;
        size_t predecessors_complete = 0;
        uint64_t cycle_acc = 0;

        if (has_catchup_pkt) {
            has_catchup_pkt = false;
            if (start_ns == 0) start_ns = now_ns();
            (void)reassembler_.feed_fast(
                catchup_hdr.node_id, catchup_hdr.cycle_id,
                catchup_hdr.frag_index, catchup_hdr.payload_len,
                catchup_payload.data(), sequence);
        }

        for (uint32_t pid : peer_ids_) {
            if (reassembler_.is_complete(pid, sequence)) {
                ++complete_count;
                cycle_acc ^= reassembler_.digest(pid, sequence);
                if (static_cast<size_t>(peer_ring_idx_[pid]) < my_ring_idx_) {
                    ++predecessors_complete;
                }
                if (start_ns == 0) start_ns = now_ns();
            } else if (start_ns == 0 && reassembler_.has_any_fragment(pid, sequence)) {
                start_ns = now_ns();
            }
        }

        bool local_tx_done = false;
        bool send_ok = true;
        bool ack_received = false;
        uint32_t retry_count = 0;
        int64_t next_retry_ns = 0;
        if (predecessors_complete == my_ring_idx_) {
            processed_sink_ = cycle_acc;
            send_ok = socket_.send_prepared(tx_frames_);
            local_tx_done = true;
            next_retry_ns = now_ns() + retry_interval_ns;
        }

        int64_t active_deadline_ns = (start_ns > 0) ? (start_ns + wait_window_ns) : 0;
        int64_t idle_deadline_ns = now_ns() + idle_step_ns;
        uint32_t jump_to_cycle = 0;

        while ((!local_tx_done || complete_count < expected_peers ||
                (is_last_node && !ack_received)) &&
               !peer_done &&
               jump_to_cycle == 0) {
            const size_t processed = socket_.poll_rx(
                kHotRxBatchSize, [&](const uint8_t* pkt, size_t pkt_len) noexcept {
                    if (jump_to_cycle != 0 || peer_done) return;

                    proto::PacketHeader hdr;
                    if (!proto::decode_data_header_fast(pkt, pkt_len, hdr)) {
                        if (is_last_node &&
                            is_cycle_ack_from(pkt, pkt_len, initiator_id_, sequence)) {
                            ack_received = true;
                            return;
                        }
                        if (is_done_heartbeat_from(pkt, pkt_len, initiator_id_)) {
                            peer_done = true;
                        }
                        return;
                    }

                    const uint32_t node = hdr.node_id;
                    if (node >= 256U || expected_peer_mask_[node] == 0) return;
                    if (hdr.total_size != cfg_.payload_size ||
                        hdr.frag_count != expected_chunks_ ||
                        hdr.frag_index >= expected_chunks_) {
                        return;
                    }

                    if (hdr.cycle_id == sequence) {
                        if (start_ns == 0) {
                            start_ns = now_ns();
                            active_deadline_ns = start_ns + wait_window_ns;
                        }
                        if (reassembler_.feed_fast(node, sequence, hdr.frag_index,
                                                   hdr.payload_len, pkt + proto::kHeaderSize,
                                                   sequence)) {
                            ++complete_count;
                            cycle_acc ^= reassembler_.digest(node, sequence);
                            if (static_cast<size_t>(peer_ring_idx_[node]) < my_ring_idx_) {
                                ++predecessors_complete;
                            }
                        }
                        return;
                    }

                    if (hdr.cycle_id == sequence + 1U && local_tx_done) {
                        if (early_next_rx_ns == 0) {
                            early_next_rx_ns = now_ns();
                        }
                        (void)reassembler_.feed_fast(node, hdr.cycle_id, hdr.frag_index,
                                                     hdr.payload_len, pkt + proto::kHeaderSize,
                                                     sequence);
                        return;
                    }

                    if (hdr.cycle_id > sequence && hdr.payload_len <= catchup_payload.size()) {
                        jump_to_cycle = hdr.cycle_id;
                        catchup_hdr = hdr;
                        std::memcpy(catchup_payload.data(), pkt + proto::kHeaderSize, hdr.payload_len);
                        has_catchup_pkt = true;
                    }
                });

            if (!local_tx_done && predecessors_complete == my_ring_idx_) {
                processed_sink_ = cycle_acc;
                send_ok = socket_.send_prepared(tx_frames_);
                local_tx_done = true;
                next_retry_ns = now_ns() + retry_interval_ns;
            }

            const int64_t after_poll_ns = now_ns();
            const bool successor_acknowledged = is_last_node
                ? ack_received
                : reassembler_.is_complete(successor_id, sequence);
            if (local_tx_done && !successor_acknowledged &&
                retry_count < 2U && next_retry_ns > 0 &&
                after_poll_ns >= next_retry_ns &&
                (active_deadline_ns == 0 || after_poll_ns < active_deadline_ns)) {
                send_ok = socket_.send_prepared(tx_frames_) || send_ok;
                ++retry_count;
                next_retry_ns = after_poll_ns + retry_interval_ns;
            }

            if (local_tx_done && complete_count >= expected_peers &&
                (!is_last_node || ack_received)) {
                break;
            }
            if (peer_done || jump_to_cycle != 0) {
                break;
            }

            if (processed == 0) {
                cpu_relax();
                if (!running.load(std::memory_order_relaxed)) break;

                // after_poll_ns уже получен в этом проходе. Проверяем активный deadline
                // сразу, чтобы не добавлять до 63 пустых spin-итераций к 200 мкс.
                if (start_ns > 0) {
                    if (after_poll_ns >= active_deadline_ns) break;
                } else if (after_poll_ns >= idle_deadline_ns) {
                    incomplete_streak_ns += idle_step_ns;
                    if (cfg_.stop_on_disconnect &&
                        incomplete_streak_ns >= disconnect_limit_ns) {
                        std::cerr << "[WARN] Neighbor timeout (" << cfg_.neighbor_timeout_ms
                                  << " ms) exceeded waiting for cycle " << sequence
                                  << "; stopping.\n";
                        return false;
                    }
                    idle_deadline_ns = after_poll_ns + idle_step_ns;
                }
            } else if (start_ns > 0 && after_poll_ns >= active_deadline_ns) {
                break;
            }
        }

        if (peer_done && start_ns == 0) {
            break;
        }

        if (jump_to_cycle > sequence) {
            const int64_t t_abort = now_ns();
            const uint32_t missed_end = std::min<uint32_t>(jump_to_cycle - 1U, cfg_.num_cycles);
            // Ведомый узел фиксирует пропуск для контроля устойчивости, но не пишет
            // локальное время в CSV сквозных замеров: его старт не совпадает со стартом инициатора.
            for (uint32_t missed = sequence; missed <= missed_end; ++missed) {
                incomplete_streak_ns += (period_ns > 0) ? period_ns : wait_window_ns;
            }
            if (cfg_.stop_on_disconnect && incomplete_streak_ns >= disconnect_limit_ns) {
                std::cerr << "[WARN] Neighbor timeout (" << cfg_.neighbor_timeout_ms
                          << " ms) exceeded before cycle " << jump_to_cycle << "; stopping.\n";
                return false;
            }
            early_next_rx_ns = t_abort;
            sequence = jump_to_cycle;
            continue;
        }

        if (start_ns == 0 && !running.load(std::memory_order_relaxed)) {
            break;
        }

        processed_sink_ = cycle_acc;
        const int64_t cycle_end_ns = now_ns();
        const bool timed_out = (!local_tx_done) ||
                               (!send_ok) ||
                               (complete_count < expected_peers) ||
                               (is_last_node && !ack_received) ||
                               (start_ns == 0) ||
                               ((cycle_end_ns - start_ns) > budget_ns);

        // Полную длительность круга измеряет только инициатор. Локальный интервал ведомого
        // начинается позже (при первом принятом кадре) и не должен смешиваться с end-to-end.

        if (!timed_out) {
            incomplete_streak_ns = 0;
        } else {
            incomplete_streak_ns += (period_ns > 0)
                ? period_ns
                : std::max<int64_t>(1, cycle_end_ns - start_ns);
            if (cfg_.stop_on_disconnect && incomplete_streak_ns >= disconnect_limit_ns) {
                std::cerr << "[WARN] Neighbor timeout (" << cfg_.neighbor_timeout_ms
                          << " ms) exceeded at cycle " << sequence << "; stopping.\n";
                return false;
            }
        }

        ++sequence;
    }

    return true;
}
