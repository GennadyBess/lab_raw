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
    // Генерирует тестовый буфер нагрузки узла и готовит объекты обнаружения, сборки и статистики.
    explicit ExchangeLoop(const AppConfig& cfg);

    // Инициализирует сокет и поток записи CSV до перевода главного потока в SCHED_FIFO.
    bool init();
    // Выполняет барьер обнаружения, эстафетный цикл обмена и выводит итоговую статистику.
    bool run(std::atomic<bool>& running);

private:
    using SteadyClock = std::chrono::steady_clock;

    static constexpr size_t kRxBatchSize = 64;
    static constexpr size_t kHotRxBatchSize = 16;

    // Отправляет широковещательный служебный кадр HEARTBEAT с текущим состоянием узла.
    void send_heartbeat(proto::NodeState state, uint32_t cycle_id) noexcept;
    // Отправляет подтверждение завершенного круга последнему узлу кольца.
    void send_cycle_ack(uint32_t cycle_id) noexcept;

    // Выделяет буферы сборки для соседей и строит упорядоченное эстафетное кольцо по node_id.
    bool prepare_peer_buffers();
    // Синхронизирует запуск всех ожидаемых узлов через барьер DISCOVERING -> READY -> RUNNING.
    bool run_barrier(std::atomic<bool>& running);
    // Возвращает число соседей, от которых полностью собрано сообщение за цикл cycle_id.
    size_t count_complete_peers(uint32_t cycle_id) const noexcept;
    // Возвращает число предшествующих узлов кольца, завершивших передачу в цикле cycle_id.
    size_t count_complete_predecessors(uint32_t cycle_id) const noexcept;
    // Проводит полный прогревочный круг эстафеты (cycle_id = 0) перед началом измерений.
    bool warmup_relay(std::atomic<bool>& running);
    // Прогревает стек и запускает рабочий цикл в роли инициатора либо ведомого узла кольца.
    bool run_cycles(std::atomic<bool>& running);
    // Выполняет эстафетные циклы на первом узле кольца (старт такта, отправка, прием всех, замер).
    bool run_initiator_cycles(std::atomic<bool>& running,
                              int64_t period_ns,
                              int64_t spin_ns,
                              int64_t budget_ns,
                              int64_t wait_window_ns);
    // Выполняет эстафетные циклы на ведомых узлах (прием и обработка предшественников -> отправка).
    bool run_follower_cycles(std::atomic<bool>& running,
                             int64_t period_ns,
                             int64_t budget_ns,
                             int64_t wait_window_ns);

    AppConfig cfg_;
    RawSocket socket_;
    NeighborDiscovery discovery_;
    ReassemblyBuffer reassembler_;
    Histogram histogram_;

    std::vector<uint8_t> tx_payload_;
    RawSocket::PreparedTxFrames tx_frames_;
    uint16_t expected_chunks_ = 0;

    std::vector<uint32_t> peer_ids_;
    std::vector<uint32_t> ordered_nodes_;
    std::array<uint8_t, 256> expected_peer_mask_{};
    std::array<int16_t, 256> peer_ring_idx_{};
    uint32_t initiator_id_ = 0;
    size_t my_ring_idx_ = 0;
    int64_t first_release_ns_ = 0;
    int64_t early_cycle1_rx_ns_ = 0;
    volatile uint64_t processed_sink_ = 0;

    std::unique_ptr<AsyncCsvWriter> csv_writer_;
};
