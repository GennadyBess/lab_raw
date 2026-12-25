#pragma once

#include "config.hpp"
#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <linux/if_packet.h>
#include <string>
#include <sys/socket.h>
#include <utility>
#include <vector>

// Выполняет процессорную паузу (PAUSE/YIELD) внутри циклов активного ожидания.
inline void cpu_relax() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    asm volatile("yield" ::: "memory");
#endif
}

class RawSocket {
public:
    static constexpr size_t kEthHeaderSize = 14;
    static constexpr size_t kMinEthFrameSize = 60;
    static constexpr unsigned int kMaxMmsgBatch = 64;

    struct PreparedTxFrames {
        std::vector<uint8_t> slab;
        size_t stride = 0;
        size_t count = 0;
        std::vector<size_t> lengths;
        std::vector<mmsghdr> msgs;
        std::vector<iovec> iovs;

        // Возвращает указатель на начало i-го предсобранного Ethernet-кадра в буфере.
        uint8_t* frame_ptr(size_t i) noexcept { return slab.data() + i * stride; }
        // Возвращает константный указатель на начало i-го предсобранного Ethernet-кадра.
        const uint8_t* frame_ptr(size_t i) const noexcept { return slab.data() + i * stride; }

        // Обновляет номер цикла и временную метку прямо в заголовках готовых кадров.
        inline void set_cycle_metadata(uint32_t cycle_id, uint64_t frag0_timestamp_ns) noexcept {
            const uint32_t be_cycle = proto::bswap32(cycle_id);
            for (size_t i = 0; i < count; ++i) {
                std::memcpy(frame_ptr(i) + kEthHeaderSize + 8, &be_cycle, sizeof(be_cycle));
            }
            if (count > 0) {
                const uint64_t be_ts = proto::bswap64(frag0_timestamp_ns);
                std::memcpy(frame_ptr(0) + kEthHeaderSize + 24, &be_ts, sizeof(be_ts));
            }
        }
    };

    RawSocket() = default;
    // Освобождает mmap-кольцо и закрывает файловые дескрипторы сокета и epoll.
    ~RawSocket();

    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;

    // Открывает сокет AF_PACKET, настраивает интерфейс, опции ядра и кольцо TPACKET_V2.
    bool init(const AppConfig& cfg, std::string& error_msg);
    // Снимает отображение mmap-кольца и закрывает открытые дескрипторы сокета.
    void close_socket() noexcept;

    // Предварительно формирует в памяти все исходящие Ethernet-кадры сообщения узла.
    void prepare_tx_frames(uint32_t node_id,
                           const std::vector<uint8_t>& data,
                           uint16_t max_frag_payload,
                           PreparedTxFrames& out) const;

    // Отправляет одиночный короткий служебный пакет (HEARTBEAT) в Ethernet-сеть.
    bool send_packet(const uint8_t* proto_data, size_t proto_len) noexcept;
    // Ожидает появления входящих кадров на этапе барьера через кольцо или epoll_wait.
    bool wait_readable(int timeout_ms) noexcept;

    // Возвращает системное имя привязанного сетевого интерфейса.
    const std::string& interface_name() const noexcept { return if_name_; }
    // Возвращает true, если активно zero-syscall кольцо приема TPACKET_V2.
    bool rx_ring_enabled() const noexcept { return rx_ring_enabled_; }

    // Отправляет пачку подготовленных Ethernet-кадров одним неблокирующим вызовом sendmmsg.
    inline bool send_prepared(PreparedTxFrames& prepared) noexcept {
        if (sock_fd_ < 0 || prepared.count == 0) return false;

        if (prepared.count == 1) {
            for (int retry = 0; retry < 8; ++retry) {
                const ssize_t sent = ::send(sock_fd_, prepared.frame_ptr(0),
                                            prepared.lengths[0], MSG_DONTWAIT);
                if (sent == static_cast<ssize_t>(prepared.lengths[0])) return true;
                if (sent < 0 && errno == EINTR) continue;
                if (sent < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
                    cpu_relax();
                    continue;
                }
                return false;
            }
            return false;
        }

        if (use_mmsg_) {
            size_t sent_total = 0;
            int retries = 0;
            while (sent_total < prepared.count) {
                const auto rem = static_cast<unsigned int>(prepared.count - sent_total);
                const int res = ::sendmmsg(sock_fd_, &prepared.msgs[sent_total], rem, MSG_DONTWAIT);
                if (res > 0) {
                    sent_total += static_cast<size_t>(res);
                    continue;
                }
                if (res < 0 && errno == EINTR) continue;
                if (res < 0 && (errno == EAGAIN || errno == ENOBUFS) && retries < 8) {
                    ++retries;
                    cpu_relax();
                    continue;
                }
                return false;
            }
            return true;
        }

        for (size_t i = 0; i < prepared.count; ++i) {
            const ssize_t sent = ::send(sock_fd_, prepared.frame_ptr(i),
                                        prepared.lengths[i], MSG_DONTWAIT);
            if (sent != static_cast<ssize_t>(prepared.lengths[i])) return false;
        }
        return true;
    }

    // Читает принятые кадры из mmap-кольца TPACKET_V2 без системных вызовов (либо через fallback).
    template <typename Handler>
    inline size_t poll_rx(size_t max_frames, Handler&& handler) noexcept {
        if (sock_fd_ < 0 || max_frames == 0) return 0;

        if (rx_ring_enabled_) {
            size_t processed = 0;
            for (size_t i = 0; i < max_frames; ++i) {
                uint8_t* base = rx_ring_ + rx_ring_idx_ * rx_frame_size_;
                auto* hdr = reinterpret_cast<tpacket2_hdr*>(base);
                const uint32_t status = __atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE);
                if ((status & TP_STATUS_USER) == 0) {
                    break;
                }

                const auto* sll = reinterpret_cast<const sockaddr_ll*>(
                    base + TPACKET_ALIGN(sizeof(tpacket2_hdr)));
                const size_t snaplen = hdr->tp_snaplen;
                const size_t mac_off = hdr->tp_mac;
                if (sll->sll_pkttype != PACKET_OUTGOING &&
                    snaplen > kEthHeaderSize &&
                    mac_off + snaplen <= rx_frame_size_) {
                    const uint8_t* eth = base + mac_off;
                    if (proto::read_u16_be(eth + 12) == ethertype_) {
                        handler(eth + kEthHeaderSize, snaplen - kEthHeaderSize);
                        ++processed;
                    }
                }

                __atomic_store_n(&hdr->tp_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
                rx_ring_idx_ = (rx_ring_idx_ + 1U) & rx_frame_mask_;
            }
            return processed;
        }

        return poll_rx_fallback(max_frames, std::forward<Handler>(handler));
    }

private:
    // Определяет индекс сетевого интерфейса и считывает его аппаратный MAC-адрес.
    bool resolve_interface(const AppConfig& cfg, std::string& error_msg);
    // Выделяет и отображает в память процесса приемное кольцо PACKET_RX_RING (TPACKET_V2).
    void setup_rx_ring() noexcept;
    // Выделяет буферы резервного пакетного приема через recvmmsg/recvfrom.
    void init_fallback_rx_buffers();

    // Резервный метод чтения входящих кадров через recvmmsg при отключенном RX_RING.
    template <typename Handler>
    size_t poll_rx_fallback(size_t max_frames, Handler&& handler) noexcept {
        const unsigned int count = static_cast<unsigned int>(
            std::min<size_t>(kMaxMmsgBatch, max_frames));
        size_t processed = 0;

        if (use_mmsg_) {
            const int result = ::recvmmsg(sock_fd_, fallback_msgs_.data(), count,
                                          MSG_DONTWAIT | MSG_TRUNC, nullptr);
            if (result <= 0) return 0;

            for (int i = 0; i < result; ++i) {
                const size_t idx = static_cast<size_t>(i);
                fallback_msgs_[idx].msg_hdr.msg_namelen = sizeof(sockaddr_ll);
                fallback_msgs_[idx].msg_hdr.msg_flags = 0;
                if (fallback_addrs_[idx].sll_pkttype == PACKET_OUTGOING) continue;
                const size_t len = static_cast<size_t>(fallback_msgs_[idx].msg_len);
                if (len <= kEthHeaderSize || len > max_frame_bytes_) continue;
                const uint8_t* eth = fallback_slab_.data() + idx * fallback_stride_;
                if (proto::read_u16_be(eth + 12) != ethertype_) continue;
                handler(eth + kEthHeaderSize, len - kEthHeaderSize);
                ++processed;
            }
            return processed;
        }

        for (unsigned int i = 0; i < count; ++i) {
            socklen_t addr_len = sizeof(sockaddr_ll);
            uint8_t* buf = fallback_slab_.data() + i * fallback_stride_;
            const ssize_t res = ::recvfrom(
                sock_fd_, buf, max_frame_bytes_, MSG_DONTWAIT | MSG_TRUNC,
                reinterpret_cast<sockaddr*>(&fallback_addrs_[i]), &addr_len);
            if (res <= 0) break;
            if (fallback_addrs_[i].sll_pkttype == PACKET_OUTGOING) continue;
            const size_t len = static_cast<size_t>(res);
            if (len <= kEthHeaderSize || len > max_frame_bytes_) continue;
            if (proto::read_u16_be(buf + 12) != ethertype_) continue;
            handler(buf + kEthHeaderSize, len - kEthHeaderSize);
            ++processed;
        }
        return processed;
    }

    int sock_fd_ = -1;
    int epoll_fd_ = -1;
    int if_index_ = -1;
    bool use_mmsg_ = true;
    uint16_t ethertype_ = 0x88B5;
    size_t max_frame_bytes_ = 2048;
    std::string if_name_;
    std::array<uint8_t, 6> src_mac_{};
    std::array<uint8_t, 6> dst_mac_{};

    bool rx_ring_enabled_ = false;
    uint8_t* rx_ring_ = nullptr;
    size_t rx_ring_bytes_ = 0;
    size_t rx_frame_size_ = 2048;
    size_t rx_frame_mask_ = 0;
    size_t rx_ring_idx_ = 0;

    alignas(64) std::array<uint8_t, 256> small_tx_buf_{};

    size_t fallback_stride_ = 2048;
    std::vector<uint8_t> fallback_slab_;
    std::vector<sockaddr_ll> fallback_addrs_;
    std::vector<mmsghdr> fallback_msgs_;
    std::vector<iovec> fallback_iovs_;
};
