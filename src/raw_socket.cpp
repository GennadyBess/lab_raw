#include "raw_socket.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {
// Возвращает ближайшую степень двойки, не меньшую заданного числа v.
size_t next_pow2(size_t v) noexcept {
    size_t p = 1;
    while (p < v) p <<= 1U;
    return p;
}
} // namespace

// Гарантирует закрытие сокета и освобождение ресурсов при удалении объекта.
RawSocket::~RawSocket() {
    close_socket();
}

// Освобождает mmap-область кольца приема и закрывает дескрипторы epoll и сокета.
void RawSocket::close_socket() noexcept {
    if (rx_ring_ != nullptr && rx_ring_bytes_ > 0) {
        (void)::munmap(rx_ring_, rx_ring_bytes_);
        rx_ring_ = nullptr;
        rx_ring_bytes_ = 0;
    }
    rx_ring_enabled_ = false;
    if (epoll_fd_ >= 0) {
        ::close(epoll_fd_);
        epoll_fd_ = -1;
    }
    if (sock_fd_ >= 0) {
        ::close(sock_fd_);
        sock_fd_ = -1;
    }
    if_index_ = -1;
}

// Создает RAW-сокет L2, применяет низколатентные опции, привязывает интерфейс и RX_RING.
bool RawSocket::init(const AppConfig& cfg, std::string& error_msg) {
    close_socket();
    use_mmsg_ = cfg.use_mmsg;
    ethertype_ = cfg.ethertype;

    sock_fd_ = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (sock_fd_ < 0) {
        error_msg = std::string("socket(AF_PACKET, SOCK_RAW) failed (root/CAP_NET_RAW required): ") +
                    std::strerror(errno);
        return false;
    }

    if (!resolve_interface(cfg, error_msg)) {
        close_socket();
        return false;
    }

    if (::setsockopt(sock_fd_, SOL_SOCKET, SO_RCVBUF,
                     &cfg.socket_rcvbuf_bytes, sizeof(cfg.socket_rcvbuf_bytes)) < 0) {
        error_msg = std::string("setsockopt(SO_RCVBUF) failed: ") + std::strerror(errno);
        close_socket();
        return false;
    }
    if (::setsockopt(sock_fd_, SOL_SOCKET, SO_SNDBUF,
                     &cfg.socket_sndbuf_bytes, sizeof(cfg.socket_sndbuf_bytes)) < 0) {
        error_msg = std::string("setsockopt(SO_SNDBUF) failed: ") + std::strerror(errno);
        close_socket();
        return false;
    }

    {
        int prio = 6; // TC_PRIO_INTERACTIVE
        (void)::setsockopt(sock_fd_, SOL_SOCKET, SO_PRIORITY, &prio, sizeof(prio));
    }

#ifdef SO_BUSY_POLL
    if (cfg.busy_poll_us > 0) {
        (void)::setsockopt(sock_fd_, SOL_SOCKET, SO_BUSY_POLL,
                           &cfg.busy_poll_us, sizeof(cfg.busy_poll_us));
    }
#endif

#ifdef PACKET_IGNORE_OUTGOING
    {
        int one = 1;
        (void)::setsockopt(sock_fd_, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one));
    }
#endif

#ifdef PACKET_QDISC_BYPASS
    {
        int one = 1;
        (void)::setsockopt(sock_fd_, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));
    }
#endif

    max_frame_bytes_ = std::max<size_t>(
        2048U, kEthHeaderSize + proto::kHeaderSize + cfg.max_fragment_payload + 64U);

    if (cfg.use_rx_ring) {
        setup_rx_ring();
    }

    sockaddr_ll bind_addr{};
    bind_addr.sll_family = AF_PACKET;
    bind_addr.sll_protocol = htons(ethertype_);
    bind_addr.sll_ifindex = if_index_;
    if (::bind(sock_fd_, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        error_msg = std::string("bind(AF_PACKET) failed: ") + std::strerror(errno);
        close_socket();
        return false;
    }

    const bool is_broadcast = std::all_of(dst_mac_.begin(), dst_mac_.end(),
                                          [](uint8_t b) { return b == 0xFFU; });
    if (!is_broadcast && (dst_mac_[0] & 0x01U) != 0) {
        packet_mreq mreq{};
        mreq.mr_ifindex = if_index_;
        mreq.mr_type = PACKET_MR_MULTICAST;
        mreq.mr_alen = ETH_ALEN;
        std::memcpy(mreq.mr_address, dst_mac_.data(), ETH_ALEN);
        (void)::setsockopt(sock_fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }

    if (!rx_ring_enabled_) {
        init_fallback_rx_buffers();
    }

    epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
        error_msg = std::string("epoll_create1() failed: ") + std::strerror(errno);
        close_socket();
        return false;
    }

    epoll_event event{};
    event.events = EPOLLIN;
    event.data.fd = sock_fd_;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, sock_fd_, &event) < 0) {
        error_msg = std::string("epoll_ctl() failed: ") + std::strerror(errno);
        close_socket();
        return false;
    }

    return true;
}

// Заранее собирает Ethernet-кадры всех фрагментов сообщения в выровненном буфере.
void RawSocket::prepare_tx_frames(uint32_t node_id,
                                  const std::vector<uint8_t>& data,
                                  uint16_t max_frag_payload,
                                  PreparedTxFrames& out) const {
    out.count = 0;
    out.lengths.clear();
    out.msgs.clear();
    out.iovs.clear();
    if (data.empty() || max_frag_payload == 0) return;

    const size_t chunk_max = max_frag_payload;
    const uint16_t chunk_count = static_cast<uint16_t>((data.size() + chunk_max - 1U) / chunk_max);
    const size_t raw_max = std::max<size_t>(
        kMinEthFrameSize, kEthHeaderSize + proto::kHeaderSize + chunk_max);
    out.stride = (raw_max + 63U) & ~size_t(63U);
    out.count = chunk_count;
    out.slab.assign(out.stride * chunk_count, 0);
    out.lengths.resize(chunk_count);
    out.msgs.resize(chunk_count);
    out.iovs.resize(chunk_count);

    for (uint16_t i = 0; i < chunk_count; ++i) {
        const size_t offset = static_cast<size_t>(i) * chunk_max;
        const uint16_t length = static_cast<uint16_t>(std::min(chunk_max, data.size() - offset));

        uint8_t* frame = out.frame_ptr(i);
        std::memcpy(frame + 0, dst_mac_.data(), 6);
        std::memcpy(frame + 6, src_mac_.data(), 6);
        proto::write_u16_be(frame + 12, ethertype_);

        proto::PacketHeader header{};
        header.type = static_cast<uint8_t>(proto::PacketType::DATA_FRAG);
        header.node_id = node_id;
        header.cycle_id = 0;
        header.frag_index = i;
        header.frag_count = chunk_count;
        header.total_size = static_cast<uint32_t>(data.size());
        header.payload_len = length;
        header.flags = max_frag_payload;

        proto::encode_header(header, frame + kEthHeaderSize);
        std::memcpy(frame + kEthHeaderSize + proto::kHeaderSize, data.data() + offset, length);

        const size_t frame_len = std::max<size_t>(
            kMinEthFrameSize, kEthHeaderSize + proto::kHeaderSize + length);
        out.lengths[i] = frame_len;
        out.iovs[i].iov_base = frame;
        out.iovs[i].iov_len = frame_len;
        out.msgs[i] = {};
        out.msgs[i].msg_hdr.msg_name = nullptr;
        out.msgs[i].msg_hdr.msg_namelen = 0;
        out.msgs[i].msg_hdr.msg_iov = &out.iovs[i];
        out.msgs[i].msg_hdr.msg_iovlen = 1;
    }
}

// Формирует 60-байтный Ethernet-кадр служебного пакета и отправляет его в сеть.
bool RawSocket::send_packet(const uint8_t* proto_data, size_t proto_len) noexcept {
    if (sock_fd_ < 0 || proto_data == nullptr) return false;
    if (kEthHeaderSize + proto_len > small_tx_buf_.size()) return false;

    std::memcpy(small_tx_buf_.data() + 0, dst_mac_.data(), 6);
    std::memcpy(small_tx_buf_.data() + 6, src_mac_.data(), 6);
    proto::write_u16_be(small_tx_buf_.data() + 12, ethertype_);
    std::memcpy(small_tx_buf_.data() + kEthHeaderSize, proto_data, proto_len);

    size_t frame_len = kEthHeaderSize + proto_len;
    if (frame_len < kMinEthFrameSize) {
        std::memset(small_tx_buf_.data() + frame_len, 0, kMinEthFrameSize - frame_len);
        frame_len = kMinEthFrameSize;
    }

    constexpr int64_t kTxRetryBudgetNs = 25000LL;
    const int64_t retry_deadline_ns = monotonic_now_ns() + kTxRetryBudgetNs;
    for (;;) {
        const ssize_t sent = ::send(sock_fd_, small_tx_buf_.data(), frame_len, MSG_DONTWAIT);
        if (sent == static_cast<ssize_t>(frame_len)) return true;
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) &&
            monotonic_now_ns() < retry_deadline_ns) {
            ++tx_retries_;
            cpu_relax();
            continue;
        }
        ++tx_errors_;
        return false;
    }
}

// Проверяет готовность кадра в кольце или блокируется в epoll_wait на время timeout_ms.
bool RawSocket::wait_readable(int timeout_ms) noexcept {
    if (rx_ring_enabled_) {
        uint8_t* base = rx_ring_ + rx_ring_idx_ * rx_frame_size_;
        const auto* hdr = reinterpret_cast<const tpacket2_hdr*>(base);
        if ((__atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER) != 0) {
            return true;
        }
    }
    if (epoll_fd_ < 0) return false;
    epoll_event event{};
    for (;;) {
        const int result = ::epoll_wait(epoll_fd_, &event, 1, timeout_ms);
        if (result < 0 && errno == EINTR) continue;
        return result > 0 && (event.events & EPOLLIN) != 0;
    }
}

// Считывает и сбрасывает счетчик потерь сокета AF_PACKET (PACKET_STATISTICS).
uint32_t RawSocket::read_rx_drop_count() noexcept {
    if (sock_fd_ < 0) return 0;

    tpacket_stats stats{};
    socklen_t length = sizeof(stats);
    if (::getsockopt(sock_fd_, SOL_PACKET, PACKET_STATISTICS, &stats, &length) == 0) {
        return stats.tp_drops;
    }
    return 0;
}

// Находит сетевой адаптер по имени или IP, получает его ifindex и MAC-адрес через ioctl.
bool RawSocket::resolve_interface(const AppConfig& cfg, std::string& error_msg) {
    if (!parse_mac_bytes(cfg.dst_mac, dst_mac_)) {
        error_msg = "Invalid dst_mac: " + cfg.dst_mac;
        return false;
    }

    if (!cfg.interface_name.empty()) {
        if_name_ = cfg.interface_name;
    } else {
        ifaddrs* ifas = nullptr;
        if (::getifaddrs(&ifas) != 0) {
            error_msg = std::string("getifaddrs() failed: ") + std::strerror(errno);
            return false;
        }

        const bool match_any = (cfg.interface_ip == "0.0.0.0");
        in_addr target_ip{};
        if (!match_any && ::inet_pton(AF_INET, cfg.interface_ip.c_str(), &target_ip) != 1) {
            ::freeifaddrs(ifas);
            error_msg = "Invalid interface_ip: " + cfg.interface_ip;
            return false;
        }

        std::string found_name;
        for (ifaddrs* it = ifas; it != nullptr; it = it->ifa_next) {
            if (it->ifa_addr == nullptr || it->ifa_addr->sa_family != AF_INET) continue;
            if ((it->ifa_flags & IFF_UP) == 0) continue;

            if (match_any) {
                if ((it->ifa_flags & IFF_LOOPBACK) != 0) continue;
                found_name = it->ifa_name;
                break;
            }

            const auto* sin = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
            if (sin->sin_addr.s_addr == target_ip.s_addr) {
                found_name = it->ifa_name;
                break;
            }
        }
        ::freeifaddrs(ifas);

        if (found_name.empty()) {
            error_msg = match_any
                ? "No active non-loopback IPv4 interface found; set [network] interface = <name>"
                : ("No active interface found with IP " + cfg.interface_ip +
                   "; set [network] interface = <name>");
            return false;
        }
        if_name_ = found_name;
    }

    const unsigned int idx = ::if_nametoindex(if_name_.c_str());
    if (idx == 0) {
        error_msg = "Unknown network interface '" + if_name_ + "': " + std::strerror(errno);
        return false;
    }
    if_index_ = static_cast<int>(idx);

    ifreq ifr{};
    std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", if_name_.c_str());
    if (::ioctl(sock_fd_, SIOCGIFHWADDR, &ifr) < 0) {
        error_msg = "ioctl(SIOCGIFHWADDR) failed for '" + if_name_ + "': " + std::strerror(errno);
        return false;
    }
    if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER &&
        ifr.ifr_hwaddr.sa_family != ARPHRD_LOOPBACK) {
        error_msg = "Interface '" + if_name_ + "' is not Ethernet";
        return false;
    }
    std::memcpy(src_mac_.data(), ifr.ifr_hwaddr.sa_data, 6);
    return true;
}

// Настраивает кольцо TPACKET_V2 в ядре, выполняет mmap и прогревает все его страницы в ОЗУ.
void RawSocket::setup_rx_ring() noexcept {
    int ver = TPACKET_V2;
    if (::setsockopt(sock_fd_, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        return;
    }

    long page_sz = ::sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) page_sz = 4096;

    const size_t min_slot = TPACKET_ALIGN(sizeof(tpacket2_hdr)) +
                            TPACKET_ALIGN(sizeof(sockaddr_ll)) +
                            max_frame_bytes_;
    const size_t frame_sz = std::max<size_t>(2048U, next_pow2(min_slot));
    size_t block_sz = std::max<size_t>(65536U, next_pow2(static_cast<size_t>(page_sz)));
    while (block_sz < frame_sz * 4U) {
        block_sz <<= 1U;
    }
    // До 1024 кадров для серии из многих узлов; это снижает вероятность переполнения
    // RX-кольца при коротком всплеске широковещательных DATA_FRAG.
    constexpr size_t block_nr = 64U;
    const size_t frame_nr = (block_sz / frame_sz) * block_nr;

    tpacket_req req{};
    req.tp_block_size = static_cast<unsigned int>(block_sz);
    req.tp_frame_size = static_cast<unsigned int>(frame_sz);
    req.tp_block_nr = static_cast<unsigned int>(block_nr);
    req.tp_frame_nr = static_cast<unsigned int>(frame_nr);

    if (::setsockopt(sock_fd_, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
        return;
    }

    const size_t total_bytes = block_sz * block_nr;
    int mmap_flags = MAP_SHARED;
#ifdef MAP_POPULATE
    mmap_flags |= MAP_POPULATE;
#endif
    void* mapped = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE,
                          mmap_flags, sock_fd_, 0);
    if (mapped == MAP_FAILED) {
        mapped = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE,
                        MAP_SHARED, sock_fd_, 0);
    }
    if (mapped == MAP_FAILED) {
        tpacket_req empty_req{};
        (void)::setsockopt(sock_fd_, SOL_PACKET, PACKET_RX_RING, &empty_req, sizeof(empty_req));
        return;
    }

    rx_ring_ = static_cast<uint8_t*>(mapped);
    rx_ring_bytes_ = total_bytes;
    rx_frame_size_ = frame_sz;
    rx_frame_mask_ = frame_nr - 1U;
    rx_ring_idx_ = 0;
    rx_ring_enabled_ = true;

    volatile uint8_t sink = 0;
    for (size_t off = 0; off < total_bytes; off += static_cast<size_t>(page_sz)) {
        sink = static_cast<uint8_t>(sink ^ rx_ring_[off]);
    }
    (void)sink;
}

// Инициализирует структуры mmsghdr и iovec для резервного чтения через recvmmsg.
void RawSocket::init_fallback_rx_buffers() {
    fallback_stride_ = (max_frame_bytes_ + 63U) & ~size_t(63U);
    fallback_slab_.assign(fallback_stride_ * kMaxMmsgBatch, 0);
    fallback_addrs_.resize(kMaxMmsgBatch);
    fallback_msgs_.resize(kMaxMmsgBatch);
    fallback_iovs_.resize(kMaxMmsgBatch);

    for (size_t i = 0; i < kMaxMmsgBatch; ++i) {
        fallback_iovs_[i].iov_base = fallback_slab_.data() + i * fallback_stride_;
        fallback_iovs_[i].iov_len = max_frame_bytes_;
        fallback_msgs_[i] = {};
        fallback_msgs_[i].msg_hdr.msg_name = &fallback_addrs_[i];
        fallback_msgs_[i].msg_hdr.msg_namelen = sizeof(sockaddr_ll);
        fallback_msgs_[i].msg_hdr.msg_iov = &fallback_iovs_[i];
        fallback_msgs_[i].msg_hdr.msg_iovlen = 1;
    }
}
