#include "protocol.hpp"

#include <stdexcept>

// Разбивает исходный массив байт на фрагменты с 32-байтным заголовком MC v2.
void fragment_payload(uint32_t node_id,
                      uint32_t cycle_id,
                      const uint8_t* data,
                      uint32_t data_size,
                      uint16_t max_frag_payload,
                      std::vector<std::vector<uint8_t>>& out_packets) {
    if (data_size == 0 || max_frag_payload == 0 || data == nullptr) {
        out_packets.clear();
        return;
    }

    const uint32_t fragments = (data_size + max_frag_payload - 1U) / max_frag_payload;
    if (fragments > UINT16_MAX) {
        throw std::runtime_error("Too many L2 fragments");
    }

    const auto count = static_cast<uint16_t>(fragments);
    out_packets.resize(count);

    uint32_t offset = 0;
    for (uint16_t i = 0; i < count; ++i) {
        const uint16_t length = static_cast<uint16_t>(
            std::min<uint32_t>(data_size - offset, max_frag_payload));

        auto& packet = out_packets[i];
        packet.resize(proto::kHeaderSize + length);

        proto::PacketHeader header{};
        header.type = static_cast<uint8_t>(proto::PacketType::DATA_FRAG);
        header.node_id = node_id;
        header.cycle_id = cycle_id;
        header.frag_index = i;
        header.frag_count = count;
        header.total_size = data_size;
        header.payload_len = length;
        header.flags = max_frag_payload;

        proto::encode_header(header, packet.data());
        std::memcpy(packet.data() + proto::kHeaderSize, data + offset, length);
        offset += length;
    }
}

// Проверяет размерности и инициализирует двухслотовый буфер сборки сообщений.
ReassemblyBuffer::ReassemblyBuffer(uint32_t max_payload_size,
                                   uint16_t fragment_stride)
    : max_payload_size_(max_payload_size),
      fragment_stride_(fragment_stride),
      max_fragment_count_(fragment_stride == 0 ? 0 : static_cast<uint16_t>(
          (max_payload_size + fragment_stride - 1U) / fragment_stride)) {
    if (max_payload_size_ == 0 || fragment_stride_ == 0 || max_fragment_count_ == 0) {
        throw std::invalid_argument("Invalid reassembly buffer dimensions");
    }
}

// Выделяет память под четный и нечетный слоты сборки для конкретного соседа.
void ReassemblyBuffer::prepare_peer(uint32_t node_id) {
    if (node_id == 0 || node_id >= kNodeSlots) {
        throw std::invalid_argument("Peer node_id must be in [1, 255]");
    }
    if (prepared_[node_id]) return;

    for (auto& slot : slots_[node_id]) {
        slot.payload.resize(max_payload_size_, 0);
        if (max_fragment_count_ > 64) {
            slot.received_mask.resize(max_fragment_count_, 0);
        }
    }
    prepared_[node_id] = 1;
}

// Очищает метаданные всех выделенных слотов сборки перед новым прогоном.
void ReassemblyBuffer::clear_all() noexcept {
    for (uint32_t id = 1; id < kNodeSlots; ++id) {
        if (!prepared_[id]) continue;
        for (auto& slot : slots_[id]) {
            slot.cycle_id = UINT32_MAX;
            slot.received_count = 0;
            slot.complete = false;
            slot.seen_mask = 0;
            slot.digest = 0;
        }
    }
}

// Проверяет заголовок фрагмента и добавляет его данные и свертку в слот цикла.
bool ReassemblyBuffer::feed_fragment(const proto::PacketHeader& hdr,
                                     const uint8_t* payload,
                                     uint32_t current_cycle) {
    if (hdr.type != static_cast<uint8_t>(proto::PacketType::DATA_FRAG) ||
        hdr.node_id == 0 || hdr.node_id >= kNodeSlots || !prepared_[hdr.node_id] ||
        payload == nullptr || hdr.total_size == 0 || hdr.total_size > max_payload_size_ ||
        hdr.frag_count == 0 || hdr.frag_count > max_fragment_count_ ||
        hdr.frag_index >= hdr.frag_count || hdr.flags != fragment_stride_) {
        return false;
    }

    if (hdr.cycle_id < current_cycle ||
        (current_cycle != UINT32_MAX && hdr.cycle_id > current_cycle + 1U)) {
        return false;
    }

    if (hdr.total_size == max_payload_size_ && hdr.frag_count == max_fragment_count_) {
        return feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                         hdr.payload_len, payload, current_cycle);
    }

    const uint32_t expected_count =
        (hdr.total_size + fragment_stride_ - 1U) / fragment_stride_;
    if (expected_count != hdr.frag_count) return false;

    const uint32_t offset = static_cast<uint32_t>(hdr.frag_index) * fragment_stride_;
    if (offset >= hdr.total_size) return false;
    const uint32_t expected_length =
        std::min<uint32_t>(fragment_stride_, hdr.total_size - offset);
    if (hdr.payload_len != expected_length) return false;

    Slot& slot = slots_[hdr.node_id][hdr.cycle_id & 1U];
    if (slot.cycle_id != hdr.cycle_id) {
        slot.cycle_id = hdr.cycle_id;
        slot.total_size = hdr.total_size;
        slot.fragment_count = hdr.frag_count;
        slot.received_count = 0;
        slot.complete = false;
        slot.seen_mask = 0;
        slot.digest = 0;
        if (hdr.frag_count > 64) {
            std::fill(slot.received_mask.begin(),
                      slot.received_mask.begin() + hdr.frag_count, 0);
        }
    } else if (slot.total_size != hdr.total_size ||
               slot.fragment_count != hdr.frag_count) {
        return false;
    }

    if (slot.complete) return false;
    if (hdr.frag_count <= 64) {
        const uint64_t bit = 1ULL << hdr.frag_index;
        if ((slot.seen_mask & bit) != 0) return false;
        slot.seen_mask |= bit;
    } else {
        if (slot.received_mask[hdr.frag_index] != 0) return false;
        slot.received_mask[hdr.frag_index] = 1;
    }

    uint8_t* dst = slot.payload.data() + offset;
    std::memcpy(dst, payload, hdr.payload_len);
    slot.digest ^= process_fragment_chunk(hdr.node_id, hdr.cycle_id, hdr.frag_index, dst, hdr.payload_len);
    ++slot.received_count;
    if (slot.received_count == slot.fragment_count) {
        slot.complete = true;
        return true;
    }
    return false;
}

// Возвращает указатель на собранный буфер сообщения соседа за указанный цикл.
const uint8_t* ReassemblyBuffer::data(uint32_t node_id, uint32_t cycle_id) const noexcept {
    if (!is_complete(node_id, cycle_id)) return nullptr;
    return slots_[node_id][cycle_id & 1U].payload.data();
}

// Возвращает длину собранного буфера сообщения соседа в байтах.
uint32_t ReassemblyBuffer::size(uint32_t node_id, uint32_t cycle_id) const noexcept {
    if (!is_complete(node_id, cycle_id)) return 0;
    return slots_[node_id][cycle_id & 1U].total_size;
}

// Вычисляет 64-битную контрольную свертку по всему буферу принятых данных.
uint64_t process_received_data_stub(uint32_t node_id,
                                    uint32_t cycle_id,
                                    const uint8_t* data,
                                    uint32_t size) noexcept {
    if (data == nullptr || size == 0) {
        return 0ULL;
    }

    uint64_t acc = (static_cast<uint64_t>(node_id) << 32) ^ static_cast<uint64_t>(cycle_id);
    uint32_t offset = 0;
    while (offset + sizeof(uint64_t) <= size) {
        uint64_t word = 0;
        std::memcpy(&word, data + offset, sizeof(word));
        acc ^= word + 0x9E3779B97F4A7C15ULL + (acc << 6) + (acc >> 2);
        offset += sizeof(uint64_t);
    }
    while (offset < size) {
        acc ^= static_cast<uint64_t>(data[offset]) + 0x9E3779B97F4A7C15ULL + (acc << 6) + (acc >> 2);
        ++offset;
    }
    return acc;
}

// Инициализирует конечный автомат обнаружения соседей и параметров таймаута.
NeighborDiscovery::NeighborDiscovery(uint32_t self_id,
                                     uint32_t expected_nodes,
                                     uint32_t timeout_ms,
                                     EventCallback on_event)
    : self_id_(self_id),
      expected_nodes_(expected_nodes),
      timeout_(std::chrono::milliseconds(timeout_ms)),
      on_event_(std::move(on_event)) {}

// Регистрирует приход пакета от соседа и обновляет его статус в таблице.
void NeighborDiscovery::on_packet(uint32_t node_id, proto::NodeState state, Clock::time_point now) {
    if (node_id == 0 || node_id >= neighbors_.size() || node_id == self_id_) {
        return;
    }

    NeighborInfo& info = neighbors_[node_id];
    if (!info.known) {
        info.node_id = node_id;
        info.state = state;
        info.last_seen = now;
        info.known = true;
        info.alive = true;
        if (on_event_) on_event_(node_id, true);
        return;
    }

    const bool was_alive = info.alive;
    if (state == proto::NodeState::DONE || info.state != proto::NodeState::DONE) {
        info.state = state;
    }
    info.last_seen = now;
    info.alive = true;
    if (!was_alive && on_event_) {
        on_event_(node_id, true);
    }
}

// Проверяет всех известных соседей на истечение времени ожидания маяков.
size_t NeighborDiscovery::check_timeouts(Clock::time_point now) {
    size_t disconnected = 0;
    for (uint32_t id = 1; id < neighbors_.size(); ++id) {
        NeighborInfo& info = neighbors_[id];
        if (info.known && info.alive && (now - info.last_seen > timeout_)) {
            info.alive = false;
            ++disconnected;
            if (on_event_) on_event_(info.node_id, false);
        }
    }
    return disconnected;
}

// Подсчитывает число активных соседних узлов на текущий момент.
size_t NeighborDiscovery::active_count() const noexcept {
    size_t count = 0;
    for (uint32_t id = 1; id < neighbors_.size(); ++id) {
        if (neighbors_[id].alive) ++count;
    }
    return count;
}

// Подсчитывает число живых соседей в состояниях READY, RUNNING или DONE.
size_t NeighborDiscovery::ready_or_running_count() const noexcept {
    size_t count = 0;
    for (uint32_t id = 1; id < neighbors_.size(); ++id) {
        const auto& info = neighbors_[id];
        if (info.alive &&
            (info.state == proto::NodeState::READY ||
             info.state == proto::NodeState::RUNNING ||
             info.state == proto::NodeState::DONE)) {
            ++count;
        }
    }
    return count;
}

// Формирует список идентификаторов всех активных соседей по возрастанию ID.
std::vector<uint32_t> NeighborDiscovery::active_node_ids() const {
    std::vector<uint32_t> ids;
    for (uint32_t id = 1; id < neighbors_.size(); ++id) {
        if (neighbors_[id].alive) ids.push_back(id);
    }
    return ids;
}

// Возвращает true, когда обнаружены все expected_nodes - 1 соседей.
bool NeighborDiscovery::all_expected_discovered() const noexcept {
    return (active_count() + 1U) >= expected_nodes_;
}

// Возвращает true, когда все ожидаемые соседи перешли минимум в состояние READY.
bool NeighborDiscovery::all_expected_ready() const noexcept {
    return (ready_or_running_count() + 1U) >= expected_nodes_;
}

// Возвращает true, когда все ожидаемые соседи достигли состояния RUNNING.
bool NeighborDiscovery::all_expected_running() const noexcept {
    size_t count = 0;
    for (uint32_t id = 1; id < neighbors_.size(); ++id) {
        const auto& info = neighbors_[id];
        if (info.alive &&
            (info.state == proto::NodeState::RUNNING ||
             info.state == proto::NodeState::DONE)) {
            ++count;
        }
    }
    return (count + 1U) >= expected_nodes_;
}
