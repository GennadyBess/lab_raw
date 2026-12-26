#include "config.hpp"
#include "protocol.hpp"
#include "telemetry.hpp"

#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <vector>

// Проверяет парсинг config.ini, валидацию ошибок, --args-file и флаг --crash-test.
static void test_config() {
    AppConfig cfg;
    std::string err;
    assert(load_config_from_ini("config.ini", cfg, err));
    assert(validate_config(cfg, err));
    assert(cfg.node_id == 2);
    assert(cfg.expected_nodes == 3);
    assert(cfg.ethertype == 0x88B5);
    assert(cfg.dst_mac == "ff:ff:ff:ff:ff:ff");
    assert(cfg.use_rx_ring == true);
    assert(cfg.num_cycles == 10000);
    assert(cfg.payload_size == 2048);
    assert(cfg.max_fragment_payload == 512);
    assert(cfg.cycle_timeout_us == 200);
    assert(cfg.cycle_period_us == 1000);
    assert(cfg.busy_poll_us == 50);
    assert(cfg.spin_window_us == 220);
    assert(cfg.create_csv == true);

    AppConfig bad = cfg;
    bad.ethertype = 0x0500;
    assert(!validate_config(bad, err));
    bad = cfg;
    bad.dst_mac = "invalid-mac";
    assert(!validate_config(bad, err));
    bad = cfg;
    bad.interface_ip = "999.1.1.1";
    assert(!validate_config(bad, err));

    // Test CLI parsing via --args-file (used by Lab 3 zzuf CLI fuzzing) and --crash-test flag
    const std::string args_path = "test_cli_args_tmp.txt";
    {
        std::ofstream out(args_path, std::ios::binary);
        out << "--config config.ini --node-id 7 --expected-nodes 4 --cycles 250 --payload-size 1024 --iface eth0\n";
    }
    {
        AppConfig cli_cfg;
        bool help = false;
        char arg0[] = "raw_node";
        char arg1[] = "--args-file";
        std::vector<char> arg2(args_path.begin(), args_path.end());
        arg2.push_back('\0');
        char* argv_ok[] = {arg0, arg1, arg2.data()};
        assert(parse_cli_and_load_config(3, argv_ok, cli_cfg, err, help));
        assert(!help && !cli_cfg.crash_test);
        assert(cli_cfg.node_id == 7);
        assert(cli_cfg.expected_nodes == 4);
        assert(cli_cfg.num_cycles == 250);
        assert(cli_cfg.payload_size == 1024);
        assert(cli_cfg.interface_name == "eth0");
    }
    std::remove(args_path.c_str());

    {
        AppConfig crash_cfg;
        bool help = false;
        char arg0[] = "raw_node";
        char arg1[] = "--crash-test";
        char* argv_crash[] = {arg0, arg1};
        assert(parse_cli_and_load_config(2, argv_crash, crash_cfg, err, help));
        assert(crash_cfg.crash_test);
    }

    std::cout << "[PASS] test_config\n";
}

// Проверяет фрагментацию, двухслотовую сборку и инвариантность пофрагментной свертки digest().
static void test_protocol_and_fragmentation() {
    std::vector<uint8_t> payload(2048);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);
    }

    std::vector<std::vector<uint8_t>> packets;
    fragment_payload(2, 42, payload.data(), static_cast<uint32_t>(payload.size()), 512, packets);
    assert(packets.size() == 4);

    ReassemblyBuffer reasm(2048, 512);
    reasm.prepare_peer(2);
    reasm.prepare_peer(3);

    proto::PacketHeader h3;
    assert(proto::decode_data_header_fast(packets[3].data(), packets[3].size(), h3));

    proto::PacketHeader ack{};
    ack.type = static_cast<uint8_t>(proto::PacketType::CYCLE_ACK);
    ack.node_id = 1;
    ack.cycle_id = 42;
    uint8_t ack_buf[proto::kHeaderSize]{};
    proto::encode_header(ack, ack_buf);
    proto::PacketHeader decoded_ack{};
    assert(proto::decode_header(ack_buf, sizeof(ack_buf), decoded_ack));
    assert(decoded_ack.type == static_cast<uint8_t>(proto::PacketType::CYCLE_ACK));
    assert(decoded_ack.node_id == 1 && decoded_ack.cycle_id == 42);

    ReassemblyBuffer retry_reasm(2048, 512);
    retry_reasm.prepare_peer(2);
    for (size_t idx = 0; idx < 4; ++idx) {
        if (idx == 2) continue; // Simulate one dropped Ethernet fragment.
        proto::PacketHeader rh{};
        assert(proto::decode_data_header_fast(packets[idx].data(), packets[idx].size(), rh));
        (void)retry_reasm.feed_fast(2, 50, rh.frag_index, rh.payload_len,
                                    packets[idx].data() + proto::kHeaderSize, 50);
    }
    assert(!retry_reasm.is_complete(2, 50));
    bool retry_completed = false;
    for (size_t idx = 0; idx < 4; ++idx) {
        proto::PacketHeader rh{};
        assert(proto::decode_data_header_fast(packets[idx].data(), packets[idx].size(), rh));
        retry_completed = retry_reasm.feed_fast(
            2, 50, rh.frag_index, rh.payload_len,
            packets[idx].data() + proto::kHeaderSize, 50) || retry_completed;
    }
    assert(retry_completed && retry_reasm.is_complete(2, 50));
    assert(h3.node_id == 2 && h3.cycle_id == 42 && h3.frag_index == 3 && h3.frag_count == 4);

    proto::PacketHeader hb_header{};
    hb_header.type = static_cast<uint8_t>(proto::PacketType::HEARTBEAT);
    hb_header.node_id = 2;
    hb_header.flags = static_cast<uint16_t>(proto::NodeState::DONE);
    hb_header.timestamp_ns = 123456789012345ULL;
    uint8_t encoded_header[proto::kHeaderSize]{};
    proto::encode_header(hb_header, encoded_header);
    proto::PacketHeader decoded_hb{};
    assert(proto::decode_header(encoded_header, sizeof(encoded_header), decoded_hb));
    assert(!proto::decode_data_header_fast(encoded_header, sizeof(encoded_header), decoded_hb));
    assert(decoded_hb.timestamp_ns == hb_header.timestamp_ns);

    // Out-of-order + duplicate rejection (feed 3, 3, 1)
    assert(!reasm.feed_fragment(h3, packets[3].data() + proto::kHeaderSize, 42));
    assert(!reasm.feed_fragment(h3, packets[3].data() + proto::kHeaderSize, 42));
    proto::PacketHeader h1;
    assert(proto::decode_data_header_fast(packets[1].data(), packets[1].size(), h1));
    assert(!reasm.feed_fragment(h1, packets[1].data() + proto::kHeaderSize, 42));

    // Early arrival of next cycle (cycle 43) in order 0,1,2,3 before cycle 42 completes!
    std::vector<std::vector<uint8_t>> next_packets;
    fragment_payload(2, 43, payload.data(), static_cast<uint32_t>(payload.size()), 512, next_packets);
    for (size_t idx = 0; idx < 4; ++idx) {
        proto::PacketHeader nh;
        assert(proto::decode_data_header_fast(next_packets[idx].data(), next_packets[idx].size(), nh));
        const bool done = reasm.feed_fast(2, 43, nh.frag_index, nh.payload_len,
                                          next_packets[idx].data() + proto::kHeaderSize, 42);
        assert(done == (idx == 3));
    }
    assert(reasm.is_complete(2, 43));
    assert(!reasm.is_complete(2, 42));

    // Finish cycle 42 out-of-order (feed 2, then 0) without disturbing cycle 43
    proto::PacketHeader h2, h0;
    assert(proto::decode_data_header_fast(packets[2].data(), packets[2].size(), h2));
    assert(!reasm.feed_fragment(h2, packets[2].data() + proto::kHeaderSize, 42));
    assert(proto::decode_data_header_fast(packets[0].data(), packets[0].size(), h0));
    assert(reasm.feed_fragment(h0, packets[0].data() + proto::kHeaderSize, 42));
    assert(reasm.is_complete(2, 42));
    assert(reasm.is_complete(2, 43));
    // Invalid fragment indices and unprepared peers are rejected before buffer arithmetic.
    assert(!reasm.feed_fast(2, 44, 4, 512, payload.data(), 44));
    assert(!reasm.feed_fast(255, 44, 0, 512, payload.data(), 44));
    assert(std::vector<uint8_t>(reasm.data(2, 42), reasm.data(2, 42) + reasm.size(2, 42)) == payload);
    assert(std::vector<uint8_t>(reasm.data(2, 43), reasm.data(2, 43) + reasm.size(2, 43)) == payload);

    // Verify commutative on-the-fly digest matches in-order reassembly for the same cycle
    ReassemblyBuffer inorder_reasm(2048, 512);
    inorder_reasm.prepare_peer(2);
    for (size_t idx = 0; idx < 4; ++idx) {
        proto::PacketHeader ih;
        assert(proto::decode_data_header_fast(packets[idx].data(), packets[idx].size(), ih));
        (void)inorder_reasm.feed_fast(2, 42, ih.frag_index, ih.payload_len,
                                      packets[idx].data() + proto::kHeaderSize, 42);
    }
    assert(reasm.digest(2, 42) != 0ULL);
    assert(reasm.digest(2, 42) == inorder_reasm.digest(2, 42));

    // >64 fragments fallback path
    std::vector<uint8_t> large_payload(8000, 0x5A);
    fragment_payload(3, 10, large_payload.data(), static_cast<uint32_t>(large_payload.size()), 100, packets);
    assert(packets.size() == 80);
    ReassemblyBuffer large_reasm(8000, 100);
    large_reasm.prepare_peer(3);
    for (size_t i = 0; i < packets.size(); ++i) {
        proto::PacketHeader hl;
        assert(proto::decode_data_header_fast(packets[i].data(), packets[i].size(), hl));
        const bool done = large_reasm.feed_fast(
            3, hl.cycle_id, hl.frag_index, hl.payload_len,
            packets[i].data() + proto::kHeaderSize, 10);
        assert(done == (i + 1 == packets.size()));
    }
    assert(large_reasm.is_complete(3, 10));
    assert(large_reasm.digest(3, 10) != 0ULL);

    assert(process_received_data_stub(2, 42, nullptr, 10) == 0ULL);
    assert(process_received_data_stub(2, 42, reasm.data(2, 42), 0) == 0ULL);
    const uint64_t digest1 = process_received_data_stub(
        2, 42, reasm.data(2, 42), reasm.size(2, 42));
    std::vector<uint8_t> modified = payload;
    modified.back() ^= 0x01U;
    assert(process_received_data_stub(2, 42, modified.data(),
                                      static_cast<uint32_t>(modified.size())) != digest1);

    std::cout << "[PASS] test_protocol_and_fragmentation\n";
}

// Проверяет обнаружение соседей, переходы состояний барьера и отключение по таймауту.
static void test_neighbor_discovery() {
    using Clock = NeighborDiscovery::Clock;
    int connects = 0;
    int disconnects = 0;

    NeighborDiscovery disc(1, 3, 500, [&](uint32_t, bool connected) {
        if (connected) ++connects;
        else ++disconnects;
    });

    const auto t0 = Clock::now();
    disc.on_packet(1, proto::NodeState::DISCOVERING, t0);
    assert(disc.active_count() == 0);

    disc.on_packet(2, proto::NodeState::DISCOVERING, t0);
    assert(disc.active_count() == 1);
    assert(!disc.all_expected_discovered());

    disc.on_packet(3, proto::NodeState::READY, t0);
    assert(disc.active_count() == 2);
    assert(disc.all_expected_discovered());
    assert(!disc.all_expected_ready());

    disc.on_packet(2, proto::NodeState::READY, t0 + std::chrono::milliseconds(100));
    assert(disc.all_expected_ready());
    assert(connects == 2);

    const size_t dropped = disc.check_timeouts(t0 + std::chrono::milliseconds(600));
    assert(dropped == 1);
    assert(disconnects == 1);
    assert(disc.active_count() == 1);

    disc.on_packet(3, proto::NodeState::RUNNING, t0 + std::chrono::milliseconds(700));
    assert(connects == 3);
    assert(disc.active_count() == 2);

    std::cout << "[PASS] test_neighbor_discovery\n";
}

// Моделирует 50 циклов последовательной эстафеты трех узлов (1 -> 2 -> 3 -> 1).
static void test_sequential_relay_pipeline() {
    // Simulates 3-node sequential relay: Node 1 -> Node 2 -> Node 3 -> Node 1 across 50 cycles.
    constexpr uint32_t kPayloadSize = 2048;
    constexpr uint16_t kStride = 512;

    ReassemblyBuffer r1(kPayloadSize, kStride);
    ReassemblyBuffer r2(kPayloadSize, kStride);
    ReassemblyBuffer r3(kPayloadSize, kStride);
    r1.prepare_peer(2); r1.prepare_peer(3);
    r2.prepare_peer(1); r2.prepare_peer(3);
    r3.prepare_peer(1); r3.prepare_peer(2);

    std::vector<uint8_t> p1(kPayloadSize, 0x11);
    std::vector<uint8_t> p2(kPayloadSize, 0x22);
    std::vector<uint8_t> p3(kPayloadSize, 0x33);

    for (uint32_t cycle = 1; cycle <= 50; ++cycle) {
        std::vector<std::vector<uint8_t>> f1, f2, f3;
        fragment_payload(1, cycle, p1.data(), kPayloadSize, kStride, f1);
        fragment_payload(2, cycle, p2.data(), kPayloadSize, kStride, f2);
        fragment_payload(3, cycle, p3.data(), kPayloadSize, kStride, f3);

        // Hop 1: Node 1 broadcasts to Node 2 and Node 3
        bool n2_ready_to_tx = false;
        for (const auto& pkt : f1) {
            proto::PacketHeader hdr;
            assert(proto::decode_data_header_fast(pkt.data(), pkt.size(), hdr));
            if (r2.feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                             hdr.payload_len, pkt.data() + proto::kHeaderSize, cycle)) {
                n2_ready_to_tx = true;
            }
            (void)r3.feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                               hdr.payload_len, pkt.data() + proto::kHeaderSize, cycle);
        }
        assert(n2_ready_to_tx && r2.digest(1, cycle) != 0ULL);
        assert(r3.is_complete(1, cycle) && !r3.is_complete(2, cycle));

        // Hop 2: Node 2 processes Node 1 and broadcasts to Node 3 and Node 1
        bool n3_ready_to_tx = false;
        for (const auto& pkt : f2) {
            proto::PacketHeader hdr;
            assert(proto::decode_data_header_fast(pkt.data(), pkt.size(), hdr));
            if (r3.feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                             hdr.payload_len, pkt.data() + proto::kHeaderSize, cycle)) {
                n3_ready_to_tx = r3.is_complete(1, cycle) && r3.is_complete(2, cycle);
            }
            (void)r1.feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                               hdr.payload_len, pkt.data() + proto::kHeaderSize, cycle);
        }
        assert(n3_ready_to_tx && r3.digest(2, cycle) != 0ULL);
        assert(r1.is_complete(2, cycle) && !r1.is_complete(3, cycle));

        // Hop 3: Node 3 processes Node 2 and broadcasts to Node 1 and Node 2
        bool n1_cycle_done = false;
        for (const auto& pkt : f3) {
            proto::PacketHeader hdr;
            assert(proto::decode_data_header_fast(pkt.data(), pkt.size(), hdr));
            if (r1.feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                             hdr.payload_len, pkt.data() + proto::kHeaderSize, cycle)) {
                n1_cycle_done = r1.is_complete(2, cycle) && r1.is_complete(3, cycle);
            }
            (void)r2.feed_fast(hdr.node_id, hdr.cycle_id, hdr.frag_index,
                               hdr.payload_len, pkt.data() + proto::kHeaderSize, cycle);
        }
        assert(n1_cycle_done);
        assert(r1.digest(2, cycle) == r3.digest(2, cycle));
        assert(r1.digest(3, cycle) == r2.digest(3, cycle));
    }

    std::cout << "[PASS] test_sequential_relay_pipeline\n";
}

// Проверяет расчет перцентилей гистограммы и фоновую запись строк в CSV-файл.
static void test_histogram_and_csv() {
    Histogram h(5);
    h.record(45, false);
    h.record(125, false);
    h.record(165, false);
    h.record(240, true);
    assert(h.total_count() == 4);
    assert(h.timeout_count() == 1);
    h.print_report(200);

    const std::string path = "test_cycles_tmp.csv";
    {
        AsyncCsvWriter writer(path, 2);
        writer.add(1, 45.5, false);
        writer.add(2, 210.0, true);
        writer.finish();
        assert(writer.dropped_count() == 0);
    }
    std::ifstream in(path);
    assert(in.is_open());
    std::string line;
    int lines = 0;
    while (std::getline(in, line)) {
        ++lines;
    }
    in.close();
    std::remove(path.c_str());
    assert(lines == 3);
    std::cout << "[PASS] test_histogram_and_csv\n";
}

// Выполняет 5000 итераций случайного мутационного фаззинга INI-парсера конфигурации.
static void test_fuzz_config() {
    const char* seeds[] = {
        "",
        "[node]\nnode_id=1\nexpected_nodes=2\n",
        "[exchange]\nnum_cycles=999999999999999\npayload_size=-1\n",
        "====\n[[[]]]\n;comment\n#hash\n",
        "ethertype=0x0100\ndst_mac=bad\nmax_fragment_payload=99999\nbusy_poll_us=-999\n"
    };
    std::vector<std::vector<uint8_t>> corpus;
    for (const char* s : seeds) {
        std::string str(s);
        corpus.emplace_back(str.begin(), str.end());
    }

    std::mt19937 rng(1337);
    for (size_t iter = 0; iter < 5000; ++iter) {
        std::vector<uint8_t> buf = corpus[rng() % corpus.size()];
        const int mutations = 1 + static_cast<int>(rng() % 4);
        for (int m = 0; m < mutations; ++m) {
            const int op = static_cast<int>(rng() % 3);
            if (op == 0 && !buf.empty()) {
                buf[rng() % buf.size()] = static_cast<uint8_t>(rng() & 0xFF);
            } else if (op == 1 && buf.size() < 512) {
                const size_t pos = buf.empty() ? 0 : (rng() % buf.size());
                buf.insert(buf.begin() + static_cast<ptrdiff_t>(pos),
                           static_cast<uint8_t>(rng() & 0xFF));
            } else if (!buf.empty()) {
                buf.erase(buf.begin() + static_cast<ptrdiff_t>(rng() % buf.size()));
            }
        }
        AppConfig cfg;
        std::string err;
        if (load_config_from_buffer(buf.data(), buf.size(), cfg, err)) {
            (void)validate_config(cfg, err);
        }
    }
    std::cout << "[PASS] test_fuzz_config\n";
}

// Запускает все модульные и фаззинг-тесты ядра программы.
int main() {
    test_config();
    test_protocol_and_fragmentation();
    test_neighbor_discovery();
    test_sequential_relay_pipeline();
    test_histogram_and_csv();
    test_fuzz_config();
    std::cout << "All core & fuzz tests passed!\n";
    return 0;
}
