#include "config.hpp"
#include "protocol.hpp"
#include "telemetry.hpp"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <vector>

static void test_config() {
    AppConfig cfg;
    std::string err;
    assert(load_config_from_ini("config.ini", cfg, err));
    assert(validate_config(cfg, err));
    assert(cfg.node_id == 2);
    assert(cfg.expected_nodes == 2);
    assert(cfg.ethertype == 0x88B5);
    assert(cfg.dst_mac == "ff:ff:ff:ff:ff:ff");
    assert(cfg.use_rx_ring == true);
    assert(cfg.num_cycles == 10000);
    assert(cfg.payload_size == 2048);
    assert(cfg.max_fragment_payload == 1400);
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

static void test_protocol_and_fragmentation() {
    std::vector<uint8_t> payload(2048);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);
    }

    std::vector<std::vector<uint8_t>> packets;
    fragment_payload(2, 42, payload.data(), static_cast<uint32_t>(payload.size()), 1400, packets);
    assert(packets.size() == 2);

    ReassemblyBuffer reasm(2048, 1400);
    reasm.prepare_peer(2);
    reasm.prepare_peer(3);

    proto::PacketHeader h1;
    assert(proto::decode_data_header_fast(packets[1].data(), packets[1].size(), h1));
    assert(h1.node_id == 2 && h1.cycle_id == 42 && h1.frag_index == 1 && h1.frag_count == 2);

    proto::PacketHeader timestamp_header{};
    timestamp_header.type = static_cast<uint8_t>(proto::PacketType::HEARTBEAT);
    timestamp_header.node_id = 2;
    timestamp_header.flags = static_cast<uint16_t>(proto::NodeState::SYNCED);
    timestamp_header.timestamp_ns = 123456789012345ULL;
    uint8_t encoded_header[proto::kHeaderSize]{};
    proto::encode_header(timestamp_header, encoded_header);
    proto::PacketHeader decoded_timestamp{};
    assert(proto::decode_header(encoded_header, sizeof(encoded_header), decoded_timestamp));
    assert(!proto::decode_data_header_fast(encoded_header, sizeof(encoded_header), decoded_timestamp));
    assert(decoded_timestamp.timestamp_ns == timestamp_header.timestamp_ns);

    // Out-of-order + duplicate rejection
    assert(!reasm.feed_fragment(h1, packets[1].data() + proto::kHeaderSize, 42));
    assert(!reasm.feed_fragment(h1, packets[1].data() + proto::kHeaderSize, 42));

    // Early arrival of next cycle (cycle 43) before cycle 42 completes!
    std::vector<std::vector<uint8_t>> next_packets;
    fragment_payload(2, 43, payload.data(), static_cast<uint32_t>(payload.size()), 1400, next_packets);
    proto::PacketHeader n0, n1;
    assert(proto::decode_data_header_fast(next_packets[0].data(), next_packets[0].size(), n0));
    assert(proto::decode_data_header_fast(next_packets[1].data(), next_packets[1].size(), n1));
    assert(!reasm.feed_fast(2, 43, n0.frag_index, n0.payload_len,
                            next_packets[0].data() + proto::kHeaderSize, 42));
    assert(reasm.feed_fast(2, 43, n1.frag_index, n1.payload_len,
                           next_packets[1].data() + proto::kHeaderSize, 42));
    assert(reasm.is_complete(2, 43));
    assert(!reasm.is_complete(2, 42));

    // Now finish cycle 42 without disturbing cycle 43
    proto::PacketHeader h0;
    assert(proto::decode_data_header_fast(packets[0].data(), packets[0].size(), h0));
    assert(reasm.feed_fragment(h0, packets[0].data() + proto::kHeaderSize, 42));
    assert(reasm.is_complete(2, 42));
    assert(reasm.is_complete(2, 43));
    assert(std::vector<uint8_t>(reasm.data(2, 42), reasm.data(2, 42) + reasm.size(2, 42)) == payload);
    assert(std::vector<uint8_t>(reasm.data(2, 43), reasm.data(2, 43) + reasm.size(2, 43)) == payload);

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

    assert(process_received_data_stub(2, 42, nullptr, 10) == 0ULL);
    assert(process_received_data_stub(2, 42, reasm.data(2, 42), 0) == 0ULL);
    const uint64_t digest1 = process_received_data_stub(
        2, 42, reasm.data(2, 42), reasm.size(2, 42));
    const uint64_t digest2 = process_received_data_stub(
        2, 42, reasm.data(2, 42), reasm.size(2, 42));
    assert(digest1 == digest2 && digest1 != 0ULL);
    std::vector<uint8_t> modified = payload;
    modified.back() ^= 0x01U;
    assert(process_received_data_stub(2, 42, modified.data(),
                                      static_cast<uint32_t>(modified.size())) != digest1);

    std::cout << "[PASS] test_protocol_and_fragmentation\n";
}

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

    NeighborDiscovery sync_disc(10, 2, 500);
    sync_disc.on_packet(11, proto::NodeState::SYNCED, t0);
    assert(sync_disc.all_expected_synchronized());
    sync_disc.on_packet(11, proto::NodeState::RUNNING, t0 + std::chrono::milliseconds(10));
    assert(sync_disc.all_expected_synchronized());

    std::cout << "[PASS] test_neighbor_discovery\n";
}

static void test_clock_sync_servo() {
    std::mt19937 rng(42);
    constexpr int64_t kOneWayNs = 20000;   // 20 us wire+NIC one-way delay
    constexpr int64_t kPeriodNs = 1000000; // 1000 us period

    // Case 1: Peer starts 45 us EARLY and has a +35 ppm faster crystal (+35 ns/ms)
    // plus random switch queueing spikes up to +40 us.
    {
        ClockSyncServo servo;
        servo.reset(kOneWayNs);
        double true_peer_early_ns = 45000.0; // Peer wakes 45 us before coordinator
        for (int cycle = 0; cycle < 10000; ++cycle) {
            const int64_t coord_lateness_ns = static_cast<int64_t>(rng() % 800);
            // Occasional switch burst delay (70% clean 0..1 us, 30% 5..40 us spike)
            const int64_t switch_queue_ns = (rng() % 10 < 7)
                ? static_cast<int64_t>(rng() % 1000)
                : static_cast<int64_t>(5000 + (rng() % 35000));
            const int64_t rx_minus_sched = static_cast<int64_t>(std::llround(true_peer_early_ns)) +
                                           coord_lateness_ns + kOneWayNs + switch_queue_ns;
            const int64_t adj_ns = servo.observe_and_adjust(rx_minus_sched, coord_lateness_ns);
            // Adding +adj_ns delays peer's next release (reducing early offset), while fast crystal adds +35 ns.
            true_peer_early_ns += 35.0 - static_cast<double>(adj_ns);
            if (cycle > 100) {
                assert(std::fabs(true_peer_early_ns) < 2500.0); // Locked within +/- 2.5 us!
            }
        }
    }

    // Case 2: Peer starts 40 us LATE (clamped by 3 us TX send_prepared time when very late)
    // and has a -35 ppm slower crystal (-35 ns/ms).
    {
        ClockSyncServo servo;
        servo.reset(kOneWayNs);
        double true_peer_early_ns = -40000.0; // Peer wakes 40 us AFTER coordinator
        (void)kPeriodNs;
        for (int cycle = 0; cycle < 10000; ++cycle) {
            const int64_t coord_lateness_ns = static_cast<int64_t>(rng() % 500);
            const int64_t switch_queue_ns = (rng() % 10 < 7)
                ? static_cast<int64_t>(rng() % 1000)
                : static_cast<int64_t>(5000 + (rng() % 25000));
            // If peer woke up so late that packet already arrived before send_prepared (3 us) finished,
            // userspace polls RX at sched + 3000 ns.
            const int64_t raw_arrival = static_cast<int64_t>(std::llround(true_peer_early_ns)) +
                                        coord_lateness_ns + kOneWayNs + switch_queue_ns;
            const int64_t rx_minus_sched = std::max<int64_t>(3000, raw_arrival);
            const int64_t adj_ns = servo.observe_and_adjust(rx_minus_sched, coord_lateness_ns);
            true_peer_early_ns += -35.0 - static_cast<double>(adj_ns);
            if (cycle > 100) {
                assert(std::fabs(true_peer_early_ns) < 2500.0);
            }
        }
    }

    std::cout << "[PASS] test_clock_sync_servo\n";
}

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

int main() {
    test_config();
    test_protocol_and_fragmentation();
    test_neighbor_discovery();
    test_clock_sync_servo();
    test_histogram_and_csv();
    test_fuzz_config();
    std::cout << "All core & fuzz tests passed!\n";
    return 0;
}
