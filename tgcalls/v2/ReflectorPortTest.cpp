#include "v2/ReflectorPort.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "api/async_dns_resolver.h"
#include "rtc_base/async_packet_socket.h"
#include "rtc_base/byte_buffer.h"
#include "rtc_base/byte_order.h"
#include "rtc_base/copy_on_write_buffer.h"
#include "rtc_base/network.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/thread.h"

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

#define CHECK_EQ(a, b)                                                    \
    do {                                                                  \
        auto _a = (a);                                                    \
        auto _b = (b);                                                    \
        if (!(_a == _b)) {                                                \
            std::printf("FAIL %s:%d: %s != %s\n", __FILE__, __LINE__,     \
                        #a, #b);                                          \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

struct SentDatagram {
    std::vector<uint8_t> bytes;
    rtc::SocketAddress destination;
    rtc::PacketOptions options;
};

class FakeAsyncPacketSocket : public rtc::AsyncPacketSocket {
public:
    explicit FakeAsyncPacketSocket(const rtc::SocketAddress& local_addr)
        : local_addr_(local_addr) {}

    rtc::SocketAddress GetLocalAddress() const override { return local_addr_; }
    rtc::SocketAddress GetRemoteAddress() const override { return remote_addr_; }

    int Send(const void* pv, size_t cb, const rtc::PacketOptions& options) override {
        return SendTo(pv, cb, remote_addr_, options);
    }

    int SendTo(const void* pv,
               size_t cb,
               const rtc::SocketAddress& addr,
               const rtc::PacketOptions& options) override {
        SentDatagram d;
        const auto* bytes = static_cast<const uint8_t*>(pv);
        d.bytes.assign(bytes, bytes + cb);
        d.destination = addr;
        d.options = options;
        sent_.push_back(std::move(d));
        return static_cast<int>(cb);
    }

    int Close() override { return 0; }
    State GetState() const override { return STATE_BOUND; }
    int GetOption(rtc::Socket::Option, int*) override { return 0; }
    int SetOption(rtc::Socket::Option, int) override { return 0; }
    int GetError() const override { return 0; }
    void SetError(int) override {}

    const std::vector<SentDatagram>& sent() const { return sent_; }
    void clear_sent() { sent_.clear(); }

private:
    rtc::SocketAddress local_addr_;
    rtc::SocketAddress remote_addr_;
    std::vector<SentDatagram> sent_;
};

class FakeAsyncDnsResolverResult : public webrtc::AsyncDnsResolverResult {
public:
    void set_resolved(const rtc::SocketAddress& addr) {
        resolved_ = addr;
        error_ = 0;
    }

    bool GetResolvedAddress(int /*family*/, rtc::SocketAddress* addr) const override {
        if (error_ != 0) {
            return false;
        }
        *addr = resolved_;
        return true;
    }

    int GetError() const override { return error_; }

private:
    rtc::SocketAddress resolved_;
    int error_ = -1;
};

class FakeAsyncDnsResolver : public webrtc::AsyncDnsResolverInterface {
public:
    void Start(const rtc::SocketAddress& /*addr*/,
               absl::AnyInvocable<void()> callback) override {
        callback_ = std::move(callback);
    }

    void Start(const rtc::SocketAddress& /*addr*/,
               int /*family*/,
               absl::AnyInvocable<void()> callback) override {
        callback_ = std::move(callback);
    }

    const webrtc::AsyncDnsResolverResult& result() const override {
        return result_;
    }

    void Complete(const rtc::SocketAddress& resolved_addr) {
        result_.set_resolved(resolved_addr);
        if (callback_) {
            auto cb = std::move(callback_);
            cb();
        }
    }

private:
    FakeAsyncDnsResolverResult result_;
    absl::AnyInvocable<void()> callback_;
};

class FakePacketSocketFactory : public rtc::PacketSocketFactory {
public:
    rtc::AsyncPacketSocket* CreateUdpSocket(const rtc::SocketAddress& local_address,
                                            uint16_t /*min_port*/,
                                            uint16_t /*max_port*/) override {
        auto* sock = new FakeAsyncPacketSocket(local_address);
        last_udp_socket_ = sock;
        return sock;
    }

    rtc::AsyncListenSocket* CreateServerTcpSocket(const rtc::SocketAddress&,
                                                  uint16_t,
                                                  uint16_t,
                                                  int) override {
        return nullptr;
    }

    rtc::AsyncPacketSocket* CreateClientTcpSocket(const rtc::SocketAddress&,
                                                  const rtc::SocketAddress&,
                                                  const rtc::ProxyInfo&,
                                                  const std::string&,
                                                  const rtc::PacketSocketTcpOptions&) override {
        return nullptr;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() override {
        auto resolver = std::make_unique<FakeAsyncDnsResolver>();
        last_resolver_ = resolver.get();
        return resolver;
    }

    FakeAsyncDnsResolver* last_resolver() const { return last_resolver_; }
    FakeAsyncPacketSocket* last_udp_socket() const { return last_udp_socket_; }

private:
    FakeAsyncDnsResolver* last_resolver_ = nullptr;
    FakeAsyncPacketSocket* last_udp_socket_ = nullptr;
};

struct DispatchedPacket {
    std::vector<uint8_t> payload;
    rtc::SocketAddress source_address;
    int64_t arrival_time_us = -1;
    cricket::ProtocolType proto = cricket::PROTO_UDP;
};

class TestReflectorPort : public tgcalls::ReflectorPort {
public:
    TestReflectorPort(const cricket::CreateRelayPortArgs& args,
                      rtc::SocketFactory* underlying_socket_factory,
                      rtc::AsyncPacketSocket* socket,
                      uint8_t serverId,
                      int server_priority,
                      bool standaloneReflectorMode,
                      uint32_t standaloneReflectorRoleId,
                      bool resolveRemoteCandidateIp)
        : tgcalls::ReflectorPort(args,
                                 underlying_socket_factory,
                                 socket,
                                 serverId,
                                 server_priority,
                                 standaloneReflectorMode,
                                 standaloneReflectorRoleId,
                                 resolveRemoteCandidateIp) {}

    const std::vector<DispatchedPacket>& dispatched() const { return dispatched_; }
    void clear_dispatched() { dispatched_.clear(); }

protected:
    void DispatchPacket(const rtc::ReceivedPacket& packet,
                        cricket::ProtocolType proto) override {
        DispatchedPacket d;
        d.payload.assign(packet.payload().begin(), packet.payload().end());
        d.source_address = packet.source_address();
        d.arrival_time_us = packet.arrival_time().has_value()
                                ? packet.arrival_time()->us_or(-1)
                                : -1;
        d.proto = proto;
        dispatched_.push_back(std::move(d));
    }

private:
    std::vector<DispatchedPacket> dispatched_;
};

// Reference implementation matching the original ByteBufferWriter framing.
std::vector<uint8_t> ReferenceFrameSendTo(const std::vector<uint8_t>& peer_tag_prefix,
                                          uint32_t resolved_peer_tag,
                                          uint32_t random_tag,
                                          const uint8_t* payload,
                                          size_t payload_size) {
    rtc::ByteBufferWriter writer;
    writer.WriteBytes(peer_tag_prefix.data(), peer_tag_prefix.size());
    writer.WriteBytes(reinterpret_cast<const uint8_t*>(&resolved_peer_tag), 4);
    writer.WriteBytes(reinterpret_cast<const uint8_t*>(&random_tag), 4);
    writer.WriteUInt32(static_cast<uint32_t>(payload_size));
    if (payload_size > 0) {
        writer.WriteBytes(payload, payload_size);
    }
    while (writer.Length() % 4 != 0) {
        writer.WriteUInt8(0);
    }
    const auto* data = reinterpret_cast<const uint8_t*>(writer.Data());
    return std::vector<uint8_t>(data, data + writer.Length());
}

std::vector<uint8_t> BuildIncomingReflectorPacket(const std::vector<uint8_t>& peer_tag_prefix_12,
                                                  uint32_t dest_tag,
                                                  uint32_t sender_tag,
                                                  const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> buf;
    buf.reserve(16 + 4 + 4 + payload.size());
    buf.insert(buf.end(), peer_tag_prefix_12.begin(), peer_tag_prefix_12.end());
    const auto* dest_bytes = reinterpret_cast<const uint8_t*>(&dest_tag);
    buf.insert(buf.end(), dest_bytes, dest_bytes + 4);
    const auto* sender_bytes = reinterpret_cast<const uint8_t*>(&sender_tag);
    buf.insert(buf.end(), sender_bytes, sender_bytes + 4);
    const uint32_t net_size = rtc::HostToNetwork32(static_cast<uint32_t>(payload.size()));
    const auto* size_bytes = reinterpret_cast<const uint8_t*>(&net_size);
    buf.insert(buf.end(), size_bytes, size_bytes + 4);
    buf.insert(buf.end(), payload.begin(), payload.end());
    return buf;
}

struct PortFixture {
    rtc::AutoThread thread;
    FakePacketSocketFactory socket_factory;
    rtc::Network network;
    cricket::RelayServerConfig config;
    cricket::ProtocolAddress server_address;
    std::unique_ptr<FakeAsyncPacketSocket> shared_socket;
    std::unique_ptr<TestReflectorPort> port;

    PortFixture(const std::string& hex_password,
                uint8_t server_id,
                uint32_t role_id,
                const rtc::SocketAddress& server_sock_addr)
        : network("eth0", "eth0", rtc::IPAddress(0x7f000001u), 8),
          server_address(server_sock_addr, cricket::PROTO_UDP),
          shared_socket(std::make_unique<FakeAsyncPacketSocket>(
              rtc::SocketAddress("127.0.0.1", 40000))) {
        network.AddIP(rtc::InterfaceAddress(rtc::IPAddress(0x7f000001u)));
        config.credentials.username = "reflector";
        config.credentials.password = hex_password;

        cricket::CreateRelayPortArgs args;
        args.network_thread = &thread;
        args.socket_factory = &socket_factory;
        args.network = &network;
        args.username = "ufrag";
        args.password = "pwd";
        args.server_address = &server_address;
        args.config = &config;

        port = std::make_unique<TestReflectorPort>(
            args,
            nullptr,
            shared_socket.get(),
            server_id,
            0,
            /*standaloneReflectorMode=*/true,
            /*standaloneReflectorRoleId=*/role_id,
            /*resolveRemoteCandidateIp=*/false);
    }
};

void TestSendToWireByteParityAndPadding() {
    // 16-byte peer tag hex (first 12 bytes used as prefix, last 4 replaced by randomTag_).
    const std::string hex_password = "0102030405060708090a0b0c0d0e0f10";
    const std::vector<uint8_t> expected_prefix = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    const uint8_t server_id = 7;
    const uint32_t local_tag = 0x11223344u;
    const uint32_t remote_tag = 0x55667788u;

    PortFixture f(hex_password, server_id, local_tag,
                  rtc::SocketAddress("91.108.13.2", 599));

    const std::string dest_host =
        "reflector-7-" + std::to_string(remote_tag) + ".reflector";
    rtc::SocketAddress dest_addr(dest_host, 599);

    // Cover 0, 1, 2, and 3-byte padding plus empty payload and >1536-byte payload.
    const std::vector<size_t> sizes = {0, 1, 2, 3, 4, 5, 6, 7, 8, 1200, 1512, 1513, 2048};
    for (size_t sz : sizes) {
        std::vector<uint8_t> payload(sz);
        for (size_t i = 0; i < sz; ++i) {
            payload[i] = static_cast<uint8_t>((i * 31 + 17) & 0xff);
        }

        f.shared_socket->clear_sent();
        rtc::PacketOptions opts;
        int ret = f.port->SendTo(sz > 0 ? payload.data() : nullptr, sz, dest_addr, opts, true);

        CHECK_EQ(ret, static_cast<int>(sz));
        CHECK_EQ(f.shared_socket->sent().size(), size_t{1});

        const auto& sent = f.shared_socket->sent()[0];
        const auto expected = ReferenceFrameSendTo(
            expected_prefix, remote_tag, local_tag,
            sz > 0 ? payload.data() : nullptr, sz);

        CHECK_EQ(sent.bytes.size(), expected.size());
        CHECK_TRUE(sent.bytes == expected);
        CHECK_EQ(sent.bytes.size() % 4, size_t{0});
        CHECK_EQ(sent.options.info_signaled_after_sent.turn_overhead_bytes,
                 expected.size() - sz);
    }
}

void TestSendToFallbackNon16BytePeerTag() {
    // Non-16-byte rawPeerTag triggers the 20-byte fallback (16 zero bytes + 4 randomTag_).
    const std::string short_hex = "aabbccdd";
    const std::vector<uint8_t> expected_prefix(16, 0x00);
    const uint8_t server_id = 3;
    const uint32_t local_tag = 0xdeadbeefu;
    const uint32_t remote_tag = 424242u;

    PortFixture f(short_hex, server_id, local_tag,
                  rtc::SocketAddress("91.108.13.2", 599));

    rtc::SocketAddress dest_addr("reflector-3-424242.reflector", 599);

    for (size_t sz : {size_t{0}, size_t{1}, size_t{2}, size_t{3}, size_t{4}}) {
        std::vector<uint8_t> payload(sz, 0x5a);
        f.shared_socket->clear_sent();
        rtc::PacketOptions opts;
        int ret = f.port->SendTo(sz > 0 ? payload.data() : nullptr, sz, dest_addr, opts, true);

        CHECK_EQ(ret, static_cast<int>(sz));
        CHECK_EQ(f.shared_socket->sent().size(), size_t{1});

        const auto& sent = f.shared_socket->sent()[0];
        const auto expected = ReferenceFrameSendTo(
            expected_prefix, remote_tag, local_tag,
            sz > 0 ? payload.data() : nullptr, sz);

        CHECK_TRUE(sent.bytes == expected);
        CHECK_EQ(sent.options.info_signaled_after_sent.turn_overhead_bytes,
                 expected.size() - sz);
    }
}

void TestSendToRejectsInvalidHostnamesAndSwitchesPeers() {
    const std::string hex_password = "0102030405060708090a0b0c0d0e0f10";
    const std::vector<uint8_t> expected_prefix = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    PortFixture f(hex_password, 5, 100u, rtc::SocketAddress("91.108.13.2", 599));

    const uint8_t payload[5] = {1, 2, 3, 4, 5};
    rtc::PacketOptions opts;

    // Wrong server id prefix.
    CHECK_EQ(f.port->SendTo(payload, sizeof(payload),
                            rtc::SocketAddress("reflector-6-123.reflector", 599), opts, true),
             -1);
    // Wrong suffix.
    CHECK_EQ(f.port->SendTo(payload, sizeof(payload),
                            rtc::SocketAddress("reflector-5-123.invalid", 599), opts, true),
             -1);
    // Zero peer tag.
    CHECK_EQ(f.port->SendTo(payload, sizeof(payload),
                            rtc::SocketAddress("reflector-5-0.reflector", 599), opts, true),
             -1);
    // Non-numeric peer tag.
    CHECK_EQ(f.port->SendTo(payload, sizeof(payload),
                            rtc::SocketAddress("reflector-5-notanumber.reflector", 599), opts, true),
             -1);
    CHECK_EQ(f.shared_socket->sent().size(), size_t{0});

    // Switch between two valid peers (exercises 1-entry cache hit, map hit, and miss).
    const uint32_t peer_a = 11111u;
    const uint32_t peer_b = 22222u;
    rtc::SocketAddress addr_a("reflector-5-11111.reflector", 599);
    rtc::SocketAddress addr_b("reflector-5-22222.reflector", 599);

    const std::vector<std::pair<rtc::SocketAddress, uint32_t>> sequence = {
        {addr_a, peer_a},
        {addr_a, peer_a},
        {addr_b, peer_b},
        {addr_b, peer_b},
        {addr_a, peer_a},
    };
    for (const auto& step : sequence) {
        f.shared_socket->clear_sent();
        CHECK_EQ(f.port->SendTo(payload, sizeof(payload), step.first, opts, true),
                 static_cast<int>(sizeof(payload)));
        CHECK_EQ(f.shared_socket->sent().size(), size_t{1});
        CHECK_TRUE(f.shared_socket->sent()[0].bytes ==
                   ReferenceFrameSendTo(expected_prefix, step.second, 100u,
                                        payload, sizeof(payload)));
    }
}

void TestHandleIncomingPacketAddressParityAndSpecialPackets() {
    const std::string hex_password = "0102030405060708090a0b0c0d0e0f10";
    const std::vector<uint8_t> prefix = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    const rtc::SocketAddress server_addr("91.108.13.2", 599);
    PortFixture f(hex_password, 9, 777u, server_addr);

    const std::vector<uint8_t> payload = {0xde, 0xad, 0xbe, 0xef, 0x42};

    // Normal packet + repeat (1-entry cache hit) + senderTag == 0 edge case.
    for (uint32_t sender_tag : {uint32_t{123456}, uint32_t{123456}, uint32_t{0}, uint32_t{0}, uint32_t{123456}}) {
        f.port->clear_dispatched();
        auto raw = BuildIncomingReflectorPacket(prefix, 777u, sender_tag, payload);
        auto pkt = rtc::ReceivedPacket::CreateFromLegacy(raw.data(), raw.size(), 987654, server_addr);
        CHECK_TRUE(f.port->HandleIncomingPacket(f.shared_socket.get(), pkt));
        CHECK_EQ(f.port->dispatched().size(), size_t{1});

        const auto& d = f.port->dispatched()[0];
        const std::string expected_host =
            "reflector-9-" + std::to_string(sender_tag) + ".reflector";
        CHECK_EQ(d.source_address.hostname(), expected_host);
        CHECK_EQ(d.source_address.port(), server_addr.port());
        CHECK_TRUE(d.source_address.ipaddr() == server_addr.ipaddr());
        CHECK_EQ(d.arrival_time_us, int64_t{987654});
        CHECK_TRUE(d.payload == payload);
    }
    CHECK_EQ(f.port->incoming_address_cache_size_for_testing(), size_t{2});

    // Special 0xff 12-byte packet must NOT be dispatched as data.
    f.port->clear_dispatched();
    std::vector<uint8_t> special(16 + 12 + 8, 0xff);
    std::memcpy(special.data(), prefix.data(), 12);
    auto special_pkt = rtc::ReceivedPacket::CreateFromLegacy(
        special.data(), special.size(), 1000, server_addr);
    CHECK_TRUE(f.port->HandleIncomingPacket(f.shared_socket.get(), special_pkt));
    CHECK_EQ(f.port->dispatched().size(), size_t{0});
}

void TestIncomingAddressCacheBound() {
    const std::string hex_password = "0102030405060708090a0b0c0d0e0f10";
    const std::vector<uint8_t> prefix = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    const rtc::SocketAddress server_addr("91.108.13.2", 599);
    PortFixture f(hex_password, 4, 500u, server_addr);

    const std::vector<uint8_t> payload = {1, 2, 3, 4};

    // Send packets from 100 distinct senderTags: map must stay capped at 64.
    for (uint32_t tag = 1; tag <= 100; ++tag) {
        f.port->clear_dispatched();
        auto raw = BuildIncomingReflectorPacket(prefix, 500u, tag, payload);
        auto pkt = rtc::ReceivedPacket::CreateFromLegacy(raw.data(), raw.size(), 1000, server_addr);
        CHECK_TRUE(f.port->HandleIncomingPacket(f.shared_socket.get(), pkt));
        CHECK_EQ(f.port->dispatched().size(), size_t{1});

        const auto& d = f.port->dispatched()[0];
        CHECK_EQ(d.source_address.hostname(),
                 "reflector-4-" + std::to_string(tag) + ".reflector");
        CHECK_EQ(d.source_address.port(), server_addr.port());
        CHECK_TRUE(d.source_address.ipaddr() == server_addr.ipaddr());
        CHECK_TRUE(f.port->incoming_address_cache_size_for_testing() <= size_t{64});
    }
    CHECK_EQ(f.port->incoming_address_cache_size_for_testing(), size_t{64});

    // Repeat tag 100 (outside the 64-entry map, hit by 1-entry cache) and tag 1 (in map).
    for (uint32_t tag : {uint32_t{100}, uint32_t{1}}) {
        f.port->clear_dispatched();
        auto raw = BuildIncomingReflectorPacket(prefix, 500u, tag, payload);
        auto pkt = rtc::ReceivedPacket::CreateFromLegacy(raw.data(), raw.size(), 2000, server_addr);
        CHECK_TRUE(f.port->HandleIncomingPacket(f.shared_socket.get(), pkt));
        CHECK_EQ(f.port->dispatched().size(), size_t{1});
        CHECK_EQ(f.port->dispatched()[0].source_address.hostname(),
                 "reflector-4-" + std::to_string(tag) + ".reflector");
    }
    CHECK_EQ(f.port->incoming_address_cache_size_for_testing(), size_t{64});
}

void TestResolveTurnAddressClearsIncomingAddressCache() {
    const std::string hex_password = "0102030405060708090a0b0c0d0e0f10";
    const std::vector<uint8_t> prefix = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    // Start with an unresolved hostname address so PrepareAddress triggers ResolveTurnAddress.
    const rtc::SocketAddress unresolved_addr("reflector.example.org", 599);
    PortFixture f(hex_password, 2, 900u, unresolved_addr);

    const std::vector<uint8_t> payload = {9, 8, 7, 6};

    // Populate the incoming cache while server_address_ is unresolved_addr.
    auto raw = BuildIncomingReflectorPacket(prefix, 900u, 333u, payload);
    auto pkt_before = rtc::ReceivedPacket::CreateFromLegacy(
        raw.data(), raw.size(), 1000, unresolved_addr);
    CHECK_TRUE(f.port->HandleIncomingPacket(f.shared_socket.get(), pkt_before));
    CHECK_EQ(f.port->incoming_address_cache_size_for_testing(), size_t{1});

    // Trigger DNS resolution and complete it with a new resolved IP.
    f.port->PrepareAddress();
    CHECK_TRUE(f.socket_factory.last_resolver() != nullptr);

    const rtc::SocketAddress resolved_addr("127.0.0.1", 599);
    f.socket_factory.last_resolver()->Complete(resolved_addr);

    // Cache must have been cleared when server_address_.address updated.
    CHECK_EQ(f.port->incoming_address_cache_size_for_testing(), size_t{0});

    // Next packet for the same senderTag must carry the new resolved IP.
    f.port->clear_dispatched();
    auto pkt_after = rtc::ReceivedPacket::CreateFromLegacy(
        raw.data(), raw.size(), 2000, resolved_addr);
    CHECK_TRUE(f.port->HandleIncomingPacket(f.shared_socket.get(), pkt_after));
    CHECK_EQ(f.port->dispatched().size(), size_t{1});
    CHECK_EQ(f.port->dispatched()[0].source_address.hostname(),
             std::string("reflector-2-333.reflector"));
    CHECK_TRUE(f.port->dispatched()[0].source_address.ipaddr() == resolved_addr.ipaddr());
    CHECK_EQ(f.port->incoming_address_cache_size_for_testing(), size_t{1});
}

}  // namespace

int main() {
    TestSendToWireByteParityAndPadding();
    TestSendToFallbackNon16BytePeerTag();
    TestSendToRejectsInvalidHostnamesAndSwitchesPeers();
    TestHandleIncomingPacketAddressParityAndSpecialPackets();
    TestIncomingAddressCacheBound();
    TestResolveTurnAddressClearsIncomingAddressCache();

    if (g_failures > 0) {
        std::printf("FAILED: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS: all ReflectorPort tests succeeded\n");
    return 0;
}
