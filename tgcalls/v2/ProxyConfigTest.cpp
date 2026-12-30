#include "ProxyConfig.h"
#include "v2/RawTcpSocket.h"
#include "v2/ReflectorPort.h"
#include "v2/Socks5Socket.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "api/async_dns_resolver.h"
#include "api/candidate.h"
#include "p2p/client/basic_port_allocator.h"
#include "rtc_base/async_packet_socket.h"
#include "rtc_base/byte_order.h"
#include "rtc_base/network.h"
#include "rtc_base/socket.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/socket_factory.h"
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

class FakeTcpSocket : public rtc::Socket {
public:
    explicit FakeTcpSocket(const rtc::SocketAddress &local_addr = rtc::SocketAddress("127.0.0.1", 50000))
        : local_addr_(local_addr) {}

    rtc::SocketAddress GetLocalAddress() const override { return local_addr_; }
    rtc::SocketAddress GetRemoteAddress() const override { return connected_addr_; }

    int Bind(const rtc::SocketAddress &addr) override {
        local_addr_ = addr;
        return 0;
    }

    int Connect(const rtc::SocketAddress &addr) override {
        connect_calls_++;
        connected_addr_ = addr;
        if (fail_connect_) {
            error_ = ECONNREFUSED;
            state_ = CS_CLOSED;
            return -1;
        }
        state_ = CS_CONNECTING;
        return 0;
    }

    int Send(const void *pv, size_t cb) override {
        if (closed_) {
            error_ = EPIPE;
            return -1;
        }
        if (max_send_chunk_ > 0 && cb > max_send_chunk_) {
            cb = max_send_chunk_;
        }
        const auto *bytes = static_cast<const uint8_t *>(pv);
        sent_.insert(sent_.end(), bytes, bytes + cb);
        return static_cast<int>(cb);
    }

    int SendTo(const void *pv, size_t cb, const rtc::SocketAddress &) override {
        return Send(pv, cb);
    }

    int Recv(void *pv, size_t cb, int64_t *timestamp) override {
        if (timestamp) {
            *timestamp = 0;
        }
        if (recv_queue_.empty()) {
            if (eof_on_empty_) {
                return 0;
            }
            error_ = EWOULDBLOCK;
            return -1;
        }
        size_t n = 0;
        auto *out = static_cast<uint8_t *>(pv);
        while (n < cb && !recv_queue_.empty()) {
            out[n++] = recv_queue_.front();
            recv_queue_.pop_front();
        }
        return static_cast<int>(n);
    }

    int RecvFrom(void *pv, size_t cb, rtc::SocketAddress *paddr, int64_t *timestamp) override {
        if (paddr) {
            *paddr = connected_addr_;
        }
        return Recv(pv, cb, timestamp);
    }

    int Listen(int) override { return 0; }
    rtc::Socket *Accept(rtc::SocketAddress *) override { return nullptr; }

    int Close() override {
        closed_ = true;
        state_ = CS_CLOSED;
        return 0;
    }

    int GetError() const override { return error_; }
    void SetError(int error) override { error_ = error; }
    ConnState GetState() const override { return state_; }
    int GetOption(Option, int *value) override {
        if (value) *value = 0;
        return 0;
    }
    int SetOption(Option, int) override { return 0; }

    // Test drivers
    void TriggerConnected() {
        state_ = CS_CONNECTED;
        SignalConnectEvent(this);
    }

    void FeedBytes(const std::vector<uint8_t> &bytes) {
        for (uint8_t b : bytes) {
            recv_queue_.push_back(b);
        }
        SignalReadEvent(this);
    }

    void TriggerWrite() {
        SignalWriteEvent(this);
    }

    void TriggerClose(int err) {
        closed_ = true;
        state_ = CS_CLOSED;
        error_ = err;
        SignalCloseEvent(this, err);
    }

    void set_max_send_chunk(size_t chunk) { max_send_chunk_ = chunk; }
    void set_fail_connect(bool v) { fail_connect_ = v; }
    void set_eof_on_empty(bool v) { eof_on_empty_ = v; }

    const std::vector<uint8_t> &sent() const { return sent_; }
    void clear_sent() { sent_.clear(); }
    int connect_calls() const { return connect_calls_; }
    const rtc::SocketAddress &connected_addr() const { return connected_addr_; }
    bool is_closed() const { return closed_; }
    size_t pending_recv_bytes() const { return recv_queue_.size(); }

private:
    rtc::SocketAddress local_addr_;
    rtc::SocketAddress connected_addr_;
    ConnState state_ = CS_CLOSED;
    int error_ = 0;
    bool closed_ = false;
    bool fail_connect_ = false;
    bool eof_on_empty_ = false;
    size_t max_send_chunk_ = 0;
    int connect_calls_ = 0;
    std::vector<uint8_t> sent_;
    std::deque<uint8_t> recv_queue_;
};

class FakeUnderlyingSocketFactory : public rtc::SocketFactory {
public:
    rtc::Socket *CreateSocket(int /*family*/, int /*type*/) override {
        auto *sock = new FakeTcpSocket(rtc::SocketAddress("127.0.0.1", 51234));
        last_socket_ = sock;
        created_count_++;
        return sock;
    }

    FakeTcpSocket *last_socket() const { return last_socket_; }
    int created_count() const { return created_count_; }

private:
    FakeTcpSocket *last_socket_ = nullptr;
    int created_count_ = 0;
};

class FakeAsyncDnsResolver : public webrtc::AsyncDnsResolverInterface {
public:
    void Start(const rtc::SocketAddress &, absl::AnyInvocable<void()>) override {
        started_ = true;
    }
    void Start(const rtc::SocketAddress &, int, absl::AnyInvocable<void()>) override {
        started_ = true;
    }
    const webrtc::AsyncDnsResolverResult &result() const override {
        return result_;
    }
    bool started() const { return started_; }

private:
    class EmptyResult : public webrtc::AsyncDnsResolverResult {
    public:
        bool GetResolvedAddress(int, rtc::SocketAddress *) const override { return false; }
        int GetError() const override { return -1; }
    };
    EmptyResult result_;
    bool started_ = false;
};

class FakePacketSocketFactory : public rtc::PacketSocketFactory {
public:
    rtc::AsyncPacketSocket *CreateUdpSocket(const rtc::SocketAddress &, uint16_t, uint16_t) override {
        return nullptr;
    }
    rtc::AsyncListenSocket *CreateServerTcpSocket(const rtc::SocketAddress &, uint16_t, uint16_t, int) override {
        return nullptr;
    }
    rtc::AsyncPacketSocket *CreateClientTcpSocket(const rtc::SocketAddress &,
                                                  const rtc::SocketAddress &,
                                                  const rtc::ProxyInfo &,
                                                  const std::string &,
                                                  const rtc::PacketSocketTcpOptions &) override {
        return nullptr;
    }
    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() override {
        dns_resolver_created_count_++;
        return std::make_unique<FakeAsyncDnsResolver>();
    }

    int dns_resolver_created_count() const { return dns_resolver_created_count_; }

private:
    int dns_resolver_created_count_ = 0;
};

struct SignalRecorder : public sigslot::has_slots<> {
    int connect_count = 0;
    int close_count = 0;
    int last_close_error = 0;
    int read_count = 0;

    void OnConnect(rtc::Socket *) { connect_count++; }
    void OnClose(rtc::Socket *, int err) {
        close_count++;
        last_close_error = err;
    }
    void OnRead(rtc::Socket *) { read_count++; }
};

void TestApplyProxyToPortAllocator() {
    rtc::BasicNetworkManager net_mgr(nullptr, nullptr);
    FakePacketSocketFactory sock_factory;
    cricket::BasicPortAllocator allocator(&net_mgr, &sock_factory, nullptr, nullptr);

    allocator.set_flags(cricket::PORTALLOCATOR_ENABLE_IPV6);
    allocator.SetCandidateFilter(cricket::CF_ALL);

    tgcalls::Proxy proxy;
    proxy.host = "127.0.0.1";
    proxy.port = 1080;
    proxy.login = "alice";
    proxy.password = "s3cr3t!";

    tgcalls::applyProxyToPortAllocator(&allocator, proxy);

    // Verify set_proxy wiring
    CHECK_EQ(allocator.user_agent(), std::string("t/1.0"));
    CHECK_EQ(allocator.proxy().type, rtc::ProxyType::PROXY_SOCKS5);
    CHECK_EQ(allocator.proxy().address.hostname(), std::string("127.0.0.1"));
    CHECK_EQ(allocator.proxy().address.port(), uint16_t{1080});
    CHECK_EQ(allocator.proxy().username, std::string("alice"));
    CHECK_EQ(allocator.proxy().password.GetLength(), proxy.password.size());

    std::string round_trip(allocator.proxy().password.GetLength(), '\0');
    allocator.proxy().password.CopyTo(&round_trip[0], false);
    CHECK_EQ(round_trip, proxy.password);

    std::vector<unsigned char> raw_bytes;
    allocator.proxy().password.CopyRawTo(&raw_bytes);
    CHECK_EQ(std::string(raw_bytes.begin(), raw_bytes.end()), proxy.password);

    // Verify allocator flags
    const uint32_t flags = allocator.flags();
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_UDP) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_STUN) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION) != 0);

    // Verify candidate filter strips CF_HOST and CF_REFLEXIVE while keeping CF_RELAY
    const uint32_t filter = allocator.candidate_filter();
    CHECK_TRUE((filter & cricket::CF_HOST) == 0);
    CHECK_TRUE((filter & cricket::CF_REFLEXIVE) == 0);
    CHECK_TRUE((filter & cricket::CF_RELAY) != 0);
}

void TestIceTransportsOverrideAndTurnUrlMapping() {
    // kRelay override even when _enableP2P == true
    CHECK_TRUE(tgcalls::shouldUseAllIceTransports(/*enableP2P=*/true, /*hasProxy=*/false));
    CHECK_TRUE(!tgcalls::shouldUseAllIceTransports(/*enableP2P=*/true, /*hasProxy=*/true));
    CHECK_TRUE(!tgcalls::shouldUseAllIceTransports(/*enableP2P=*/false, /*hasProxy=*/false));
    CHECK_TRUE(!tgcalls::shouldUseAllIceTransports(/*enableP2P=*/false, /*hasProxy=*/true));

    // TURN URL mapping with ?transport=tcp
    rtc::SocketAddress v4("91.108.13.2", 3478);
    CHECK_EQ(tgcalls::buildTurnServerUrl(v4, 3478, false), std::string("turn:91.108.13.2:3478"));
    CHECK_EQ(tgcalls::buildTurnServerUrl(v4, 3478, true), std::string("turn:91.108.13.2:3478?transport=tcp"));

    rtc::SocketAddress host("turn.example.org", 443);
    CHECK_EQ(tgcalls::buildTurnServerUrl(host, 443, true), std::string("turn:turn.example.org:443?transport=tcp"));
}

void TestLegacyCandidateFiltering() {
    cricket::Candidate host_cand;
    host_cand.set_type(cricket::LOCAL_PORT_TYPE);

    cricket::Candidate srflx_cand;
    srflx_cand.set_type(cricket::STUN_PORT_TYPE);

    cricket::Candidate prflx_cand;
    prflx_cand.set_type(cricket::PRFLX_PORT_TYPE);

    cricket::Candidate relay_cand;
    relay_cand.set_type(cricket::RELAY_PORT_TYPE);

    // Without proxy: all allowed
    CHECK_TRUE(tgcalls::shouldAllowCandidateWithProxy(host_cand, false));
    CHECK_TRUE(tgcalls::shouldAllowCandidateWithProxy(srflx_cand, false));
    CHECK_TRUE(tgcalls::shouldAllowCandidateWithProxy(prflx_cand, false));
    CHECK_TRUE(tgcalls::shouldAllowCandidateWithProxy(relay_cand, false));

    // With proxy: only relay allowed
    CHECK_TRUE(!tgcalls::shouldAllowCandidateWithProxy(host_cand, true));
    CHECK_TRUE(!tgcalls::shouldAllowCandidateWithProxy(srflx_cand, true));
    CHECK_TRUE(!tgcalls::shouldAllowCandidateWithProxy(prflx_cand, true));
    CHECK_TRUE(tgcalls::shouldAllowCandidateWithProxy(relay_cand, true));
}

void TestSocks5AuthAndAtyp03RemoteDnsWithRawTcpSocket() {
    auto *fake_tcp = new FakeTcpSocket();
    fake_tcp->set_max_send_chunk(3); // Exercise partial writes during handshake

    const rtc::SocketAddress dest("reflector.example.org", 599);
    const rtc::SocketAddress proxy_addr("127.0.0.1", 1080);

    auto *socks = new tgcalls::Socks5ClientSocket(fake_tcp, dest, "user1", "pass2");
    CHECK_EQ(socks->Connect(proxy_addr), 0);
    CHECK_EQ(fake_tcp->connect_calls(), 1);
    CHECK_EQ(fake_tcp->connected_addr().hostname(), std::string("127.0.0.1"));
    CHECK_EQ(fake_tcp->connected_addr().port(), uint16_t{1080});
    CHECK_EQ(socks->GetState(), rtc::Socket::CS_CONNECTING);
    CHECK_EQ(socks->GetRemoteAddress().hostname(), std::string("reflector.example.org"));
    CHECK_EQ(socks->GetRemoteAddress().port(), uint16_t{599});

    // Wrap in RawTcpSocket to verify MTProto prologue is NOT sent before SOCKS5 completes
    rtc::RawTcpSocket raw_tcp(socks);
    int raw_connect_events = 0;
    std::vector<std::vector<uint8_t>> received_packets;

    struct RawListener : public sigslot::has_slots<> {
        explicit RawListener(int *c) : connects(c) {}
        int *connects;
        void OnConnect(rtc::AsyncPacketSocket *) { (*connects)++; }
    } listener(&raw_connect_events);

    raw_tcp.SignalConnect.connect(&listener, &RawListener::OnConnect);
    raw_tcp.RegisterReceivedPacketCallback(
        [&](rtc::AsyncPacketSocket *, const rtc::ReceivedPacket &pkt) {
            received_packets.emplace_back(pkt.payload().begin(), pkt.payload().end());
        });

    // 1. Underlying TCP connects -> SOCKS5 sends greeting [0x05, 0x02, 0x00, 0x02]
    fake_tcp->TriggerConnected();
    // Drain partial writes
    fake_tcp->TriggerWrite();
    const std::vector<uint8_t> expected_greeting = {0x05, 0x02, 0x00, 0x02};
    CHECK_TRUE(fake_tcp->sent() == expected_greeting);
    CHECK_EQ(raw_connect_events, 0);
    fake_tcp->clear_sent();

    // 2. Proxy selects RFC 1929 username/password auth [0x05, 0x02] (1 byte at a time)
    fake_tcp->FeedBytes({0x05});
    CHECK_TRUE(fake_tcp->sent().empty());
    fake_tcp->FeedBytes({0x02});
    fake_tcp->TriggerWrite();
    fake_tcp->TriggerWrite();
    fake_tcp->TriggerWrite();
    fake_tcp->TriggerWrite();

    const std::vector<uint8_t> expected_auth = {
        0x01,
        0x05, 'u', 's', 'e', 'r', '1',
        0x05, 'p', 'a', 's', 's', '2',
    };
    CHECK_TRUE(fake_tcp->sent() == expected_auth);
    CHECK_EQ(raw_connect_events, 0);
    fake_tcp->clear_sent();

    // 3. Proxy approves auth [0x01, 0x00] -> client sends CONNECT with ATYP 0x03
    fake_tcp->set_max_send_chunk(0);
    fake_tcp->FeedBytes({0x01, 0x00});

    const std::string domain = "reflector.example.org";
    std::vector<uint8_t> expected_connect = {0x05, 0x01, 0x00, 0x03, static_cast<uint8_t>(domain.size())};
    expected_connect.insert(expected_connect.end(), domain.begin(), domain.end());
    expected_connect.push_back(static_cast<uint8_t>((599 >> 8) & 0xFF));
    expected_connect.push_back(static_cast<uint8_t>(599 & 0xFF));
    CHECK_TRUE(fake_tcp->sent() == expected_connect);
    CHECK_EQ(raw_connect_events, 0);
    fake_tcp->clear_sent();

    // 4. Proxy replies CONNECT success (ATYP 0x01 IPv4) followed immediately by
    //    a tunnelled RawTcpSocket length-prefixed packet in the same TCP read!
    std::vector<uint8_t> connect_reply = {
        0x05, 0x00, 0x00, 0x01,
        127, 0, 0, 1,
        0x10, 0x00,
    };
    // Append a 4-byte length-prefixed frame: len=3, payload={0xaa, 0xbb, 0xcc}
    std::vector<uint8_t> combined = connect_reply;
    combined.insert(combined.end(), {0x03, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc});

    fake_tcp->FeedBytes(combined);
    CHECK_EQ(raw_connect_events, 1);
    CHECK_EQ(socks->GetState(), rtc::Socket::CS_CONNECTED);
    // The 7 tunnelled bytes must NOT have been consumed by SOCKS5 handshake!
    CHECK_EQ(fake_tcp->pending_recv_bytes(), size_t{7});

    // Trigger read for RawTcpSocket to consume the tunnelled frame
    fake_tcp->SignalReadEvent(fake_tcp);
    CHECK_EQ(received_packets.size(), size_t{1});
    const std::vector<uint8_t> expected_rx = {0xaa, 0xbb, 0xcc};
    CHECK_TRUE(received_packets[0] == expected_rx);

    // 5. Now RawTcpSocket::Send emits the 0xeeeeeeee MTProto prologue + frame
    const uint8_t payload[4] = {0x11, 0x22, 0x33, 0x44};
    rtc::PacketOptions opts;
    CHECK_EQ(raw_tcp.Send(payload, sizeof(payload), opts), 4);
    const std::vector<uint8_t> expected_mtproto = {
        0xee, 0xee, 0xee, 0xee,
        0x04, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44,
    };
    CHECK_TRUE(fake_tcp->sent() == expected_mtproto);
}

void TestSocks5NoAuthIpv4Connect() {
    auto *fake_tcp = new FakeTcpSocket();
    const rtc::SocketAddress dest("91.108.13.2", 599);
    const rtc::SocketAddress proxy_addr("127.0.0.1", 1080);

    tgcalls::Socks5ClientSocket socks(fake_tcp, dest, "", "");
    SignalRecorder rec;
    socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);
    socks.SignalCloseEvent.connect(&rec, &SignalRecorder::OnClose);

    CHECK_EQ(socks.Connect(proxy_addr), 0);
    fake_tcp->TriggerConnected();
    const std::vector<uint8_t> expected_greeting = {0x05, 0x01, 0x00};
    CHECK_TRUE(fake_tcp->sent() == expected_greeting);
    fake_tcp->clear_sent();

    fake_tcp->FeedBytes({0x05, 0x00});
    const std::vector<uint8_t> expected_connect = {
        0x05, 0x01, 0x00, 0x01,
        91, 108, 13, 2,
        static_cast<uint8_t>((599 >> 8) & 0xFF),
        static_cast<uint8_t>(599 & 0xFF),
    };
    CHECK_TRUE(fake_tcp->sent() == expected_connect);

    // Reply with ATYP 0x03 domain name in BND.ADDR
    fake_tcp->FeedBytes({0x05, 0x00, 0x00, 0x03, 0x03, 'f', 'o', 'o', 0x01, 0xbb});
    CHECK_EQ(rec.connect_count, 1);
    CHECK_EQ(rec.close_count, 0);
}

void TestSocks5FailClosedCases() {
    // Case 1: Auth rejected (0xFF)
    {
        auto *fake_tcp = new FakeTcpSocket();
        tgcalls::Socks5ClientSocket socks(fake_tcp, rtc::SocketAddress("reflector.example.org", 599), "u", "p");
        SignalRecorder rec;
        socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);
        socks.SignalCloseEvent.connect(&rec, &SignalRecorder::OnClose);

        CHECK_EQ(socks.Connect(rtc::SocketAddress("127.0.0.1", 1080)), 0);
        fake_tcp->TriggerConnected();
        fake_tcp->FeedBytes({0x05, 0xFF});

        CHECK_EQ(rec.connect_count, 0);
        CHECK_EQ(rec.close_count, 1);
        CHECK_TRUE(fake_tcp->is_closed());
        CHECK_EQ(socks.GetState(), rtc::Socket::CS_CLOSED);
    }

    // Case 2: RFC 1929 auth failure (status != 0x00)
    {
        auto *fake_tcp = new FakeTcpSocket();
        tgcalls::Socks5ClientSocket socks(fake_tcp, rtc::SocketAddress("reflector.example.org", 599), "u", "wrong");
        SignalRecorder rec;
        socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);
        socks.SignalCloseEvent.connect(&rec, &SignalRecorder::OnClose);

        CHECK_EQ(socks.Connect(rtc::SocketAddress("127.0.0.1", 1080)), 0);
        fake_tcp->TriggerConnected();
        fake_tcp->FeedBytes({0x05, 0x02});
        fake_tcp->FeedBytes({0x01, 0x01});

        CHECK_EQ(rec.connect_count, 0);
        CHECK_EQ(rec.close_count, 1);
        CHECK_TRUE(fake_tcp->is_closed());
    }

    // Case 3: CONNECT error (REP = 0x05 connection refused)
    {
        auto *fake_tcp = new FakeTcpSocket();
        tgcalls::Socks5ClientSocket socks(fake_tcp, rtc::SocketAddress("91.108.13.2", 599), "", "");
        SignalRecorder rec;
        socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);
        socks.SignalCloseEvent.connect(&rec, &SignalRecorder::OnClose);

        CHECK_EQ(socks.Connect(rtc::SocketAddress("127.0.0.1", 1080)), 0);
        fake_tcp->TriggerConnected();
        fake_tcp->FeedBytes({0x05, 0x00});
        fake_tcp->FeedBytes({0x05, 0x05, 0x00, 0x01});

        CHECK_EQ(rec.connect_count, 0);
        CHECK_EQ(rec.close_count, 1);
        CHECK_TRUE(fake_tcp->is_closed());
    }

    // Case 4: Invalid proxy address (port 0)
    {
        auto *fake_tcp = new FakeTcpSocket();
        tgcalls::Socks5ClientSocket socks(fake_tcp, rtc::SocketAddress("91.108.13.2", 599), "", "");
        SignalRecorder rec;
        socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);
        socks.SignalCloseEvent.connect(&rec, &SignalRecorder::OnClose);

        CHECK_EQ(socks.Connect(rtc::SocketAddress("127.0.0.1", 0)), -1);
        CHECK_EQ(fake_tcp->connect_calls(), 0);
        CHECK_EQ(rec.connect_count, 0);
        CHECK_EQ(rec.close_count, 1);
    }

    // Case 5: Server selects auth 0x02 when no credentials were offered
    {
        auto *fake_tcp = new FakeTcpSocket();
        tgcalls::Socks5ClientSocket socks(fake_tcp, rtc::SocketAddress("91.108.13.2", 599), "", "");
        SignalRecorder rec;
        socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);
        socks.SignalCloseEvent.connect(&rec, &SignalRecorder::OnClose);

        CHECK_EQ(socks.Connect(rtc::SocketAddress("127.0.0.1", 1080)), 0);
        fake_tcp->TriggerConnected();
        fake_tcp->FeedBytes({0x05, 0x02});

        CHECK_EQ(rec.connect_count, 0);
        CHECK_EQ(rec.close_count, 1);
        CHECK_TRUE(fake_tcp->is_closed());
    }
}

void TestReflectorPortBypassesLocalDnsAndTunnelsOverSocks5() {
    rtc::AutoThread thread;
    FakePacketSocketFactory packet_socket_factory;
    FakeUnderlyingSocketFactory underlying_socket_factory;
    rtc::Network network("eth0", "eth0", rtc::IPAddress(0x7f000001u), 8);
    network.AddIP(rtc::InterfaceAddress(rtc::IPAddress(0x7f000001u)));

    cricket::RelayServerConfig config;
    config.credentials.username = "reflector";
    config.credentials.password = "0102030405060708090a0b0c0d0e0f10";

    // Unresolved hostname so PrepareAddress() routes into ResolveTurnAddress().
    cricket::ProtocolAddress server_address(
        rtc::SocketAddress("reflector-tcp.example.org", 599),
        cricket::PROTO_TCP);

    cricket::CreateRelayPortArgs args;
    args.network_thread = &thread;
    args.socket_factory = &packet_socket_factory;
    args.network = &network;
    args.username = "ufrag";
    args.password = "pwd";
    args.server_address = &server_address;
    args.config = &config;

    auto port = tgcalls::ReflectorPort::Create(
        args,
        &underlying_socket_factory,
        /*min_port=*/0,
        /*max_port=*/0,
        /*serverId=*/7,
        /*server_priority=*/0,
        /*standaloneReflectorMode=*/false,
        /*standaloneReflectorRoleId=*/0,
        /*resolveRemoteCandidateIp=*/false);
    CHECK_TRUE(port != nullptr);

    tgcalls::Proxy proxy;
    proxy.host = "127.0.0.1";
    proxy.port = 1080;
    proxy.login = "bob";
    proxy.password = "secret";
    port->set_proxy("t/1.0", tgcalls::buildSocks5ProxyInfo(proxy));

    port->PrepareAddress();

    // Local OS DNS resolver must NEVER be created when PROXY_SOCKS5 is active.
    CHECK_EQ(packet_socket_factory.dns_resolver_created_count(), 0);
    // Underlying socket must connect to the proxy, NOT directly to the reflector.
    CHECK_EQ(underlying_socket_factory.created_count(), 1);
    FakeTcpSocket *underlying = underlying_socket_factory.last_socket();
    CHECK_TRUE(underlying != nullptr);
    CHECK_EQ(underlying->connect_calls(), 1);
    CHECK_EQ(underlying->connected_addr().hostname(), std::string("127.0.0.1"));
    CHECK_EQ(underlying->connected_addr().port(), uint16_t{1080});

    // Complete SOCKS5 greeting + RFC 1929 auth + CONNECT (ATYP 0x03)
    underlying->TriggerConnected();
    const std::vector<uint8_t> expected_greeting = {0x05, 0x02, 0x00, 0x02};
    CHECK_TRUE(underlying->sent() == expected_greeting);
    underlying->clear_sent();

    underlying->FeedBytes({0x05, 0x02});
    const std::vector<uint8_t> expected_auth = {
        0x01, 0x03, 'b', 'o', 'b', 0x06, 's', 'e', 'c', 'r', 'e', 't',
    };
    CHECK_TRUE(underlying->sent() == expected_auth);
    underlying->clear_sent();

    underlying->FeedBytes({0x01, 0x00});
    const std::string host = "reflector-tcp.example.org";
    std::vector<uint8_t> expected_connect = {0x05, 0x01, 0x00, 0x03, static_cast<uint8_t>(host.size())};
    expected_connect.insert(expected_connect.end(), host.begin(), host.end());
    expected_connect.push_back(static_cast<uint8_t>((599 >> 8) & 0xFF));
    expected_connect.push_back(static_cast<uint8_t>(599 & 0xFF));
    CHECK_TRUE(underlying->sent() == expected_connect);
    CHECK_TRUE(!port->ready());
    underlying->clear_sent();

    // Send SOCKS5 CONNECT success -> ReflectorPort becomes ready and sends MTProto prologue + hello
    underlying->FeedBytes({0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x02, 0x57});
    CHECK_TRUE(port->ready());
    CHECK_TRUE(underlying->sent().size() >= 4);
    CHECK_EQ(underlying->sent()[0], uint8_t{0xee});
    CHECK_EQ(underlying->sent()[1], uint8_t{0xee});
    CHECK_EQ(underlying->sent()[2], uint8_t{0xee});
    CHECK_EQ(underlying->sent()[3], uint8_t{0xee});
}

void TestReflectorPortFailClosedOnInvalidProxy() {
    rtc::AutoThread thread;
    FakePacketSocketFactory packet_socket_factory;
    FakeUnderlyingSocketFactory underlying_socket_factory;
    rtc::Network network("eth0", "eth0", rtc::IPAddress(0x7f000001u), 8);
    network.AddIP(rtc::InterfaceAddress(rtc::IPAddress(0x7f000001u)));

    cricket::RelayServerConfig config;
    config.credentials.username = "reflector";
    config.credentials.password = "0102030405060708090a0b0c0d0e0f10";

    cricket::ProtocolAddress server_address(
        rtc::SocketAddress("91.108.13.2", 599),
        cricket::PROTO_TCP);

    cricket::CreateRelayPortArgs args;
    args.network_thread = &thread;
    args.socket_factory = &packet_socket_factory;
    args.network = &network;
    args.username = "ufrag";
    args.password = "pwd";
    args.server_address = &server_address;
    args.config = &config;

    auto port = tgcalls::ReflectorPort::Create(
        args, &underlying_socket_factory, 0, 0, 7, 0, false, 0, false);
    CHECK_TRUE(port != nullptr);

    // Invalid proxy (port 0) must fail closed without creating any direct socket
    tgcalls::Proxy bad_proxy;
    bad_proxy.host = "127.0.0.1";
    bad_proxy.port = 0;
    port->set_proxy("t/1.0", tgcalls::buildSocks5ProxyInfo(bad_proxy));

    port->PrepareAddress();
    CHECK_EQ(underlying_socket_factory.created_count(), 0);
    CHECK_TRUE(!port->ready());
}

void TestSocks5Ipv6Atyp04AndUdpDnsRefused() {
    // IPv6 ATYP 0x04 CONNECT framing
    {
        auto *fake_tcp = new FakeTcpSocket();
        const rtc::SocketAddress dest("2001:db8::1", 599);
        const rtc::SocketAddress proxy_addr("127.0.0.1", 1080);

        tgcalls::Socks5ClientSocket socks(fake_tcp, dest, "", "");
        SignalRecorder rec;
        socks.SignalConnectEvent.connect(&rec, &SignalRecorder::OnConnect);

        CHECK_EQ(socks.Connect(proxy_addr), 0);
        fake_tcp->TriggerConnected();
        fake_tcp->clear_sent();
        fake_tcp->FeedBytes({0x05, 0x00});

        const std::vector<uint8_t> expected_connect = {
            0x05, 0x01, 0x00, 0x04,
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            static_cast<uint8_t>((599 >> 8) & 0xFF),
            static_cast<uint8_t>(599 & 0xFF),
        };
        CHECK_TRUE(fake_tcp->sent() == expected_connect);

        // Reply with ATYP 0x04 IPv6 BND.ADDR (22 bytes)
        std::vector<uint8_t> reply(22, 0);
        reply[0] = 0x05;
        reply[1] = 0x00;
        reply[2] = 0x00;
        reply[3] = 0x04;
        fake_tcp->FeedBytes(reply);
        CHECK_EQ(rec.connect_count, 1);
    }

    // UDP ReflectorPort with PROXY_SOCKS5 must refuse local OS DNS and fail closed
    {
        rtc::AutoThread thread;
        FakePacketSocketFactory packet_socket_factory;
        FakeUnderlyingSocketFactory underlying_socket_factory;
        rtc::Network network("eth0", "eth0", rtc::IPAddress(0x7f000001u), 8);
        network.AddIP(rtc::InterfaceAddress(rtc::IPAddress(0x7f000001u)));

        cricket::RelayServerConfig config;
        config.credentials.username = "reflector";
        config.credentials.password = "0102030405060708090a0b0c0d0e0f10";

        cricket::ProtocolAddress server_address(
            rtc::SocketAddress("reflector-udp.example.org", 599),
            cricket::PROTO_UDP);

        cricket::CreateRelayPortArgs args;
        args.network_thread = &thread;
        args.socket_factory = &packet_socket_factory;
        args.network = &network;
        args.username = "ufrag";
        args.password = "pwd";
        args.server_address = &server_address;
        args.config = &config;

        auto port = tgcalls::ReflectorPort::Create(
            args, &underlying_socket_factory, 0, 0, 7, 0, false, 0, false);
        CHECK_TRUE(port != nullptr);

        tgcalls::Proxy proxy;
        proxy.host = "127.0.0.1";
        proxy.port = 1080;
        port->set_proxy("t/1.0", tgcalls::buildSocks5ProxyInfo(proxy));

        port->PrepareAddress();
        CHECK_EQ(packet_socket_factory.dns_resolver_created_count(), 0);
        CHECK_EQ(underlying_socket_factory.created_count(), 0);
        CHECK_TRUE(!port->ready());
    }
}

} // namespace

int main() {
    TestApplyProxyToPortAllocator();
    TestIceTransportsOverrideAndTurnUrlMapping();
    TestLegacyCandidateFiltering();
    TestSocks5AuthAndAtyp03RemoteDnsWithRawTcpSocket();
    TestSocks5NoAuthIpv4Connect();
    TestSocks5FailClosedCases();
    TestReflectorPortBypassesLocalDnsAndTunnelsOverSocks5();
    TestReflectorPortFailClosedOnInvalidProxy();
    TestSocks5Ipv6Atyp04AndUdpDnsRefused();

    if (g_failures > 0) {
        std::printf("FAILED: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS: all ProxyConfig & SOCKS5 tests succeeded\n");
    return 0;
}
