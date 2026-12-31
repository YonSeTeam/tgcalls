// Standalone host C++17 regression tests for proxied call fail-closed DNS
// resolution, ProxySafePacketSocketFactory, ReflectorPort TCP/TLS fallback,
// async callback destruction safety, and proxied remote candidate filtering.
//
// Build & run on host (framework-free):
//   g++ -std=c++17 -Wall -Wextra -Wno-unused-parameter -Werror -Itgcalls tgcalls/ProxyDnsResolverTest.cpp -o /tmp/proxy_dns_test && /tmp/proxy_dns_test
//   clang++ -std=c++17 -Wall -Wextra -Wno-unused-parameter -Werror -Itgcalls tgcalls/ProxyDnsResolverTest.cpp -o /tmp/proxy_dns_test_clang && /tmp/proxy_dns_test_clang

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#define TGCALLS_PROXY_DNS_RESOLVER_USE_TEST_STUBS

namespace absl {
template <typename Sig>
using AnyInvocable = std::function<Sig>;
} // namespace absl

namespace rtc {

class AsyncPacketSocket {};
class AsyncListenSocket {};
struct ProxyInfo {};
struct PacketSocketTcpOptions {};

class SocketAddress {
public:
    SocketAddress() = default;
    SocketAddress(std::string host, uint16_t port, bool unresolved = true) :
    _hostname(std::move(host)),
    _port(port),
    _unresolved(unresolved) {
    }

    const std::string &hostname() const { return _hostname; }
    uint16_t port() const { return _port; }
    bool IsUnresolvedIP() const { return _unresolved; }
    void SetResolvedIP(bool resolved) { _unresolved = !resolved; }

private:
    std::string _hostname;
    uint16_t _port = 0;
    bool _unresolved = false;
};

class Thread {
public:
    static Thread *Current() { return nullptr; }
    template <typename F>
    void PostTask(F &&fn) {
        fn();
    }
};

} // namespace rtc

namespace cricket {

class Candidate {
public:
    Candidate() = default;
    explicit Candidate(rtc::SocketAddress address) : _address(std::move(address)) {}

    const rtc::SocketAddress &address() const { return _address; }

private:
    rtc::SocketAddress _address;
};

} // namespace cricket

namespace webrtc {

class AsyncDnsResolverResult {
public:
    virtual ~AsyncDnsResolverResult() = default;
    virtual bool GetResolvedAddress(int family, rtc::SocketAddress *addr) const = 0;
    virtual int GetError() const = 0;
};

class AsyncDnsResolverInterface {
public:
    virtual ~AsyncDnsResolverInterface() = default;
    virtual void Start(const rtc::SocketAddress &addr, absl::AnyInvocable<void()> callback) = 0;
    virtual void Start(const rtc::SocketAddress &addr, int family, absl::AnyInvocable<void()> callback) = 0;
    virtual const AsyncDnsResolverResult &result() const = 0;
};

class AsyncDnsResolverFactoryInterface {
public:
    virtual ~AsyncDnsResolverFactoryInterface() = default;
    virtual std::unique_ptr<AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &addr,
        absl::AnyInvocable<void()> callback
    ) = 0;
    virtual std::unique_ptr<AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &addr,
        int family,
        absl::AnyInvocable<void()> callback
    ) = 0;
    virtual std::unique_ptr<AsyncDnsResolverInterface> Create() = 0;
};

} // namespace webrtc

namespace rtc {

class PacketSocketFactory {
public:
    virtual ~PacketSocketFactory() = default;
    virtual AsyncPacketSocket *CreateUdpSocket(
        const SocketAddress &address,
        uint16_t min_port,
        uint16_t max_port
    ) = 0;
    virtual AsyncListenSocket *CreateServerTcpSocket(
        const SocketAddress &local_address,
        uint16_t min_port,
        uint16_t max_port,
        int opts
    ) = 0;
    virtual AsyncPacketSocket *CreateClientTcpSocket(
        const SocketAddress &local_address,
        const SocketAddress &remote_address,
        const ProxyInfo &proxy_info,
        const std::string &user_agent,
        const PacketSocketTcpOptions &tcp_options
    ) = 0;
    virtual std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() = 0;
};

} // namespace rtc

#ifndef RTC_LOG
struct NullLogStream {
    template <typename T>
    NullLogStream &operator<<(const T &) {
        return *this;
    }
};
#define LS_WARNING 0
#define RTC_LOG(sev) NullLogStream()
#endif

#include "ProxyDnsResolver.h"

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
        if (!((a) == (b))) {                                              \
            std::printf("FAIL %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b); \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

class SpyResolverResult : public webrtc::AsyncDnsResolverResult {
public:
    bool GetResolvedAddress(int /*family*/, rtc::SocketAddress *addr) const override {
        if (addr) {
            *addr = rtc::SocketAddress("203.0.113.10", 3478, false);
        }
        return true;
    }
    int GetError() const override { return 0; }
};

class SpyPacketSocketFactory : public rtc::PacketSocketFactory {
public:
    struct State {
        int udpCalls = 0;
        int serverTcpCalls = 0;
        int clientTcpCalls = 0;
        int dnsResolverCreateCalls = 0;
        int dnsResolverStartCalls = 0;
        rtc::AsyncPacketSocket udpSocket;
        rtc::AsyncListenSocket serverTcpSocket;
        rtc::AsyncPacketSocket clientTcpSocket;
    };

    SpyPacketSocketFactory() : _state(std::make_shared<State>()) {}
    std::shared_ptr<State> state() const { return _state; }

    rtc::AsyncPacketSocket *CreateUdpSocket(
        const rtc::SocketAddress &,
        uint16_t,
        uint16_t
    ) override {
        _state->udpCalls++;
        return &_state->udpSocket;
    }

    rtc::AsyncListenSocket *CreateServerTcpSocket(
        const rtc::SocketAddress &,
        uint16_t,
        uint16_t,
        int
    ) override {
        _state->serverTcpCalls++;
        return &_state->serverTcpSocket;
    }

    rtc::AsyncPacketSocket *CreateClientTcpSocket(
        const rtc::SocketAddress &,
        const rtc::SocketAddress &,
        const rtc::ProxyInfo &,
        const std::string &,
        const rtc::PacketSocketTcpOptions &
    ) override {
        _state->clientTcpCalls++;
        return &_state->clientTcpSocket;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() override {
        _state->dnsResolverCreateCalls++;
        return std::make_unique<SpyResolver>(_state);
    }

private:
    class SpyResolver : public webrtc::AsyncDnsResolverInterface {
    public:
        explicit SpyResolver(std::shared_ptr<State> state) : _state(std::move(state)) {}

        void Start(const rtc::SocketAddress &, absl::AnyInvocable<void()> cb) override {
            _state->dnsResolverStartCalls++;
            if (cb) {
                cb();
            }
        }

        void Start(const rtc::SocketAddress &, int, absl::AnyInvocable<void()> cb) override {
            _state->dnsResolverStartCalls++;
            if (cb) {
                cb();
            }
        }

        const webrtc::AsyncDnsResolverResult &result() const override {
            return _result;
        }

    private:
        std::shared_ptr<State> _state;
        SpyResolverResult _result;
    };

    std::shared_ptr<State> _state;
};

void testFailClosedResolverFactoryAndAsyncCallbacks() {
    std::deque<std::function<void()>> postedTasks;
    auto poster = [&](absl::AnyInvocable<void()> task) {
        postedTasks.push_back(std::move(task));
    };

    tgcalls::ProxyFailClosedAsyncDnsResolverFactory factory(poster);

    // 1. CreateAndResolve(addr, cb) must post asynchronously and return EACCES.
    {
        bool fired = false;
        auto resolver = factory.CreateAndResolve(
            rtc::SocketAddress("leak.example.com", 3478, true),
            [&]() { fired = true; }
        );
        CHECK_TRUE(!fired);
        CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));

        auto task = std::move(postedTasks.front());
        postedTasks.pop_front();
        task();

        CHECK_TRUE(fired);
        CHECK_EQ(resolver->result().GetError(), EACCES);
        rtc::SocketAddress out;
        CHECK_TRUE(!resolver->result().GetResolvedAddress(2, &out));
    }

    // 2. CreateAndResolve(addr, family, cb) must also fail closed asynchronously.
    {
        bool fired = false;
        auto resolver = factory.CreateAndResolve(
            rtc::SocketAddress("ipv6-leak.example.com", 3478, true),
            10,
            [&]() { fired = true; }
        );
        CHECK_TRUE(!fired);
        CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));

        auto task = std::move(postedTasks.front());
        postedTasks.pop_front();
        task();

        CHECK_TRUE(fired);
        CHECK_EQ(resolver->result().GetError(), EACCES);
        rtc::SocketAddress out;
        CHECK_TRUE(!resolver->result().GetResolvedAddress(10, &out));
    }

    // 3. Destruction safety: destroying resolver before task runs suppresses callback.
    {
        bool fired = false;
        {
            auto resolver = factory.Create();
            resolver->Start(
                rtc::SocketAddress("destroyed-early.example.com", 3478, true),
                [&]() { fired = true; }
            );
            CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));
        } // resolver destroyed here

        auto task = std::move(postedTasks.front());
        postedTasks.pop_front();
        task();

        CHECK_TRUE(!fired);
    }
}

void testProxySafePacketSocketFactory() {
    std::deque<std::function<void()>> postedTasks;
    auto poster = [&](absl::AnyInvocable<void()> task) {
        postedTasks.push_back(std::move(task));
    };

    // Proxied mode: blocks CreateAsyncDnsResolver, still delegates UDP/TCP sockets.
    {
        auto inner = std::make_unique<SpyPacketSocketFactory>();
        auto state = inner->state();
        tgcalls::ProxySafePacketSocketFactory factory(std::move(inner), /*blockLocalDns=*/true, poster);

        rtc::SocketAddress addr("192.0.2.1", 596, false);
        rtc::ProxyInfo proxyInfo;
        rtc::PacketSocketTcpOptions tcpOpts;
        CHECK_EQ(factory.CreateUdpSocket(addr, 0, 0), &state->udpSocket);
        CHECK_EQ(factory.CreateServerTcpSocket(addr, 0, 0, 0), &state->serverTcpSocket);
        CHECK_EQ(factory.CreateClientTcpSocket(addr, addr, proxyInfo, "ua", tcpOpts), &state->clientTcpSocket);
        CHECK_EQ(state->udpCalls, 1);
        CHECK_EQ(state->serverTcpCalls, 1);
        CHECK_EQ(state->clientTcpCalls, 1);

        bool fired = false;
        auto resolver = factory.CreateAsyncDnsResolver();
        CHECK_TRUE(resolver != nullptr);
        resolver->Start(rtc::SocketAddress("turn.example.com", 443, true), [&]() { fired = true; });
        CHECK_EQ(state->dnsResolverCreateCalls, 0);
        CHECK_EQ(state->dnsResolverStartCalls, 0);
        CHECK_TRUE(!fired);
        CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));

        postedTasks.front()();
        postedTasks.pop_front();
        CHECK_TRUE(fired);
        CHECK_EQ(resolver->result().GetError(), EACCES);
    }

    // Unproxied mode: delegates CreateAsyncDnsResolver to inner factory.
    {
        auto inner = std::make_unique<SpyPacketSocketFactory>();
        auto state = inner->state();
        tgcalls::ProxySafePacketSocketFactory factory(std::move(inner), /*blockLocalDns=*/false, poster);

        bool fired = false;
        auto resolver = factory.CreateAsyncDnsResolver();
        CHECK_TRUE(resolver != nullptr);
        resolver->Start(rtc::SocketAddress("turn.example.com", 3478, true), [&]() { fired = true; });
        CHECK_EQ(state->dnsResolverCreateCalls, 1);
        CHECK_EQ(state->dnsResolverStartCalls, 1);
        CHECK_TRUE(fired);
        CHECK_EQ(resolver->result().GetError(), 0);
    }
}

enum class TestProto {
    UDP,
    TCP,
    TLS,
};

// Mirrors ReflectorPort::ResolveTurnAddress (tgcalls/v2/ReflectorPort.cpp:L817-838)
// to verify that fail-closed async DNS errors fall back to CreateReflectorClientSocket
// for PROTO_TCP / PROTO_TLS without calling OS DNS, and fail cleanly for PROTO_UDP.
void testReflectorPortFallbackContract() {
    std::deque<std::function<void()>> postedTasks;
    auto poster = [&](absl::AnyInvocable<void()> task) {
        postedTasks.push_back(std::move(task));
    };

    auto runCase = [&](TestProto proto, bool destroyBeforeCallback, bool &clientSocketCreated, bool &allocateError, int &osDnsCalls) {
        clientSocketCreated = false;
        allocateError = false;
        auto inner = std::make_unique<SpyPacketSocketFactory>();
        auto state = inner->state();
        tgcalls::ProxySafePacketSocketFactory socketFactory(std::move(inner), /*blockLocalDns=*/true, poster);

        {
            std::unique_ptr<webrtc::AsyncDnsResolverInterface> resolver = socketFactory.CreateAsyncDnsResolver();
            resolver->Start(rtc::SocketAddress("reflector.example.com", 443, true), [&]() {
                auto &result = resolver->result();
                if (result.GetError() != 0 && (proto == TestProto::TCP || proto == TestProto::TLS)) {
                    clientSocketCreated = true;
                    return;
                }
                rtc::SocketAddress resolved;
                if (result.GetError() != 0 || !result.GetResolvedAddress(2, &resolved)) {
                    allocateError = true;
                    return;
                }
            });

            CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));
            if (!destroyBeforeCallback) {
                auto task = std::move(postedTasks.front());
                postedTasks.pop_front();
                task();
            }
        }

        if (destroyBeforeCallback) {
            auto task = std::move(postedTasks.front());
            postedTasks.pop_front();
            task();
        }

        osDnsCalls = state->dnsResolverCreateCalls + state->dnsResolverStartCalls;
    };

    bool created = false;
    bool allocErr = false;
    int osDnsCalls = -1;

    runCase(TestProto::TCP, false, created, allocErr, osDnsCalls);
    CHECK_TRUE(created);
    CHECK_TRUE(!allocErr);
    CHECK_EQ(osDnsCalls, 0);

    runCase(TestProto::TLS, false, created, allocErr, osDnsCalls);
    CHECK_TRUE(created);
    CHECK_TRUE(!allocErr);
    CHECK_EQ(osDnsCalls, 0);

    runCase(TestProto::UDP, false, created, allocErr, osDnsCalls);
    CHECK_TRUE(!created);
    CHECK_TRUE(allocErr);
    CHECK_EQ(osDnsCalls, 0);

    runCase(TestProto::TCP, true, created, allocErr, osDnsCalls);
    CHECK_TRUE(!created);
    CHECK_TRUE(!allocErr);
    CHECK_EQ(osDnsCalls, 0);
}

void testProxiedRemoteCandidateFiltering() {
    cricket::Candidate domainCandidate(rtc::SocketAddress("dns-leak.attacker.test", 54321, /*unresolved=*/true));
    cricket::Candidate mdnsCandidate(rtc::SocketAddress("abcdef01-2345.local", 54322, /*unresolved=*/true));
    cricket::Candidate ipv4Candidate(rtc::SocketAddress("192.0.2.10", 54323, /*unresolved=*/false));
    cricket::Candidate ipv6Candidate(rtc::SocketAddress("2001:db8::10", 54324, /*unresolved=*/false));

    // Standalone reflector mode creates `.reflector` candidates with SetResolvedIP.
    rtc::SocketAddress standaloneReflectorAddr("reflector-1-2.reflector", 596, /*unresolved=*/true);
    standaloneReflectorAddr.SetResolvedIP(true);
    cricket::Candidate standaloneReflectorCandidate(standaloneReflectorAddr);

    // Proxied: drop unresolved hostnames, keep resolved numeric IPs and pre-resolved standalone reflectors.
    CHECK_TRUE(tgcalls::shouldDropProxiedRemoteCandidate(domainCandidate, /*hasProxy=*/true));
    CHECK_TRUE(tgcalls::shouldDropProxiedRemoteCandidate(mdnsCandidate, /*hasProxy=*/true));
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(ipv4Candidate, /*hasProxy=*/true));
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(ipv6Candidate, /*hasProxy=*/true));
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(standaloneReflectorCandidate, /*hasProxy=*/true));

    // Unproxied: preserve existing candidate handling for all candidates.
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(domainCandidate, /*hasProxy=*/false));
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(mdnsCandidate, /*hasProxy=*/false));
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(ipv4Candidate, /*hasProxy=*/false));
    CHECK_TRUE(!tgcalls::shouldDropProxiedRemoteCandidate(standaloneReflectorCandidate, /*hasProxy=*/false));
}

} // namespace

int main() {
    testFailClosedResolverFactoryAndAsyncCallbacks();
    testProxySafePacketSocketFactory();
    testReflectorPortFallbackContract();
    testProxiedRemoteCandidateFiltering();

    if (g_failures == 0) {
        std::printf("ALL PASS\n");
        return 0;
    }
    std::printf("%d FAILURE(S)\n", g_failures);
    return 1;
}
