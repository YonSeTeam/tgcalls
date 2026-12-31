// Standalone host C++17 regression tests for fail-closed DNS resolver policy,
// numeric IP candidate validation, remote SDP sanitization, and CallCoreHost
// relay clamping / ICE server validation.
//
// Framework-free (matching tgcalls/v2/MtProtoIceTransportTest.cpp):
//   g++ -std=c++17 -Wall -Wextra -Wno-unused-parameter -Werror -Itgcalls tgcalls/FailClosedDnsResolverTest.cpp -o /tmp/fail_closed_dns_test && /tmp/fail_closed_dns_test

#include <cerrno>
#include <cstdio>
#include <deque>
#include <functional>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// Lightweight WebRTC interface stubs so we can exercise FailClosedDnsResolver.h
// directly on the host without vendored WebRTC build artifacts.
#define TGCALLS_FAIL_CLOSED_DNS_RESOLVER_USE_TEST_STUBS

namespace absl {
template <typename Sig>
using AnyInvocable = std::function<Sig>;
} // namespace absl

namespace rtc {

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

class IceCandidateInterface {
public:
    virtual ~IceCandidateInterface() = default;
    virtual const cricket::Candidate &candidate() const = 0;
};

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

class BasicAsyncDnsResolverFactory : public AsyncDnsResolverFactoryInterface {
public:
    std::unique_ptr<AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &,
        absl::AnyInvocable<void()>
    ) override {
        return nullptr;
    }
    std::unique_ptr<AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &,
        int,
        absl::AnyInvocable<void()>
    ) override {
        return nullptr;
    }
    std::unique_ptr<AsyncDnsResolverInterface> Create() override {
        return nullptr;
    }
};

} // namespace webrtc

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

#include "FailClosedDnsResolver.h"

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

class FakeIceCandidate : public webrtc::IceCandidateInterface {
public:
    explicit FakeIceCandidate(rtc::SocketAddress addr) : _candidate(std::move(addr)) {}
    const cricket::Candidate &candidate() const override { return _candidate; }

private:
    cricket::Candidate _candidate;
};

class SpyDnsResolverResult : public webrtc::AsyncDnsResolverResult {
public:
    explicit SpyDnsResolverResult(rtc::SocketAddress resolved) : _resolved(std::move(resolved)) {}

    bool GetResolvedAddress(int /*family*/, rtc::SocketAddress *addr) const override {
        if (addr) {
            *addr = _resolved;
        }
        return true;
    }

    int GetError() const override { return 0; }

private:
    rtc::SocketAddress _resolved;
};

class SpyDnsResolverFactory : public webrtc::AsyncDnsResolverFactoryInterface {
public:
    struct State {
        int createCalls = 0;
        int startCalls = 0;
        std::vector<std::string> resolvedHosts;
        std::vector<int> resolvedFamilies;
        std::deque<std::function<void()>> pendingCallbacks;
    };

    SpyDnsResolverFactory() : _state(std::make_shared<State>()) {}

    std::shared_ptr<State> state() const { return _state; }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &addr,
        absl::AnyInvocable<void()> callback
    ) override {
        auto r = Create();
        r->Start(addr, std::move(callback));
        return r;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &addr,
        int family,
        absl::AnyInvocable<void()> callback
    ) override {
        auto r = Create();
        r->Start(addr, family, std::move(callback));
        return r;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> Create() override {
        _state->createCalls++;
        return std::make_unique<SpyResolver>(_state);
    }

private:
    class SpyResolver : public webrtc::AsyncDnsResolverInterface {
    public:
        explicit SpyResolver(std::shared_ptr<State> state) :
        _state(std::move(state)),
        _result(rtc::SocketAddress("203.0.113.42", 3478, false)) {
        }

        void Start(const rtc::SocketAddress &addr, absl::AnyInvocable<void()> callback) override {
            _state->startCalls++;
            _state->resolvedHosts.push_back(addr.hostname());
            _state->resolvedFamilies.push_back(0);
            _state->pendingCallbacks.push_back(std::move(callback));
        }

        void Start(const rtc::SocketAddress &addr, int family, absl::AnyInvocable<void()> callback) override {
            _state->startCalls++;
            _state->resolvedHosts.push_back(addr.hostname());
            _state->resolvedFamilies.push_back(family);
            _state->pendingCallbacks.push_back(std::move(callback));
        }

        const webrtc::AsyncDnsResolverResult &result() const override {
            return _result;
        }

    private:
        std::shared_ptr<State> _state;
        SpyDnsResolverResult _result;
    };

    std::shared_ptr<State> _state;
};

tgcalls::RtcServer makeServer(std::string host, uint16_t port, bool isTurn, bool isTcp = false, std::string login = "u", std::string password = "p") {
    tgcalls::RtcServer s;
    s.host = std::move(host);
    s.port = port;
    s.isTurn = isTurn;
    s.isTcp = isTcp;
    s.login = std::move(login);
    s.password = std::move(password);
    return s;
}

void testNumericIpAndReflectorValidation() {
    // Valid IPv4 literals
    CHECK_TRUE(tgcalls::isNumericIpLiteral("127.0.0.1"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("0.0.0.0"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("91.108.13.2"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("255.255.255.255"));

    // Invalid IPv4 / hostnames
    CHECK_TRUE(!tgcalls::isNumericIpLiteral(""));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("256.0.0.1"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("1.2.3"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("1.2.3.4.5"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("01.2.3.4"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("1.2.3.4."));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("evil.example.com"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("deadbeef.local"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("reflector-1-2.reflector"));

    // Valid IPv6 literals
    CHECK_TRUE(tgcalls::isNumericIpLiteral("::1"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("::"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("2001:db8::1"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("[2001:db8::1]"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("2001:0db8:85a3:0000:0000:8a2e:0370:7334"));
    CHECK_TRUE(tgcalls::isNumericIpLiteral("::ffff:192.0.2.128"));

    // Invalid IPv6 literals
    CHECK_TRUE(!tgcalls::isNumericIpLiteral(":"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral(":::"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("2001:db8:::1"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("2001:db8::1::2"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("2001:db8::1%eth0"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("1:2:3:4:5:6:7:8:9"));
    CHECK_TRUE(!tgcalls::isNumericIpLiteral("1:2:3:4:5:6:7:gggg"));

    // Synthetic reflector hostnames
    CHECK_TRUE(tgcalls::isSyntheticReflectorHostname("reflector-1-4294967295.reflector"));
    CHECK_TRUE(tgcalls::isSyntheticReflectorHostname("reflector-12-34.reflector"));
    CHECK_TRUE(!tgcalls::isSyntheticReflectorHostname("reflector-evil-12.reflector"));
    CHECK_TRUE(!tgcalls::isSyntheticReflectorHostname("reflector-12.reflector"));
    CHECK_TRUE(!tgcalls::isSyntheticReflectorHostname("reflector-1-2.reflector.evil.com"));
    CHECK_TRUE(!tgcalls::isSyntheticReflectorHostname("abc.local"));

    // Remote candidate host policy (1:1 vs group)
    CHECK_TRUE(tgcalls::isAllowedRemoteCandidateHost("192.0.2.1", false));
    CHECK_TRUE(tgcalls::isAllowedRemoteCandidateHost("2001:db8::1", false));
    CHECK_TRUE(!tgcalls::isAllowedRemoteCandidateHost("reflector-1-2.reflector", false));
    CHECK_TRUE(tgcalls::isAllowedRemoteCandidateHost("reflector-1-2.reflector", true));
    CHECK_TRUE(!tgcalls::isAllowedRemoteCandidateHost("attacker.example.com", true));
    CHECK_TRUE(!tgcalls::isAllowedRemoteCandidateHost("uuid.local", true));

    // Pre-resolved SocketAddress (standalone reflector pattern) is always allowed
    rtc::SocketAddress preResolved("reflector-1-2.reflector", 596, /*unresolved=*/false);
    CHECK_TRUE(tgcalls::isAllowedRemoteSocketAddress(preResolved, false));

    // Unresolved domain / .local IceCandidateInterface is rejected
    FakeIceCandidate domainCandidate(rtc::SocketAddress("leak.attacker.test", 12345, true));
    FakeIceCandidate mdnsCandidate(rtc::SocketAddress("12345678-abcd.local", 12345, true));
    FakeIceCandidate ipCandidate(rtc::SocketAddress("203.0.113.5", 12345, false));
    FakeIceCandidate reflectorCandidate(rtc::SocketAddress("reflector-5-999.reflector", 596, true));
    CHECK_TRUE(!tgcalls::isAllowedRemoteIceCandidate(&domainCandidate, true));
    CHECK_TRUE(!tgcalls::isAllowedRemoteIceCandidate(&mdnsCandidate, true));
    CHECK_TRUE(tgcalls::isAllowedRemoteIceCandidate(&ipCandidate, false));
    CHECK_TRUE(tgcalls::isAllowedRemoteIceCandidate(&reflectorCandidate, true));
    CHECK_TRUE(!tgcalls::isAllowedRemoteIceCandidate(&reflectorCandidate, false));
}

void testRemoteSdpCandidateSanitization() {
    const std::string rawSdp =
        "v=0\r\n"
        "o=- 123 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
        "a=candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host\r\n"
        "a=candidate:2 1 udp 2122260223 2001:db8::5 54322 typ host\r\n"
        "a=candidate:3 1 udp 2122260223 dns-leak.attacker.example 54323 typ host\r\n"
        "a=candidate:4 1 udp 2122260223 abcdef01-2345.local 54324 typ host\r\n"
        "a=candidate:5 1 udp 16777215 reflector-1-777.reflector 596 typ relay\r\n"
        "a=end-of-candidates\r\n";

    const std::string sanitized1to1 = tgcalls::sanitizeRemoteSdpCandidates(rawSdp, /*allowSyntheticReflector=*/true);
    CHECK_TRUE(sanitized1to1.find("192.0.2.10") != std::string::npos);
    CHECK_TRUE(sanitized1to1.find("2001:db8::5") != std::string::npos);
    CHECK_TRUE(sanitized1to1.find("reflector-1-777.reflector") != std::string::npos);
    CHECK_TRUE(sanitized1to1.find("dns-leak.attacker.example") == std::string::npos);
    CHECK_TRUE(sanitized1to1.find("abcdef01-2345.local") == std::string::npos);
    CHECK_TRUE(sanitized1to1.find("a=end-of-candidates") != std::string::npos);

    const std::string sanitizedGroup = tgcalls::sanitizeRemoteSdpCandidates(rawSdp, /*allowSyntheticReflector=*/false);
    CHECK_TRUE(sanitizedGroup.find("192.0.2.10") != std::string::npos);
    CHECK_TRUE(sanitizedGroup.find("reflector-1-777.reflector") == std::string::npos);
    CHECK_TRUE(sanitizedGroup.find("dns-leak.attacker.example") == std::string::npos);
}

void testAllowlistConstruction() {
    std::vector<tgcalls::RtcServer> servers = {
        makeServer("turn.cloudflare.com", 3478, true),
        makeServer("STUN.Example.ORG.", 3478, false),
        makeServer("192.0.2.1", 3478, true),
        makeServer("2001:db8::1", 3478, true),
        makeServer("reflector-host.example", 596, true, false, "reflector", "tag"),
        makeServer("printer.local", 3478, true),
        makeServer("reflector-1-2.reflector", 596, true),
    };

    // Unproxied + enabled: only non-literal, non-reflector, non-special hosts allowed
    auto allowed = tgcalls::buildAllowedIceServerHostnames(servers, /*hasProxy=*/false, /*allowHostnameIceServers=*/true);
    CHECK_EQ(allowed.size(), static_cast<size_t>(2));
    CHECK_TRUE(allowed.count("turn.cloudflare.com") == 1);
    CHECK_TRUE(allowed.count("stun.example.org") == 1);

    // Proxied: always empty (fail-closed)
    auto proxied = tgcalls::buildAllowedIceServerHostnames(servers, /*hasProxy=*/true, /*allowHostnameIceServers=*/true);
    CHECK_TRUE(proxied.empty());

    // Flag disabled: always empty (fail-closed)
    auto disabled = tgcalls::buildAllowedIceServerHostnames(servers, /*hasProxy=*/false, /*allowHostnameIceServers=*/false);
    CHECK_TRUE(disabled.empty());
}

void testFailClosedResolverBehaviorAndDestructionSafety() {
    std::deque<std::function<void()>> postedTasks;
    auto poster = [&](absl::AnyInvocable<void()> task) {
        postedTasks.push_back(std::move(task));
    };

    auto spy = std::make_shared<SpyDnsResolverFactory>();

    // 1. Default fail-closed factory: denies all hostnames asynchronously without calling delegate.
    {
        tgcalls::FailClosedAsyncDnsResolverFactory factory(poster);
        bool callbackFired = false;
        auto resolver = factory.CreateAndResolve(
            rtc::SocketAddress("leak.attacker.test", 3478, true),
            [&]() { callbackFired = true; }
        );
        // Must NOT fire synchronously inside CreateAndResolve/Start.
        CHECK_TRUE(!callbackFired);
        CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));

        // Run async task on calling thread.
        auto task = std::move(postedTasks.front());
        postedTasks.pop_front();
        task();

        CHECK_TRUE(callbackFired);
        CHECK_EQ(resolver->result().GetError(), EACCES);
        rtc::SocketAddress out;
        CHECK_TRUE(!resolver->result().GetResolvedAddress(2, &out));
    }

    // 2. Destruction safety: destroying resolver before async task runs suppresses callback.
    {
        tgcalls::FailClosedAsyncDnsResolverFactory factory(poster);
        bool callbackFired = false;
        {
            auto resolver = factory.CreateAndResolve(
                rtc::SocketAddress("destroyed-before-callback.test", 3478, true),
                [&]() { callbackFired = true; }
            );
            CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));
        } // resolver destroyed here
        auto task = std::move(postedTasks.front());
        postedTasks.pop_front();
        task();
        CHECK_TRUE(!callbackFired);
    }

    // 3. Allowlist-enforced factory: allows exact host (case-insensitive / trailing dot),
    //    denies unlisted hostnames & subdomains without calling spy delegate.
    {
        tgcalls::FailClosedAsyncDnsResolverFactory factory(
            {"Turn.Cloudflare.com."},
            spy,
            poster
        );

        // Unlisted hostname via CreateAndResolve(addr, cb) -> denied, 0 spy calls.
        bool deniedFired = false;
        auto r1 = factory.CreateAndResolve(
            rtc::SocketAddress("sub.turn.cloudflare.com", 3478, true),
            [&]() { deniedFired = true; }
        );
        CHECK_EQ(spy->state()->createCalls, 0);
        CHECK_EQ(spy->state()->startCalls, 0);
        CHECK_TRUE(!deniedFired);
        CHECK_EQ(postedTasks.size(), static_cast<size_t>(1));
        postedTasks.front()();
        postedTasks.pop_front();
        CHECK_TRUE(deniedFired);
        CHECK_EQ(r1->result().GetError(), EACCES);

        // .local mDNS hostname via Create() + Start(addr, family, cb) -> denied, 0 spy calls.
        bool mdnsFired = false;
        auto r2 = factory.Create();
        r2->Start(rtc::SocketAddress("peer-uuid.local", 4000, true), 2, [&]() { mdnsFired = true; });
        CHECK_EQ(spy->state()->createCalls, 0);
        CHECK_EQ(spy->state()->startCalls, 0);
        postedTasks.front()();
        postedTasks.pop_front();
        CHECK_TRUE(mdnsFired);
        CHECK_EQ(r2->result().GetError(), EACCES);

        // Exact allowlisted hostname -> delegated to spy!
        bool allowedFired = false;
        auto r3 = factory.CreateAndResolve(
            rtc::SocketAddress("turn.cloudflare.com", 3478, true),
            2,
            [&]() { allowedFired = true; }
        );
        CHECK_EQ(spy->state()->createCalls, 1);
        CHECK_EQ(spy->state()->startCalls, 1);
        CHECK_EQ(spy->state()->resolvedHosts[0], std::string("turn.cloudflare.com"));
        CHECK_EQ(spy->state()->resolvedFamilies[0], 2);
        CHECK_TRUE(!allowedFired);
        spy->state()->pendingCallbacks.front()();
        spy->state()->pendingCallbacks.pop_front();
        CHECK_TRUE(allowedFired);
        CHECK_EQ(r3->result().GetError(), 0);
        rtc::SocketAddress resolved;
        CHECK_TRUE(r3->result().GetResolvedAddress(2, &resolved));
        CHECK_EQ(resolved.hostname(), std::string("203.0.113.42"));
    }
}

void testCallCoreHostRelayClampingAndIceServerValidation() {
    // Relay clamping when _enableP2P is false or proxy is active
    CHECK_EQ(tgcalls::resolveCallCoreIceTransportsType(false, false, "all"), std::string("relay"));
    CHECK_EQ(tgcalls::resolveCallCoreIceTransportsType(false, false, "relay"), std::string("relay"));
    CHECK_EQ(tgcalls::resolveCallCoreIceTransportsType(true, true, "all"), std::string("relay"));
    CHECK_EQ(tgcalls::resolveCallCoreIceTransportsType(true, false, "all"), std::string("all"));
    CHECK_EQ(tgcalls::resolveCallCoreIceTransportsType(true, false, "relay"), std::string("relay"));

    // Host-configured _rtcServers
    std::vector<tgcalls::RtcServer> hostServers = {
        makeServer("turn.cloudflare.com", 3478, true),
        makeServer("192.0.2.10", 3478, true),
        makeServer("2001:db8::10", 3478, true),
        makeServer("198.51.100.5", 3478, false),
        makeServer("91.108.13.2", 596, true, false, "reflector", "tag"),
        makeServer("198.51.100.9", 443, true, true), // TCP skipped
    };

    // Unproxied + hostname ICE servers allowed:
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:turn.cloudflare.com:3478", hostServers, false, true));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:TURN.CLOUDFLARE.COM:3478?transport=udp", hostServers, false, true));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:192.0.2.10:3478", hostServers, false, true));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:[2001:db8::10]:3478", hostServers, false, true));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("stun:198.51.100.5:3478", hostServers, false, true));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:91.108.13.2:596", hostServers, false, true));

    // Guest-injected hostname outside _rtcServers -> rejected!
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("turn:evil.attacker.com:3478", hostServers, false, true));
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("stun:stun.l.google.com:19302", hostServers, false, true));
    // Wrong port or wrong scheme type -> rejected!
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("turn:turn.cloudflare.com:9999", hostServers, false, true));
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("stun:turn.cloudflare.com:3478", hostServers, false, true));
    // TCP server not allowed
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("turn:198.51.100.9:443", hostServers, false, true));

    // Proxied: hostname TURN rejected, numeric IP TURN still allowed!
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("turn:turn.cloudflare.com:3478", hostServers, true, true));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:192.0.2.10:3478", hostServers, true, true));

    // Hostname ICE servers flag disabled: hostname TURN rejected, numeric IP TURN still allowed!
    CHECK_TRUE(!tgcalls::isAllowedCallCoreIceServerUri("turn:turn.cloudflare.com:3478", hostServers, false, false));
    CHECK_TRUE(tgcalls::isAllowedCallCoreIceServerUri("turn:192.0.2.10:3478", hostServers, false, false));
}

} // namespace

int main() {
    testNumericIpAndReflectorValidation();
    testRemoteSdpCandidateSanitization();
    testAllowlistConstruction();
    testFailClosedResolverBehaviorAndDestructionSafety();
    testCallCoreHostRelayClampingAndIceServerValidation();

    if (g_failures == 0) {
        std::printf("ALL PASS\n");
        return 0;
    }
    std::printf("%d FAILURE(S)\n", g_failures);
    return 1;
}
