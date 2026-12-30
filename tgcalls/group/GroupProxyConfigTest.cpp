#include "group/GroupProxyConfig.h"

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

constexpr uint32_t kDisableUdp = 0x01;
constexpr uint32_t kDisableStun = 0x02;
constexpr uint32_t kDisableAdapterEnumeration = 0x04;
constexpr uint32_t kEnableIpv6 = 0x08;
constexpr uint32_t kEnableIpv6OnWifi = 0x10;

constexpr uint32_t kCfHost = 0x01;
constexpr uint32_t kCfReflexive = 0x02;
constexpr uint32_t kCfRelay = 0x04;
constexpr uint32_t kCfAll = kCfHost | kCfReflexive | kCfRelay;

constexpr tgcalls::GroupProxyBitmasks kTestMasks{
    kDisableUdp,
    kDisableStun,
    kDisableAdapterEnumeration,
    kCfHost,
    kCfReflexive,
};

struct FakeProxyInfo {
    std::string type;
    std::string host;
    uint16_t port = 0;
    std::string username;
    std::string password;
};

class FakePortAllocator {
public:
    explicit FakePortAllocator(uint32_t initialFlags, uint32_t initialFilter)
        : _flags(initialFlags)
        , _candidateFilter(initialFilter) {
    }

    uint32_t flags() const { return _flags; }
    void set_flags(uint32_t flags) { _flags = flags; }

    uint32_t candidate_filter() const { return _candidateFilter; }
    void SetCandidateFilter(uint32_t filter) {
        _candidateFilterSet = true;
        _candidateFilter = filter;
    }

    void set_proxy(std::string const &userAgent, FakeProxyInfo const &info) {
        _proxySet = true;
        _userAgent = userAgent;
        _proxyInfo = info;
    }

    bool proxySet() const { return _proxySet; }
    bool candidateFilterSet() const { return _candidateFilterSet; }
    std::string const &userAgent() const { return _userAgent; }
    FakeProxyInfo const &proxyInfo() const { return _proxyInfo; }

private:
    uint32_t _flags = 0;
    uint32_t _candidateFilter = 0;
    bool _proxySet = false;
    bool _candidateFilterSet = false;
    std::string _userAgent;
    FakeProxyInfo _proxyInfo;
};

struct FakeIceServer {
    std::vector<std::string> urls;
};

FakeProxyInfo makeFakeSocks5ProxyInfo(tgcalls::Proxy const &proxy) {
    return FakeProxyInfo{
        "PROXY_SOCKS5",
        proxy.host,
        proxy.port,
        proxy.login,
        proxy.password,
    };
}

void TestDirectWithoutProxyPreservesFlagsAndFilter() {
    FakePortAllocator allocator(0, kCfAll);
    const uint32_t baseFlags = kEnableIpv6 | kEnableIpv6OnWifi;

    const auto policy = tgcalls::applyGroupProxyToPortAllocator(
        &allocator,
        nullptr,
        baseFlags,
        true,
        kTestMasks,
        makeFakeSocks5ProxyInfo);

    CHECK_TRUE(!policy.hasProxy);
    CHECK_TRUE(!policy.forceRelayIceTransport);
    CHECK_TRUE(!allocator.proxySet());
    CHECK_TRUE(!allocator.candidateFilterSet());
    CHECK_TRUE(allocator.flags() == baseFlags);
    CHECK_TRUE(allocator.candidate_filter() == kCfAll);
}

void TestCustomEngineWithProxySetsFlagsFilterAndSocks5() {
    FakePortAllocator allocator(0, kCfAll);
    const uint32_t baseFlags = kEnableIpv6 | kEnableIpv6OnWifi;
    tgcalls::Proxy proxy{"127.0.0.1", 1080, "alice", "secret"};

    const auto policy = tgcalls::applyGroupProxyToPortAllocator(
        &allocator,
        &proxy,
        baseFlags,
        false,
        kTestMasks,
        makeFakeSocks5ProxyInfo);

    CHECK_TRUE(policy.hasProxy);
    CHECK_TRUE(!policy.forceRelayIceTransport);
    CHECK_TRUE(allocator.proxySet());
    CHECK_TRUE(allocator.userAgent() == "t/1.0");
    CHECK_TRUE(allocator.proxyInfo().type == "PROXY_SOCKS5");
    CHECK_TRUE(allocator.proxyInfo().host == "127.0.0.1");
    CHECK_TRUE(allocator.proxyInfo().port == 1080);
    CHECK_TRUE(allocator.proxyInfo().username == "alice");
    CHECK_TRUE(allocator.proxyInfo().password == "secret");

    const uint32_t expectedFlags = baseFlags | kDisableUdp | kDisableStun | kDisableAdapterEnumeration;
    CHECK_TRUE(allocator.flags() == expectedFlags);
    CHECK_TRUE(allocator.candidateFilterSet());
    CHECK_TRUE((allocator.candidate_filter() & kCfHost) == 0);
    CHECK_TRUE((allocator.candidate_filter() & kCfReflexive) == 0);
    CHECK_TRUE((allocator.candidate_filter() & kCfRelay) == kCfRelay);
}

void TestReferenceEngineWithProxyAndTurnForcesRelayTransport() {
    FakePortAllocator allocator(0, kCfAll);
    tgcalls::Proxy proxy{"10.0.0.2", 9050, "", ""};
    std::vector<FakeIceServer> servers = {
        {{"stun:stun.example.org:3478"}},
        {{"turns:relay.example.org:443?transport=tcp"}},
    };

    const bool hasTurn = tgcalls::hasTurnRelayServers(servers);
    CHECK_TRUE(hasTurn);

    const auto policy = tgcalls::applyGroupProxyToPortAllocator(
        &allocator,
        &proxy,
        allocator.flags(),
        hasTurn,
        kTestMasks,
        makeFakeSocks5ProxyInfo);

    CHECK_TRUE(policy.hasProxy);
    CHECK_TRUE(policy.forceRelayIceTransport);
    CHECK_TRUE(allocator.proxySet());
    CHECK_TRUE(allocator.userAgent() == "t/1.0");
    CHECK_TRUE(allocator.proxyInfo().host == "10.0.0.2");
    CHECK_TRUE(allocator.proxyInfo().port == 9050);
    CHECK_TRUE((allocator.flags() & kDisableUdp) != 0);
    CHECK_TRUE((allocator.flags() & kDisableStun) != 0);
    CHECK_TRUE((allocator.flags() & kDisableAdapterEnumeration) != 0);
    CHECK_TRUE(allocator.candidate_filter() == kCfRelay);
}

void TestTurnUrlDetectionHandlesCaseAndStunOnly() {
    CHECK_TRUE(tgcalls::hasTurnRelayUrl("turn:198.51.100.1:3478?transport=tcp"));
    CHECK_TRUE(tgcalls::hasTurnRelayUrl("turns:relay.example.org:443"));
    CHECK_TRUE(tgcalls::hasTurnRelayUrl("TURN:198.51.100.1:3478"));
    CHECK_TRUE(tgcalls::hasTurnRelayUrl("TURNS:relay.example.org:443"));
    CHECK_TRUE(!tgcalls::hasTurnRelayUrl("stun:198.51.100.1:3478"));
    CHECK_TRUE(!tgcalls::hasTurnRelayUrl("stuns:relay.example.org:5349"));
    CHECK_TRUE(!tgcalls::hasTurnRelayUrl(""));
    CHECK_TRUE(!tgcalls::hasTurnRelayUrl("turn"));

    std::vector<FakeIceServer> stunOnly = {
        {{"stun:198.51.100.1:3478"}},
    };
    CHECK_TRUE(!tgcalls::hasTurnRelayServers(stunOnly));
}

} // namespace

int main() {
    TestDirectWithoutProxyPreservesFlagsAndFilter();
    TestCustomEngineWithProxySetsFlagsFilterAndSocks5();
    TestReferenceEngineWithProxyAndTurnForcesRelayTransport();
    TestTurnUrlDetectionHandlesCaseAndStunOnly();

    if (g_failures > 0) {
        std::printf("FAILED: %d check(s)\n", g_failures);
        return 1;
    }
    std::printf("PASSED: all GroupProxyConfig tests\n");
    return 0;
}
