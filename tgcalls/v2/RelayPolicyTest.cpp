#include "RelayPolicy.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "api/candidate.h"
#include "p2p/base/p2p_constants.h"
#include "p2p/base/port.h"
#include "p2p/client/basic_port_allocator.h"
#include "rtc_base/network.h"
#include "rtc_base/socket_address.h"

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

cricket::Candidate makeCandidate(const char *type, const std::string &host, uint16_t port) {
    cricket::Candidate candidate;
    candidate.set_type(type);
    candidate.set_address(rtc::SocketAddress(host, port));
    return candidate;
}

void configureAllocatorLikeEngine(
    cricket::BasicPortAllocator *allocator,
    bool enableP2P,
    bool enableTCP,
    bool hasProxy,
    bool enableSharedSocket = false) {
    uint32_t flags = allocator->flags();
    const bool relayOnly = tgcalls::isRelayOnlyIce(enableP2P, hasProxy);

    if (enableSharedSocket) {
        flags |= cricket::PORTALLOCATOR_ENABLE_SHARED_SOCKET;
    }

    if (tgcalls::shouldEnableIpv6Gathering(enableP2P, hasProxy)) {
        flags |= cricket::PORTALLOCATOR_ENABLE_IPV6 |
                 cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI;
    }

    if (!enableTCP) {
        flags |= cricket::PORTALLOCATOR_DISABLE_TCP;
    }

    allocator->set_flags(flags);
    tgcalls::applyRelayOnlyPolicy(allocator, relayOnly);
}

void TestRelayOnlyDisablesHostReflexiveAdapterEnumAndIpv6() {
    rtc::BasicNetworkManager net_mgr(nullptr, nullptr);
    cricket::BasicPortAllocator allocator(&net_mgr, nullptr, nullptr, nullptr);
    allocator.set_flags(
        cricket::PORTALLOCATOR_ENABLE_IPV6 |
        cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI);
    allocator.SetCandidateFilter(cricket::CF_ALL);

    configureAllocatorLikeEngine(
        &allocator,
        /*enableP2P=*/false,
        /*enableTCP=*/false,
        /*hasProxy=*/false,
        /*enableSharedSocket=*/true);

    const uint32_t flags = allocator.flags();
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_UDP) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_STUN) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_TCP) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_SHARED_SOCKET) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI) == 0);

    const uint32_t filter = allocator.candidate_filter();
    CHECK_TRUE((filter & cricket::CF_HOST) == 0);
    CHECK_TRUE((filter & cricket::CF_REFLEXIVE) == 0);
    CHECK_TRUE((filter & cricket::CF_RELAY) != 0);
}

void TestRelayOnlyWithTcpEnabledStillBlocksHostGathering() {
    rtc::BasicNetworkManager net_mgr(nullptr, nullptr);
    cricket::BasicPortAllocator allocator(&net_mgr, nullptr, nullptr, nullptr);
    allocator.SetCandidateFilter(cricket::CF_ALL);

    configureAllocatorLikeEngine(
        &allocator,
        /*enableP2P=*/false,
        /*enableTCP=*/true,
        /*hasProxy=*/false);

    const uint32_t flags = allocator.flags();
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_UDP) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_STUN) != 0);
    // TCP remains enabled for TCP TURN / TCP reflector relays, while CF_HOST
    // stripping and adapter enumeration suppression prevent TCP host candidates.
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_TCP) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI) == 0);

    const uint32_t filter = allocator.candidate_filter();
    CHECK_TRUE((filter & cricket::CF_HOST) == 0);
    CHECK_TRUE((filter & cricket::CF_REFLEXIVE) == 0);
    CHECK_TRUE((filter & cricket::CF_RELAY) != 0);
}

void TestP2pEnabledWithoutProxyUnchanged() {
    rtc::BasicNetworkManager net_mgr(nullptr, nullptr);
    cricket::BasicPortAllocator allocator(&net_mgr, nullptr, nullptr, nullptr);
    allocator.SetCandidateFilter(cricket::CF_ALL);

    configureAllocatorLikeEngine(
        &allocator,
        /*enableP2P=*/true,
        /*enableTCP=*/true,
        /*hasProxy=*/false);

    const uint32_t flags = allocator.flags();
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_UDP) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_STUN) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_TCP) == 0);

    const uint32_t filter = allocator.candidate_filter();
    CHECK_TRUE((filter & cricket::CF_HOST) != 0);
    CHECK_TRUE((filter & cricket::CF_REFLEXIVE) != 0);
    CHECK_TRUE((filter & cricket::CF_RELAY) != 0);
}

void TestP2pEnabledWithProxyForcesRelayOnly() {
    rtc::BasicNetworkManager net_mgr(nullptr, nullptr);
    cricket::BasicPortAllocator allocator(&net_mgr, nullptr, nullptr, nullptr);
    allocator.set_flags(
        cricket::PORTALLOCATOR_ENABLE_IPV6 |
        cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI);
    allocator.SetCandidateFilter(cricket::CF_ALL);

    configureAllocatorLikeEngine(
        &allocator,
        /*enableP2P=*/true,
        /*enableTCP=*/true,
        /*hasProxy=*/true);

    const uint32_t flags = allocator.flags();
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_UDP) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_DISABLE_STUN) != 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6) == 0);
    CHECK_TRUE((flags & cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI) == 0);

    const uint32_t filter = allocator.candidate_filter();
    CHECK_TRUE((filter & cricket::CF_HOST) == 0);
    CHECK_TRUE((filter & cricket::CF_REFLEXIVE) == 0);
    CHECK_TRUE((filter & cricket::CF_RELAY) != 0);
}

void TestStunServerSuppression() {
    struct TestServer {
        std::string host;
        uint16_t port;
        bool isTurn;
    };

    const std::vector<TestServer> servers = {
        {"198.51.100.1", 3478, false},
        {"203.0.113.10", 3478, true},
        {"198.51.100.2", 3478, false},
    };

    auto collectStunCount = [&](bool enableP2P, bool hasProxy) {
        size_t stunCount = 0;
        size_t turnCount = 0;
        for (const auto &server : servers) {
            if (server.isTurn) {
                turnCount++;
            } else if (tgcalls::shouldPopulateStunServers(enableP2P, hasProxy)) {
                stunCount++;
            }
        }
        CHECK_EQ(turnCount, size_t{1});
        return stunCount;
    };

    CHECK_EQ(collectStunCount(/*enableP2P=*/false, /*hasProxy=*/false), size_t{0});
    CHECK_EQ(collectStunCount(/*enableP2P=*/false, /*hasProxy=*/true), size_t{0});
    CHECK_EQ(collectStunCount(/*enableP2P=*/true, /*hasProxy=*/true), size_t{0});
    CHECK_EQ(collectStunCount(/*enableP2P=*/true, /*hasProxy=*/false), size_t{2});
}

void TestOutboundCandidateFiltering() {
    const cricket::Candidate hostLan = makeCandidate(cricket::LOCAL_PORT_TYPE, "192.168.1.42", 50000);
    const cricket::Candidate hostIpv6 = makeCandidate(cricket::LOCAL_PORT_TYPE, "2001:db8::42", 50001);
    const cricket::Candidate srflx = makeCandidate(cricket::STUN_PORT_TYPE, "198.51.100.9", 50002);
    const cricket::Candidate prflx = makeCandidate(cricket::PRFLX_PORT_TYPE, "198.51.100.10", 50003);
    const cricket::Candidate turnRelay = makeCandidate(cricket::RELAY_PORT_TYPE, "203.0.113.10", 50004);
    const cricket::Candidate standaloneReflector = makeCandidate(
        cricket::RELAY_PORT_TYPE,
        "reflector-7-1.reflector",
        599);
    const cricket::Candidate spoofedHostReflector = makeCandidate(
        cricket::LOCAL_PORT_TYPE,
        "reflector-7-1.reflector",
        599);

    // enableP2P == false (no proxy): drop host, srflx, prflx; keep relay & standalone .reflector relay.
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(hostLan, false, false));
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(hostIpv6, false, false));
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(srflx, false, false));
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(prflx, false, false));
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(spoofedHostReflector, false, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(turnRelay, false, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(standaloneReflector, false, false));

    // enableP2P == true (no proxy): allow all candidate types.
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(hostLan, true, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(hostIpv6, true, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(srflx, true, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(prflx, true, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(turnRelay, true, false));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(standaloneReflector, true, false));

    // enableP2P == true with proxy: relay-only.
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(hostLan, true, true));
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(srflx, true, true));
    CHECK_TRUE(!tgcalls::shouldAllowOutboundCandidate(prflx, true, true));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(turnRelay, true, true));
    CHECK_TRUE(tgcalls::shouldAllowOutboundCandidate(standaloneReflector, true, true));
}

void TestNullPortAllocatorIsSafe() {
    tgcalls::applyRelayOnlyPolicy(nullptr, true);
    tgcalls::applyRelayOnlyPolicy(nullptr, false);
}

} // namespace

int main() {
    TestRelayOnlyDisablesHostReflexiveAdapterEnumAndIpv6();
    TestRelayOnlyWithTcpEnabledStillBlocksHostGathering();
    TestP2pEnabledWithoutProxyUnchanged();
    TestP2pEnabledWithProxyForcesRelayOnly();
    TestStunServerSuppression();
    TestOutboundCandidateFiltering();
    TestNullPortAllocatorIsSafe();

    if (g_failures > 0) {
        std::printf("FAILED: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS: all RelayPolicy tests succeeded\n");
    return 0;
}
