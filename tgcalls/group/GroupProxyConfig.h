#ifndef TGCALLS_GROUP_PROXY_CONFIG_H
#define TGCALLS_GROUP_PROXY_CONFIG_H

#include <cstdint>
#include <string>
#include <string_view>

#include "../Instance.h"

namespace tgcalls {

inline constexpr const char *kGroupProxyUserAgent = "t/1.0";

struct GroupProxyBitmasks {
    uint32_t disableUdp = 0;
    uint32_t disableStun = 0;
    uint32_t disableAdapterEnumeration = 0;
    uint32_t cfHost = 0;
    uint32_t cfReflexive = 0;
};

struct GroupProxyPolicy {
    bool hasProxy = false;
    uint32_t portAllocatorFlags = 0;
    uint32_t candidateFilter = 0;
    bool forceRelayIceTransport = false;
};

inline bool hasTurnRelayUrl(std::string_view url) {
    if (url.size() < 5) {
        return false;
    }
    auto lower = [](char c) -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    };
    const bool isTurn = lower(url[0]) == 't'
        && lower(url[1]) == 'u'
        && lower(url[2]) == 'r'
        && lower(url[3]) == 'n';
    if (!isTurn) {
        return false;
    }
    return url[4] == ':' || (url.size() >= 6 && lower(url[4]) == 's' && url[5] == ':');
}

template <typename IceServerList>
inline bool hasTurnRelayServers(IceServerList const &servers) {
    for (auto const &server : servers) {
        for (auto const &url : server.urls) {
            if (hasTurnRelayUrl(url)) {
                return true;
            }
        }
    }
    return false;
}

inline GroupProxyPolicy computeGroupProxyPolicy(
    uint32_t baseFlags,
    uint32_t baseCandidateFilter,
    bool hasProxy,
    bool hasTurnRelays,
    GroupProxyBitmasks const &masks) {
    GroupProxyPolicy policy;
    policy.hasProxy = hasProxy;
    policy.portAllocatorFlags = baseFlags;
    policy.candidateFilter = baseCandidateFilter;
    policy.forceRelayIceTransport = false;

    if (!hasProxy) {
        return policy;
    }

    policy.portAllocatorFlags |= masks.disableUdp;
    policy.portAllocatorFlags |= masks.disableStun;
    policy.portAllocatorFlags |= masks.disableAdapterEnumeration;
    policy.candidateFilter &= ~(masks.cfReflexive | masks.cfHost);
    policy.forceRelayIceTransport = hasTurnRelays;
    return policy;
}

template <typename PortAllocatorT, typename MakeProxyInfoFn>
inline GroupProxyPolicy applyGroupProxyToPortAllocator(
    PortAllocatorT *portAllocator,
    Proxy const *proxy,
    uint32_t baseFlags,
    bool hasTurnRelays,
    GroupProxyBitmasks const &masks,
    MakeProxyInfoFn &&makeProxyInfo) {
    const bool hasProxy = proxy != nullptr;
    const GroupProxyPolicy policy = computeGroupProxyPolicy(
        baseFlags,
        portAllocator->candidate_filter(),
        hasProxy,
        hasTurnRelays,
        masks);

    if (hasProxy) {
        portAllocator->set_proxy(kGroupProxyUserAgent, makeProxyInfo(*proxy));
        portAllocator->SetCandidateFilter(policy.candidateFilter);
    }

    portAllocator->set_flags(policy.portAllocatorFlags);
    return policy;
}

} // namespace tgcalls

#endif
