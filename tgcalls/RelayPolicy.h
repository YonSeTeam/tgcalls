#ifndef TGCALLS_RELAY_POLICY_H
#define TGCALLS_RELAY_POLICY_H

#include <cstdint>

#include "api/candidate.h"
#include "p2p/base/p2p_constants.h"
#include "p2p/base/port.h"
#include "p2p/client/basic_port_allocator.h"

namespace tgcalls {

inline bool isRelayOnlyIce(bool enableP2P, bool hasProxy = false) {
    return !enableP2P || hasProxy;
}

inline bool shouldEnableIpv6Gathering(bool enableP2P, bool hasProxy = false) {
    return !isRelayOnlyIce(enableP2P, hasProxy);
}

inline bool shouldPopulateStunServers(bool enableP2P, bool hasProxy = false) {
    return !isRelayOnlyIce(enableP2P, hasProxy);
}

inline void applyRelayOnlyPolicy(cricket::BasicPortAllocator *portAllocator, bool relayOnly) {
    if (!portAllocator || !relayOnly) {
        return;
    }

    uint32_t flags = portAllocator->flags();
    flags &= ~(cricket::PORTALLOCATOR_ENABLE_IPV6 |
               cricket::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI);
    flags |= cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION;
    flags |= cricket::PORTALLOCATOR_DISABLE_UDP;
    flags |= cricket::PORTALLOCATOR_DISABLE_STUN;
    portAllocator->set_flags(flags);

    uint32_t candidateFilter = portAllocator->candidate_filter();
    candidateFilter &= ~(cricket::CF_HOST | cricket::CF_REFLEXIVE);
    portAllocator->SetCandidateFilter(candidateFilter);
}

inline bool shouldAllowOutboundCandidate(
    cricket::Candidate const &candidate,
    bool enableP2P,
    bool hasProxy = false) {
    if (!isRelayOnlyIce(enableP2P, hasProxy)) {
        return true;
    }
    return candidate.type() == cricket::RELAY_PORT_TYPE;
}

} // namespace tgcalls

#endif
