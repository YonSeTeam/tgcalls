#ifndef TGCALLS_PROXY_CONFIG_H
#define TGCALLS_PROXY_CONFIG_H

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "Instance.h"
#include "api/candidate.h"
#include "p2p/base/p2p_constants.h"
#include "p2p/base/port.h"
#include "p2p/client/basic_port_allocator.h"
#include "rtc_base/socket_address.h"

namespace tgcalls {

class TgCallsCryptStringImpl : public rtc::CryptStringImpl {
public:
    explicit TgCallsCryptStringImpl(std::string const &value) :
    _value(value) {
    }

    ~TgCallsCryptStringImpl() override = default;

    size_t GetLength() const override {
        return _value.size();
    }

    void CopyTo(char *dest, bool nullterminate) const override {
        if (!_value.empty()) {
            std::memcpy(dest, _value.data(), _value.size());
        }
        if (nullterminate) {
            dest[_value.size()] = '\0';
        }
    }

    std::string UrlEncode() const override {
        return _value;
    }

    CryptStringImpl *Copy() const override {
        return new TgCallsCryptStringImpl(_value);
    }

    void CopyRawTo(std::vector<unsigned char> *dest) const override {
        dest->resize(_value.size());
        if (!_value.empty()) {
            std::memcpy(dest->data(), _value.data(), _value.size());
        }
    }

private:
    std::string _value;
};

inline rtc::ProxyInfo buildSocks5ProxyInfo(Proxy const &proxy) {
    rtc::ProxyInfo proxyInfo;
    proxyInfo.type = rtc::ProxyType::PROXY_SOCKS5;
    proxyInfo.address = rtc::SocketAddress(proxy.host, proxy.port);
    proxyInfo.username = proxy.login;
    proxyInfo.password = rtc::CryptString(TgCallsCryptStringImpl(proxy.password));
    return proxyInfo;
}

inline void applyProxyToPortAllocator(cricket::BasicPortAllocator *portAllocator, Proxy const &proxy) {
    if (!portAllocator) {
        return;
    }

    portAllocator->set_proxy("t/1.0", buildSocks5ProxyInfo(proxy));

    uint32_t flags = portAllocator->flags();
    flags |= cricket::PORTALLOCATOR_DISABLE_UDP;
    flags |= cricket::PORTALLOCATOR_DISABLE_STUN;
    flags |= cricket::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION;
    portAllocator->set_flags(flags);

    uint32_t candidateFilter = portAllocator->candidate_filter();
    candidateFilter &= ~(cricket::CF_REFLEXIVE | cricket::CF_HOST);
    portAllocator->SetCandidateFilter(candidateFilter);
}

inline bool shouldUseAllIceTransports(bool enableP2P, bool hasProxy) {
    return enableP2P && !hasProxy;
}

inline bool shouldAllowCandidateWithProxy(cricket::Candidate const &candidate, bool hasProxy) {
    if (!hasProxy) {
        return true;
    }
    return candidate.type() == cricket::RELAY_PORT_TYPE;
}

inline std::string buildTurnServerUrl(rtc::SocketAddress const &address, uint16_t port, bool isTcp) {
    std::string url = "turn:" + address.HostAsURIString() + ":" + std::to_string(port);
    if (isTcp) {
        url += "?transport=tcp";
    }
    return url;
}

} // namespace tgcalls

#endif
