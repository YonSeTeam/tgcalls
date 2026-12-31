#ifndef TGCALLS_PROXY_DNS_RESOLVER_H
#define TGCALLS_PROXY_DNS_RESOLVER_H

#include <cerrno>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#ifndef TGCALLS_PROXY_DNS_RESOLVER_USE_TEST_STUBS
#include "api/async_dns_resolver.h"
#include "api/candidate.h"
#include "api/packet_socket_factory.h"
#include "rtc_base/logging.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/thread.h"
#endif

namespace tgcalls {

class ProxyFailClosedAsyncDnsResolverResult final : public webrtc::AsyncDnsResolverResult {
public:
    static constexpr int kDeniedError = EACCES;

    bool GetResolvedAddress(int /*family*/, rtc::SocketAddress * /*addr*/) const override {
        return false;
    }

    int GetError() const override {
        return kDeniedError;
    }
};

// Fail-closed AsyncDnsResolverInterface for proxied sessions.
//
// Rejects all DNS lookups without invoking OS DNS and posts the completion
// callback asynchronously on the calling network thread (or an injected
// TaskPoster in host tests), guarded against resolver destruction.
class ProxyFailClosedAsyncDnsResolver final : public webrtc::AsyncDnsResolverInterface {
public:
    using TaskPoster = std::function<void(absl::AnyInvocable<void()>)>;

    explicit ProxyFailClosedAsyncDnsResolver(TaskPoster taskPoster = nullptr) :
    _taskPoster(std::move(taskPoster)),
    _alive(std::make_shared<bool>(true)) {
    }

    ~ProxyFailClosedAsyncDnsResolver() override {
        *_alive = false;
    }

    void Start(const rtc::SocketAddress &addr, absl::AnyInvocable<void()> callback) override {
        postDeniedCallback(addr, std::move(callback));
    }

    void Start(const rtc::SocketAddress &addr, int /*family*/, absl::AnyInvocable<void()> callback) override {
        postDeniedCallback(addr, std::move(callback));
    }

    const webrtc::AsyncDnsResolverResult &result() const override {
        return _result;
    }

private:
    void postDeniedCallback(const rtc::SocketAddress &addr, absl::AnyInvocable<void()> callback) {
        RTC_LOG(LS_WARNING) << "ProxyFailClosedAsyncDnsResolver: blocked local DNS lookup for host '"
                            << addr.hostname() << "' while proxy is active";
        auto alive = _alive;
        auto task = [alive = std::move(alive), cb = std::move(callback)]() mutable {
            if (*alive && cb) {
                cb();
            }
        };
        if (_taskPoster) {
            _taskPoster(std::move(task));
        } else if (auto *thread = rtc::Thread::Current()) {
            thread->PostTask(std::move(task));
        }
    }

    TaskPoster _taskPoster;
    std::shared_ptr<bool> _alive;
    ProxyFailClosedAsyncDnsResolverResult _result;
};

class ProxyFailClosedAsyncDnsResolverFactory final : public webrtc::AsyncDnsResolverFactoryInterface {
public:
    using TaskPoster = ProxyFailClosedAsyncDnsResolver::TaskPoster;

    explicit ProxyFailClosedAsyncDnsResolverFactory(TaskPoster taskPoster = nullptr) :
    _taskPoster(std::move(taskPoster)) {
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &addr,
        absl::AnyInvocable<void()> callback
    ) override {
        auto resolver = Create();
        resolver->Start(addr, std::move(callback));
        return resolver;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAndResolve(
        const rtc::SocketAddress &addr,
        int family,
        absl::AnyInvocable<void()> callback
    ) override {
        auto resolver = Create();
        resolver->Start(addr, family, std::move(callback));
        return resolver;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> Create() override {
        return std::make_unique<ProxyFailClosedAsyncDnsResolver>(_taskPoster);
    }

private:
    TaskPoster _taskPoster;
};

// PacketSocketFactory wrapper that delegates socket creation to the underlying
// factory while returning a fail-closed AsyncDnsResolver when local DNS is
// blocked (e.g., when a SOCKS5 proxy is active).
class ProxySafePacketSocketFactory final : public rtc::PacketSocketFactory {
public:
    using TaskPoster = ProxyFailClosedAsyncDnsResolver::TaskPoster;

    ProxySafePacketSocketFactory(
        std::unique_ptr<rtc::PacketSocketFactory> impl,
        bool blockLocalDns,
        TaskPoster taskPoster = nullptr
    ) :
    _impl(std::move(impl)),
    _blockLocalDns(blockLocalDns),
    _taskPoster(std::move(taskPoster)) {
    }

    ~ProxySafePacketSocketFactory() override = default;

    rtc::AsyncPacketSocket *CreateUdpSocket(
        const rtc::SocketAddress &address,
        uint16_t min_port,
        uint16_t max_port
    ) override {
        return _impl ? _impl->CreateUdpSocket(address, min_port, max_port) : nullptr;
    }

    rtc::AsyncListenSocket *CreateServerTcpSocket(
        const rtc::SocketAddress &local_address,
        uint16_t min_port,
        uint16_t max_port,
        int opts
    ) override {
        return _impl ? _impl->CreateServerTcpSocket(local_address, min_port, max_port, opts) : nullptr;
    }

    rtc::AsyncPacketSocket *CreateClientTcpSocket(
        const rtc::SocketAddress &local_address,
        const rtc::SocketAddress &remote_address,
        const rtc::ProxyInfo &proxy_info,
        const std::string &user_agent,
        const rtc::PacketSocketTcpOptions &tcp_options
    ) override {
        return _impl
            ? _impl->CreateClientTcpSocket(local_address, remote_address, proxy_info, user_agent, tcp_options)
            : nullptr;
    }

    std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() override {
        if (_blockLocalDns) {
            return std::make_unique<ProxyFailClosedAsyncDnsResolver>(_taskPoster);
        }
        return _impl ? _impl->CreateAsyncDnsResolver() : nullptr;
    }

private:
    std::unique_ptr<rtc::PacketSocketFactory> _impl;
    bool _blockLocalDns = false;
    TaskPoster _taskPoster;
};

// Returns true when a remote candidate must be dropped to prevent local DNS
// resolution outside an active proxy. Checks IsUnresolvedIP() so pre-resolved
// standalone `.reflector` candidates (with SetResolvedIP) remain allowed.
inline bool shouldDropProxiedRemoteCandidate(
    const rtc::SocketAddress &address,
    bool hasProxy
) {
    return hasProxy && address.IsUnresolvedIP();
}

inline bool shouldDropProxiedRemoteCandidate(
    const cricket::Candidate &candidate,
    bool hasProxy
) {
    return shouldDropProxiedRemoteCandidate(candidate.address(), hasProxy);
}

} // namespace tgcalls

#endif
