#ifndef TGCALLS_FAIL_CLOSED_DNS_RESOLVER_H
#define TGCALLS_FAIL_CLOSED_DNS_RESOLVER_H

#include <cerrno>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <utility>

#include "DnsResolverPolicy.h"

#ifndef TGCALLS_FAIL_CLOSED_DNS_RESOLVER_USE_TEST_STUBS
#include "api/async_dns_resolver.h"
#include "api/candidate.h"
#include "api/jsep_ice_candidate.h"
#include "p2p/base/basic_async_resolver_factory.h"
#include "rtc_base/logging.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/thread.h"
#endif

namespace tgcalls {

class FailClosedAsyncDnsResolverResult final : public webrtc::AsyncDnsResolverResult {
public:
    static constexpr int kDeniedError = EACCES;

    bool GetResolvedAddress(int /*family*/, rtc::SocketAddress * /*addr*/) const override {
        return false;
    }

    int GetError() const override {
        return kDeniedError;
    }
};

// Policy-enforcing AsyncDnsResolverInterface.
//
// Fails closed by default: any hostname not present in the explicit
// host-configured allowlist is rejected without invoking OS DNS or any
// delegate resolver. Completion callbacks for denied lookups are posted
// asynchronously on the calling network thread (or injected TaskPoster in
// tests) and are guarded against resolver destruction.
class FailClosedAsyncDnsResolver final : public webrtc::AsyncDnsResolverInterface {
public:
    using TaskPoster = std::function<void(absl::AnyInvocable<void()>)>;

    FailClosedAsyncDnsResolver(
        std::shared_ptr<const std::set<std::string>> allowedHosts,
        std::shared_ptr<webrtc::AsyncDnsResolverFactoryInterface> delegateFactory,
        TaskPoster taskPoster = nullptr
    ) :
    _allowedHosts(std::move(allowedHosts)),
    _delegateFactory(std::move(delegateFactory)),
    _taskPoster(std::move(taskPoster)),
    _alive(std::make_shared<bool>(true)) {
    }

    ~FailClosedAsyncDnsResolver() override {
        *_alive = false;
        _inner.reset();
    }

    void Start(const rtc::SocketAddress &addr, absl::AnyInvocable<void()> callback) override {
        _inner.reset();
        if (isAllowed(addr)) {
            _inner = _delegateFactory->Create();
            if (_inner) {
                _inner->Start(addr, std::move(callback));
                return;
            }
        }
        postDeniedCallback(addr, std::move(callback));
    }

    void Start(const rtc::SocketAddress &addr, int family, absl::AnyInvocable<void()> callback) override {
        _inner.reset();
        if (isAllowed(addr)) {
            _inner = _delegateFactory->Create();
            if (_inner) {
                _inner->Start(addr, family, std::move(callback));
                return;
            }
        }
        postDeniedCallback(addr, std::move(callback));
    }

    const webrtc::AsyncDnsResolverResult &result() const override {
        if (_inner) {
            return _inner->result();
        }
        return _deniedResult;
    }

private:
    bool isAllowed(const rtc::SocketAddress &addr) const {
        if (!_delegateFactory || !_allowedHosts || _allowedHosts->empty()) {
            return false;
        }
        const std::string normalized = normalizeDnsHostname(addr.hostname());
        if (normalized.empty() || isLocalOrReflectorHostname(normalized)) {
            return false;
        }
        return _allowedHosts->find(normalized) != _allowedHosts->end();
    }

    void postDeniedCallback(const rtc::SocketAddress &addr, absl::AnyInvocable<void()> callback) {
        RTC_LOG(LS_WARNING) << "FailClosedAsyncDnsResolver: blocked DNS lookup for host '"
                            << addr.hostname() << "'";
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

    std::shared_ptr<const std::set<std::string>> _allowedHosts;
    std::shared_ptr<webrtc::AsyncDnsResolverFactoryInterface> _delegateFactory;
    TaskPoster _taskPoster;
    std::shared_ptr<bool> _alive;
    std::unique_ptr<webrtc::AsyncDnsResolverInterface> _inner;
    FailClosedAsyncDnsResolverResult _deniedResult;
};

class FailClosedAsyncDnsResolverFactory final : public webrtc::AsyncDnsResolverFactoryInterface {
public:
    using TaskPoster = FailClosedAsyncDnsResolver::TaskPoster;

    // Default fail-closed factory: denies all DNS lookups without OS DNS.
    explicit FailClosedAsyncDnsResolverFactory(TaskPoster taskPoster = nullptr) :
    _allowedHosts(std::make_shared<std::set<std::string>>()),
    _taskPoster(std::move(taskPoster)) {
    }

    // Allowlist-enforced factory: resolves only exact normalized hostnames in
    // `allowedHosts` via `delegateFactory` (defaults to BasicAsyncDnsResolverFactory
    // when `allowedHosts` is non-empty).
    explicit FailClosedAsyncDnsResolverFactory(
        std::set<std::string> allowedHosts,
        std::shared_ptr<webrtc::AsyncDnsResolverFactoryInterface> delegateFactory = nullptr,
        TaskPoster taskPoster = nullptr
    ) :
    _allowedHosts(normalizeAllowlist(std::move(allowedHosts))),
    _delegateFactory(std::move(delegateFactory)),
    _taskPoster(std::move(taskPoster)) {
        if (!_allowedHosts->empty() && !_delegateFactory) {
            _delegateFactory = std::make_shared<webrtc::BasicAsyncDnsResolverFactory>();
        }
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
        return std::make_unique<FailClosedAsyncDnsResolver>(
            _allowedHosts,
            _delegateFactory,
            _taskPoster
        );
    }

private:
    static std::shared_ptr<const std::set<std::string>> normalizeAllowlist(std::set<std::string> rawHosts) {
        auto normalizedSet = std::make_shared<std::set<std::string>>();
        for (const auto &host : rawHosts) {
            const std::string normalized = normalizeDnsHostname(host);
            if (!normalized.empty() && !isNumericIpLiteral(normalized) && !isLocalOrReflectorHostname(normalized)) {
                normalizedSet->insert(normalized);
            }
        }
        return normalizedSet;
    }

    std::shared_ptr<const std::set<std::string>> _allowedHosts;
    std::shared_ptr<webrtc::AsyncDnsResolverFactoryInterface> _delegateFactory;
    TaskPoster _taskPoster;
};

inline bool isAllowedRemoteSocketAddress(
    const rtc::SocketAddress &address,
    bool allowSyntheticReflector
) {
    if (!address.IsUnresolvedIP()) {
        return true;
    }
    return isAllowedRemoteCandidateHost(address.hostname(), allowSyntheticReflector);
}

inline bool isAllowedRemoteCandidate(
    const cricket::Candidate &candidate,
    bool allowSyntheticReflector
) {
    return isAllowedRemoteSocketAddress(candidate.address(), allowSyntheticReflector);
}

inline bool isAllowedRemoteIceCandidate(
    const webrtc::IceCandidateInterface *candidate,
    bool allowSyntheticReflector
) {
    if (!candidate) {
        return false;
    }
    return isAllowedRemoteCandidate(candidate->candidate(), allowSyntheticReflector);
}

} // namespace tgcalls

#endif
