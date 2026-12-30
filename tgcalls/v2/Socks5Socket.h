#ifndef TGCALLS_V2_SOCKS5_SOCKET_H
#define TGCALLS_V2_SOCKS5_SOCKET_H

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "rtc_base/logging.h"
#include "rtc_base/socket.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/third_party/sigslot/sigslot.h"

namespace tgcalls {

// Asynchronous RFC 1928 / RFC 1929 SOCKS5 TCP client socket wrapper.
// Wraps an underlying rtc::Socket, completes the SOCKS5 greeting, optional
// username/password authentication, and CONNECT request (using ATYP 0x03
// domain-name remote DNS whenever dest_address is unresolved), and only
// emits SignalConnectEvent once the tunnel is established. Fails closed on
// any protocol, auth, or address error.
class Socks5ClientSocket : public rtc::Socket, public sigslot::has_slots<> {
public:
    Socks5ClientSocket(rtc::Socket *underlying,
                       const rtc::SocketAddress &dest_address,
                       const std::string &username,
                       const std::string &password)
        : underlying_(underlying),
          dest_address_(dest_address),
          username_(username),
          password_(password) {
        if (underlying_) {
            underlying_->SignalConnectEvent.connect(this, &Socks5ClientSocket::OnUnderlyingConnect);
            underlying_->SignalReadEvent.connect(this, &Socks5ClientSocket::OnUnderlyingRead);
            underlying_->SignalWriteEvent.connect(this, &Socks5ClientSocket::OnUnderlyingWrite);
            underlying_->SignalCloseEvent.connect(this, &Socks5ClientSocket::OnUnderlyingClose);
        }
    }

    ~Socks5ClientSocket() override {
        Close();
    }

    Socks5ClientSocket(const Socks5ClientSocket &) = delete;
    Socks5ClientSocket &operator=(const Socks5ClientSocket &) = delete;

    rtc::SocketAddress GetLocalAddress() const override {
        return underlying_ ? underlying_->GetLocalAddress() : rtc::SocketAddress();
    }

    rtc::SocketAddress GetRemoteAddress() const override {
        return dest_address_;
    }

    int Bind(const rtc::SocketAddress &addr) override {
        return underlying_ ? underlying_->Bind(addr) : -1;
    }

    int Connect(const rtc::SocketAddress &proxy_address) override {
        if (!underlying_) {
            error_ = EBADF;
            state_ = HandshakeState::kFailed;
            return -1;
        }
        if (proxy_address.port() == 0 ||
            (proxy_address.IsUnresolvedIP() && proxy_address.hostname().empty())) {
            RTC_LOG(LS_ERROR) << "SOCKS5: invalid proxy address";
            FailAndClose(EINVAL);
            return -1;
        }
        if (dest_address_.port() == 0) {
            RTC_LOG(LS_ERROR) << "SOCKS5: invalid destination port 0";
            FailAndClose(EINVAL);
            return -1;
        }
        if ((!username_.empty() || !password_.empty()) &&
            (username_.size() > 255 || password_.size() > 255)) {
            RTC_LOG(LS_ERROR) << "SOCKS5: username or password exceeds 255 bytes";
            FailAndClose(EINVAL);
            return -1;
        }
        if (dest_address_.IsUnresolvedIP()) {
            const std::string &host = dest_address_.hostname();
            if (host.empty() || host.size() > 255) {
                RTC_LOG(LS_ERROR) << "SOCKS5: invalid destination hostname length";
                FailAndClose(EINVAL);
                return -1;
            }
        }

        state_ = HandshakeState::kConnectingProxy;
        const int res = underlying_->Connect(proxy_address);
        if (res < 0) {
            const int err = underlying_->GetError();
            if (!IsBlockingError(err)) {
                RTC_LOG(LS_ERROR) << "SOCKS5: underlying connect failed with error " << err;
                FailAndClose(err ? err : ECONNREFUSED);
                return -1;
            }
            return 0;
        }

        // If underlying_->Connect completed synchronously without firing
        // SignalConnectEvent yet, start the SOCKS5 handshake now.
        if (state_ == HandshakeState::kConnectingProxy &&
            underlying_->GetState() == CS_CONNECTED) {
            StartGreeting();
        }
        return 0;
    }

    int Send(const void *pv, size_t cb) override {
        if (state_ != HandshakeState::kConnected || !underlying_) {
            error_ = (state_ == HandshakeState::kFailed || state_ == HandshakeState::kInit)
                ? ENOTCONN
                : EWOULDBLOCK;
            return -1;
        }
        return underlying_->Send(pv, cb);
    }

    int SendTo(const void *pv, size_t cb, const rtc::SocketAddress &addr) override {
        if (state_ != HandshakeState::kConnected || !underlying_) {
            error_ = (state_ == HandshakeState::kFailed || state_ == HandshakeState::kInit)
                ? ENOTCONN
                : EWOULDBLOCK;
            return -1;
        }
        return underlying_->SendTo(pv, cb, addr);
    }

    int Recv(void *pv, size_t cb, int64_t *timestamp) override {
        if (state_ != HandshakeState::kConnected || !underlying_) {
            error_ = (state_ == HandshakeState::kFailed || state_ == HandshakeState::kInit)
                ? ENOTCONN
                : EWOULDBLOCK;
            return -1;
        }
        return underlying_->Recv(pv, cb, timestamp);
    }

    int RecvFrom(void *pv,
                 size_t cb,
                 rtc::SocketAddress *paddr,
                 int64_t *timestamp) override {
        if (state_ != HandshakeState::kConnected || !underlying_) {
            error_ = (state_ == HandshakeState::kFailed || state_ == HandshakeState::kInit)
                ? ENOTCONN
                : EWOULDBLOCK;
            return -1;
        }
        const int res = underlying_->RecvFrom(pv, cb, paddr, timestamp);
        if (res >= 0 && paddr) {
            *paddr = dest_address_;
        }
        return res;
    }

    int Listen(int backlog) override {
        return underlying_ ? underlying_->Listen(backlog) : -1;
    }

    rtc::Socket *Accept(rtc::SocketAddress *paddr) override {
        return underlying_ ? underlying_->Accept(paddr) : nullptr;
    }

    int Close() override {
        state_ = HandshakeState::kFailed;
        in_buf_.clear();
        out_buf_.clear();
        out_offset_ = 0;
        if (underlying_) {
            return underlying_->Close();
        }
        return 0;
    }

    int GetError() const override {
        if (error_ != 0) {
            return error_;
        }
        return underlying_ ? underlying_->GetError() : 0;
    }

    void SetError(int error) override {
        error_ = error;
        if (underlying_) {
            underlying_->SetError(error);
        }
    }

    ConnState GetState() const override {
        switch (state_) {
            case HandshakeState::kInit:
            case HandshakeState::kFailed:
                return CS_CLOSED;
            case HandshakeState::kConnectingProxy:
            case HandshakeState::kGreetingSent:
            case HandshakeState::kAuthSent:
            case HandshakeState::kConnectSent:
                return CS_CONNECTING;
            case HandshakeState::kConnected:
                return underlying_ ? underlying_->GetState() : CS_CLOSED;
        }
        return CS_CLOSED;
    }

    int GetOption(Option opt, int *value) override {
        return underlying_ ? underlying_->GetOption(opt, value) : -1;
    }

    int SetOption(Option opt, int value) override {
        return underlying_ ? underlying_->SetOption(opt, value) : -1;
    }

private:
    enum class HandshakeState {
        kInit,
        kConnectingProxy,
        kGreetingSent,
        kAuthSent,
        kConnectSent,
        kConnected,
        kFailed,
    };

    static bool IsBlockingError(int err) {
#if defined(WEBRTC_WIN)
        return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
        return err == EWOULDBLOCK || err == EAGAIN || err == EINPROGRESS;
#endif
    }

    bool HasCredentials() const {
        return !username_.empty() || !password_.empty();
    }

    void QueueHandshakeBytes(const std::vector<uint8_t> &bytes) {
        out_buf_.insert(out_buf_.end(), bytes.begin(), bytes.end());
        FlushHandshakeOut();
    }

    void FlushHandshakeOut() {
        while (out_offset_ < out_buf_.size() && state_ != HandshakeState::kFailed) {
            const int sent = underlying_->Send(
                out_buf_.data() + out_offset_,
                out_buf_.size() - out_offset_);
            if (sent > 0) {
                out_offset_ += static_cast<size_t>(sent);
            } else if (sent < 0) {
                const int err = underlying_->GetError();
                if (IsBlockingError(err)) {
                    return;
                }
                RTC_LOG(LS_ERROR) << "SOCKS5: send failed during handshake with error " << err;
                FailAndClose(err ? err : ECONNRESET);
                return;
            } else {
                FailAndClose(ECONNRESET);
                return;
            }
        }
        if (out_offset_ == out_buf_.size()) {
            out_buf_.clear();
            out_offset_ = 0;
        }
    }

    void StartGreeting() {
        std::vector<uint8_t> greeting;
        greeting.push_back(0x05); // VER = SOCKS5
        if (HasCredentials()) {
            greeting.push_back(0x02); // NMETHODS = 2
            greeting.push_back(0x00); // NO AUTHENTICATION REQUIRED
            greeting.push_back(0x02); // USERNAME/PASSWORD (RFC 1929)
        } else {
            greeting.push_back(0x01); // NMETHODS = 1
            greeting.push_back(0x00); // NO AUTHENTICATION REQUIRED
        }
        in_buf_.clear();
        state_ = HandshakeState::kGreetingSent;
        QueueHandshakeBytes(greeting);
    }

    void SendUsernamePasswordAuth() {
        std::vector<uint8_t> auth;
        auth.reserve(3 + username_.size() + password_.size());
        auth.push_back(0x01); // RFC 1929 subnegotiation version
        auth.push_back(static_cast<uint8_t>(username_.size()));
        auth.insert(auth.end(), username_.begin(), username_.end());
        auth.push_back(static_cast<uint8_t>(password_.size()));
        auth.insert(auth.end(), password_.begin(), password_.end());
        in_buf_.clear();
        state_ = HandshakeState::kAuthSent;
        QueueHandshakeBytes(auth);
    }

    void SendConnectRequest() {
        std::vector<uint8_t> req;
        req.push_back(0x05); // VER = SOCKS5
        req.push_back(0x01); // CMD = CONNECT
        req.push_back(0x00); // RSV = 0x00

        if (dest_address_.IsUnresolvedIP() ||
            dest_address_.ipaddr().family() == AF_UNSPEC) {
            const std::string &host = dest_address_.hostname();
            if (host.empty() || host.size() > 255) {
                RTC_LOG(LS_ERROR) << "SOCKS5: invalid domain hostname for CONNECT";
                FailAndClose(EINVAL);
                return;
            }
            req.push_back(0x03); // ATYP = DOMAINNAME (remote DNS on proxy)
            req.push_back(static_cast<uint8_t>(host.size()));
            req.insert(req.end(), host.begin(), host.end());
        } else if (dest_address_.ipaddr().family() == AF_INET) {
            req.push_back(0x01); // ATYP = IPv4
            const in_addr addr4 = dest_address_.ipaddr().ipv4_address();
            const auto *bytes = reinterpret_cast<const uint8_t *>(&addr4);
            req.insert(req.end(), bytes, bytes + 4);
        } else if (dest_address_.ipaddr().family() == AF_INET6) {
            req.push_back(0x04); // ATYP = IPv6
            const in6_addr addr6 = dest_address_.ipaddr().ipv6_address();
            const auto *bytes = reinterpret_cast<const uint8_t *>(&addr6);
            req.insert(req.end(), bytes, bytes + 16);
        } else {
            RTC_LOG(LS_ERROR) << "SOCKS5: unsupported destination address family";
            FailAndClose(EAFNOSUPPORT);
            return;
        }

        const uint16_t port = dest_address_.port();
        req.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
        req.push_back(static_cast<uint8_t>(port & 0xFF));

        in_buf_.clear();
        state_ = HandshakeState::kConnectSent;
        QueueHandshakeBytes(req);
    }

    // Reads at most `target_total - in_buf_.size()` bytes so we never consume
    // post-handshake application bytes from the underlying socket.
    // Returns true if `in_buf_.size() == target_total`, false if more data is
    // needed or on error (in which case state_ becomes kFailed).
    bool ReadExactHandshakeBytes(size_t target_total) {
        while (in_buf_.size() < target_total) {
            const size_t remaining = target_total - in_buf_.size();
            const size_t prev_size = in_buf_.size();
            in_buf_.resize(prev_size + remaining);
            const int recvd = underlying_->Recv(in_buf_.data() + prev_size, remaining, nullptr);
            if (recvd > 0) {
                in_buf_.resize(prev_size + static_cast<size_t>(recvd));
            } else if (recvd == 0) {
                in_buf_.resize(prev_size);
                RTC_LOG(LS_ERROR) << "SOCKS5: proxy closed connection during handshake";
                FailAndClose(ECONNRESET);
                return false;
            } else {
                in_buf_.resize(prev_size);
                const int err = underlying_->GetError();
                if (IsBlockingError(err)) {
                    return false;
                }
                RTC_LOG(LS_ERROR) << "SOCKS5: recv failed during handshake with error " << err;
                FailAndClose(err ? err : ECONNRESET);
                return false;
            }
        }
        return true;
    }

    void OnUnderlyingConnect(rtc::Socket * /*socket*/) {
        if (state_ != HandshakeState::kConnectingProxy) {
            return;
        }
        StartGreeting();
    }

    void OnUnderlyingWrite(rtc::Socket * /*socket*/) {
        if (state_ == HandshakeState::kConnected) {
            SignalWriteEvent(this);
            return;
        }
        if (state_ != HandshakeState::kFailed && out_offset_ < out_buf_.size()) {
            FlushHandshakeOut();
        }
    }

    void OnUnderlyingRead(rtc::Socket * /*socket*/) {
        if (state_ == HandshakeState::kConnected) {
            SignalReadEvent(this);
            return;
        }
        if (state_ == HandshakeState::kFailed) {
            return;
        }

        if (state_ == HandshakeState::kGreetingSent) {
            if (!ReadExactHandshakeBytes(2)) {
                return;
            }
            const uint8_t ver = in_buf_[0];
            const uint8_t method = in_buf_[1];
            if (ver != 0x05) {
                RTC_LOG(LS_ERROR) << "SOCKS5: invalid greeting reply version " << static_cast<int>(ver);
                FailAndClose(EPROTO);
                return;
            }
            if (method == 0x00) {
                SendConnectRequest();
            } else if (method == 0x02 && HasCredentials()) {
                SendUsernamePasswordAuth();
            } else {
                RTC_LOG(LS_ERROR) << "SOCKS5: proxy rejected authentication method " << static_cast<int>(method);
                FailAndClose(EACCES);
            }
            return;
        }

        if (state_ == HandshakeState::kAuthSent) {
            if (!ReadExactHandshakeBytes(2)) {
                return;
            }
            const uint8_t ver = in_buf_[0];
            const uint8_t status = in_buf_[1];
            if (ver != 0x01 || status != 0x00) {
                RTC_LOG(LS_ERROR) << "SOCKS5: RFC 1929 authentication failed (ver="
                                  << static_cast<int>(ver) << ", status="
                                  << static_cast<int>(status) << ")";
                FailAndClose(EACCES);
                return;
            }
            SendConnectRequest();
            return;
        }

        if (state_ == HandshakeState::kConnectSent) {
            if (in_buf_.size() < 4) {
                if (!ReadExactHandshakeBytes(4)) {
                    return;
                }
            }
            const uint8_t ver = in_buf_[0];
            const uint8_t rep = in_buf_[1];
            const uint8_t atyp = in_buf_[3];
            if (ver != 0x05) {
                RTC_LOG(LS_ERROR) << "SOCKS5: invalid CONNECT reply version " << static_cast<int>(ver);
                FailAndClose(EPROTO);
                return;
            }
            if (rep != 0x00) {
                RTC_LOG(LS_ERROR) << "SOCKS5: CONNECT failed with REP=" << static_cast<int>(rep);
                FailAndClose(ECONNREFUSED);
                return;
            }

            size_t expected_len = 0;
            if (atyp == 0x01) {
                expected_len = 4 + 4 + 2; // IPv4 + port
            } else if (atyp == 0x04) {
                expected_len = 4 + 16 + 2; // IPv6 + port
            } else if (atyp == 0x03) {
                if (in_buf_.size() < 5) {
                    if (!ReadExactHandshakeBytes(5)) {
                        return;
                    }
                }
                expected_len = 4 + 1 + static_cast<size_t>(in_buf_[4]) + 2;
            } else {
                RTC_LOG(LS_ERROR) << "SOCKS5: unsupported ATYP in CONNECT reply " << static_cast<int>(atyp);
                FailAndClose(EPROTO);
                return;
            }

            if (!ReadExactHandshakeBytes(expected_len)) {
                return;
            }

            in_buf_.clear();
            out_buf_.clear();
            out_offset_ = 0;
            state_ = HandshakeState::kConnected;
            SignalConnectEvent(this);
            return;
        }
    }

    void OnUnderlyingClose(rtc::Socket * /*socket*/, int err) {
        if (state_ == HandshakeState::kFailed) {
            return;
        }
        state_ = HandshakeState::kFailed;
        error_ = err ? err : ECONNRESET;
        SignalCloseEvent(this, error_);
    }

    void FailAndClose(int err) {
        if (state_ == HandshakeState::kFailed) {
            return;
        }
        state_ = HandshakeState::kFailed;
        error_ = err;
        in_buf_.clear();
        out_buf_.clear();
        out_offset_ = 0;
        if (underlying_) {
            underlying_->Close();
        }
        SignalCloseEvent(this, error_);
    }

    std::unique_ptr<rtc::Socket> underlying_;
    rtc::SocketAddress dest_address_;
    std::string username_;
    std::string password_;
    HandshakeState state_ = HandshakeState::kInit;
    int error_ = 0;
    std::vector<uint8_t> out_buf_;
    size_t out_offset_ = 0;
    std::vector<uint8_t> in_buf_;
};

} // namespace tgcalls

#endif
