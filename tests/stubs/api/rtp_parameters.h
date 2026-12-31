#ifndef TESTS_STUBS_API_RTP_PARAMETERS_H
#define TESTS_STUBS_API_RTP_PARAMETERS_H

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string>

#ifndef RTC_FATAL
namespace rtc_stub {
struct FatalLog {
    std::ostream &stream() { return std::cerr; }
    [[noreturn]] ~FatalLog() {
        std::cerr << std::endl;
        std::abort();
    }
};
} // namespace rtc_stub
#define RTC_FATAL() rtc_stub::FatalLog().stream()
#endif

namespace webrtc {

class FieldTrialsView {
public:
    virtual ~FieldTrialsView() = default;
};

enum class RtpTransceiverDirection {
    kSendRecv,
    kSendOnly,
    kRecvOnly,
    kInactive,
};

struct RtpExtension {
    static constexpr const char *kAbsSendTimeUri =
        "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time";
    static constexpr const char *kTransportSequenceNumberUri =
        "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";
    static constexpr const char *kVideoRotationUri =
        "urn:3gpp:video-orientation";

    std::string uri;
    int id = 0;

    RtpExtension() = default;
    RtpExtension(std::string uri_, int id_) : uri(std::move(uri_)), id(id_) {}

    bool operator==(const RtpExtension &rhs) const {
        return uri == rhs.uri && id == rhs.id;
    }
};

struct RtpHeaderExtensionCapability {
    std::string uri;
    int preferred_id = 0;

    RtpHeaderExtensionCapability() = default;
    RtpHeaderExtensionCapability(std::string uri_, int id_)
        : uri(std::move(uri_)), preferred_id(id_) {}
};

template <typename T>
class RTCErrorOr {
public:
    explicit RTCErrorOr(T value) : _ok(true), _value(std::move(value)) {}
    static RTCErrorOr Error() { return RTCErrorOr(); }

    bool ok() const { return _ok; }
    T MoveValue() { return std::move(_value); }

private:
    RTCErrorOr() : _ok(false) {}

    bool _ok = false;
    T _value{};
};

} // namespace webrtc

#endif
