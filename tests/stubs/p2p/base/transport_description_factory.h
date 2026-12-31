#ifndef TESTS_STUBS_P2P_BASE_TRANSPORT_DESCRIPTION_FACTORY_H
#define TESTS_STUBS_P2P_BASE_TRANSPORT_DESCRIPTION_FACTORY_H

#include <memory>
#include <string>
#include <vector>

#include "api/rtp_parameters.h"
#include "rtc_base/rtc_certificate_generator.h"

namespace cricket {

enum IceMode {
    ICEMODE_FULL,
};

enum ConnectionRole {
    CONNECTIONROLE_ACTPASS,
};

struct TransportDescription {
    TransportDescription(
        const std::vector<std::string> &,
        const std::string &,
        const std::string &,
        IceMode,
        ConnectionRole,
        const rtc::SSLFingerprint *) {}
};

struct TransportInfo {
    std::string content_name;
    TransportDescription description;

    TransportInfo(std::string name, TransportDescription desc)
        : content_name(std::move(name)), description(std::move(desc)) {}
};

class TransportDescriptionFactory {
public:
    explicit TransportDescriptionFactory(const webrtc::FieldTrialsView &) {}

    void set_certificate(const std::shared_ptr<rtc::RTCCertificate> &) {}
};

} // namespace cricket

#endif
