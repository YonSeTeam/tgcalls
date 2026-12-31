#ifndef TESTS_STUBS_RTC_BASE_RTC_CERTIFICATE_GENERATOR_H
#define TESTS_STUBS_RTC_BASE_RTC_CERTIFICATE_GENERATOR_H

#include <cstdint>
#include <memory>

#include "absl/types/optional.h"

namespace rtc {

class UniqueRandomIdGenerator {
public:
    uint32_t GenerateId() {
        return ++_nextId;
    }

private:
    uint32_t _nextId = 1000;
};

enum KeyType {
    KT_ECDSA,
};

struct KeyParams {
    explicit KeyParams(KeyType) {}
};

struct RTCCertificate {};

struct SSLFingerprint {
    static std::unique_ptr<SSLFingerprint> CreateFromCertificate(const RTCCertificate &) {
        return std::make_unique<SSLFingerprint>();
    }
};

class RTCCertificateGenerator {
public:
    static std::shared_ptr<RTCCertificate> GenerateCertificate(
        const KeyParams &,
        absl::optional<uint64_t>) {
        return std::make_shared<RTCCertificate>();
    }
};

} // namespace rtc

#endif
