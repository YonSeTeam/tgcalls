#ifndef TESTS_STUBS_PC_SESSION_DESCRIPTION_H
#define TESTS_STUBS_PC_SESSION_DESCRIPTION_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "api/rtp_parameters.h"
#include "media/base/media_engine.h"
#include "p2p/base/transport_description_factory.h"

namespace cricket {

class MediaContentDescription {
public:
    virtual ~MediaContentDescription() = default;
    virtual MediaType type() const = 0;

    webrtc::RtpTransceiverDirection direction() const { return _direction; }
    void set_direction(webrtc::RtpTransceiverDirection direction) { _direction = direction; }

    void set_rtcp_mux(bool enabled) { _rtcpMux = enabled; }
    bool rtcp_mux() const { return _rtcpMux; }

    const std::vector<webrtc::RtpExtension> &rtp_header_extensions() const {
        return _extensions;
    }
    void set_rtp_header_extensions(std::vector<webrtc::RtpExtension> extensions) {
        _extensions = std::move(extensions);
    }

    uint32_t ssrc() const { return _ssrc; }
    void set_ssrc(uint32_t ssrc) { _ssrc = ssrc; }

private:
    webrtc::RtpTransceiverDirection _direction = webrtc::RtpTransceiverDirection::kInactive;
    bool _rtcpMux = false;
    std::vector<webrtc::RtpExtension> _extensions;
    uint32_t _ssrc = 0;
};

class AudioContentDescription : public MediaContentDescription {
public:
    MediaType type() const override { return MEDIA_TYPE_AUDIO; }
};

class VideoContentDescription : public MediaContentDescription {
public:
    MediaType type() const override { return MEDIA_TYPE_VIDEO; }
};

enum class MediaProtocolType {
    kRtp,
};

struct ContentInfo {
    std::string name;
    bool rejected = false;
    bool bundle_only = false;

    explicit ContentInfo(MediaProtocolType) {}

    ContentInfo(ContentInfo &&) = default;
    ContentInfo &operator=(ContentInfo &&) = default;

    const std::string &mid() const { return name; }

    MediaContentDescription *media_description() const {
        return _description.get();
    }

    void set_media_description(std::unique_ptr<MediaContentDescription> description) {
        _description = std::move(description);
    }

private:
    std::unique_ptr<MediaContentDescription> _description;
};

class SessionDescription {
public:
    void AddTransportInfo(const TransportInfo &info) {
        _transportInfos.push_back(info);
    }

    void AddContent(ContentInfo &&content) {
        _contents.push_back(std::move(content));
    }

    const std::vector<ContentInfo> &contents() const {
        return _contents;
    }

private:
    std::vector<TransportInfo> _transportInfos;
    std::vector<ContentInfo> _contents;
};

} // namespace cricket

#endif
