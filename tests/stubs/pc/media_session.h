#ifndef TESTS_STUBS_PC_MEDIA_SESSION_H
#define TESTS_STUBS_PC_MEDIA_SESSION_H

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "api/rtp_parameters.h"
#include "media/base/media_engine.h"
#include "p2p/base/transport_description_factory.h"
#include "pc/session_description.h"
#include "rtc_base/rtc_certificate_generator.h"

namespace cricket {

struct SimulcastLayerList {};

struct MediaDescriptionOptions {
    MediaType type;
    std::string mid;
    webrtc::RtpTransceiverDirection direction;
    bool stopped = false;
    std::vector<webrtc::RtpHeaderExtensionCapability> header_extensions;

    MediaDescriptionOptions(
        MediaType type_,
        std::string mid_,
        webrtc::RtpTransceiverDirection direction_,
        bool stopped_)
        : type(type_), mid(std::move(mid_)), direction(direction_), stopped(stopped_) {}

    void AddAudioSender(const std::string &, const std::vector<std::string> &) {}
    void AddVideoSender(
        const std::string &,
        const std::vector<std::string> &,
        const std::vector<std::string> &,
        const SimulcastLayerList &,
        int) {}
};

struct MediaSessionOptions {
    bool offer_extmap_allow_mixed = false;
    bool bundle_enabled = false;
    std::vector<MediaDescriptionOptions> media_description_options;
};

class MediaSessionDescriptionFactory {
public:
    MediaSessionDescriptionFactory(
        MediaEngineInterface *,
        bool,
        rtc::UniqueRandomIdGenerator *ssrcGenerator,
        TransportDescriptionFactory *)
        : _ssrcGenerator(ssrcGenerator) {}

    void set_audio_codecs(const AudioCodecs &, const AudioCodecs &) {}
    void set_video_codecs(const VideoCodecs &, const VideoCodecs &) {}

    webrtc::RTCErrorOr<std::unique_ptr<SessionDescription>> CreateOfferOrError(
        const MediaSessionOptions &options,
        const SessionDescription *currentDescription) {
        std::unordered_map<std::string, uint32_t> existingSsrcs;
        if (currentDescription) {
            for (const auto &content : currentDescription->contents()) {
                if (content.media_description() && content.media_description()->ssrc() != 0) {
                    existingSsrcs[content.mid()] = content.media_description()->ssrc();
                }
            }
        }

        auto description = std::make_unique<SessionDescription>();
        for (const auto &opt : options.media_description_options) {
            std::unique_ptr<MediaContentDescription> mediaDesc;
            if (opt.type == MEDIA_TYPE_VIDEO) {
                mediaDesc = std::make_unique<VideoContentDescription>();
            } else {
                mediaDesc = std::make_unique<AudioContentDescription>();
            }
            mediaDesc->set_direction(opt.direction);
            mediaDesc->set_rtcp_mux(true);

            std::vector<webrtc::RtpExtension> extensions;
            for (const auto &ext : opt.header_extensions) {
                extensions.emplace_back(ext.uri, ext.preferred_id);
            }
            mediaDesc->set_rtp_header_extensions(std::move(extensions));

            if (opt.direction == webrtc::RtpTransceiverDirection::kSendOnly) {
                auto it = existingSsrcs.find(opt.mid);
                if (it != existingSsrcs.end()) {
                    mediaDesc->set_ssrc(it->second);
                } else {
                    mediaDesc->set_ssrc(_ssrcGenerator->GenerateId());
                }
            }

            ContentInfo info(MediaProtocolType::kRtp);
            info.name = opt.mid;
            info.set_media_description(std::move(mediaDesc));
            description->AddContent(std::move(info));
        }

        return webrtc::RTCErrorOr<std::unique_ptr<SessionDescription>>(std::move(description));
    }

    webrtc::RTCErrorOr<std::unique_ptr<SessionDescription>> CreateAnswerOrError(
        const SessionDescription *,
        const MediaSessionOptions &options,
        const SessionDescription *) {
        auto description = std::make_unique<SessionDescription>();
        for (const auto &opt : options.media_description_options) {
            std::unique_ptr<MediaContentDescription> mediaDesc;
            if (opt.type == MEDIA_TYPE_VIDEO) {
                mediaDesc = std::make_unique<VideoContentDescription>();
            } else {
                mediaDesc = std::make_unique<AudioContentDescription>();
            }
            mediaDesc->set_direction(opt.direction);
            mediaDesc->set_rtcp_mux(true);

            std::vector<webrtc::RtpExtension> extensions;
            for (const auto &ext : opt.header_extensions) {
                extensions.emplace_back(ext.uri, ext.preferred_id);
            }
            mediaDesc->set_rtp_header_extensions(std::move(extensions));

            ContentInfo info(MediaProtocolType::kRtp);
            info.name = opt.mid;
            info.set_media_description(std::move(mediaDesc));
            description->AddContent(std::move(info));
        }

        return webrtc::RTCErrorOr<std::unique_ptr<SessionDescription>>(std::move(description));
    }

private:
    rtc::UniqueRandomIdGenerator *_ssrcGenerator = nullptr;
};

} // namespace cricket

#endif
