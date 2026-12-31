#include "v2/ContentNegotiation.h"

#include <cassert>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace tgcalls {
namespace signaling {

MediaContent convertContentInfoToSignalingContent(cricket::ContentInfo const &content) {
    MediaContent result;
    const auto *desc = content.media_description();
    if (desc) {
        result.type = (desc->type() == cricket::MEDIA_TYPE_VIDEO)
            ? MediaContent::Type::Video
            : MediaContent::Type::Audio;
        result.ssrc = desc->ssrc();
        result.rtpExtensions = desc->rtp_header_extensions();
    }
    return result;
}

cricket::ContentInfo convertSignalingContentToContentInfo(
    std::string const &contentId,
    MediaContent const &content,
    webrtc::RtpTransceiverDirection direction) {
    std::unique_ptr<cricket::MediaContentDescription> desc;
    if (content.type == MediaContent::Type::Video) {
        desc = std::make_unique<cricket::VideoContentDescription>();
    } else {
        desc = std::make_unique<cricket::AudioContentDescription>();
    }
    desc->set_direction(direction);
    desc->set_rtcp_mux(true);
    desc->set_ssrc(content.ssrc);
    desc->set_rtp_header_extensions(content.rtpExtensions);

    cricket::ContentInfo info(cricket::MediaProtocolType::kRtp);
    info.name = contentId;
    info.set_media_description(std::move(desc));
    return info;
}

} // namespace signaling
} // namespace tgcalls

namespace {

class StubVoiceEngine : public cricket::VoiceEngineInterface {
public:
    cricket::AudioCodecs send_codecs() const override {
        return { cricket::AudioCodec{ 111, "opus" } };
    }
    cricket::AudioCodecs recv_codecs() const override {
        return { cricket::AudioCodec{ 111, "opus" } };
    }
};

class StubVideoEngine : public cricket::VideoEngineInterface {
public:
    cricket::VideoCodecs send_codecs() const override {
        return { cricket::VideoCodec{ 96, "VP8" } };
    }
    cricket::VideoCodecs recv_codecs() const override {
        return { cricket::VideoCodec{ 96, "VP8" } };
    }
};

class StubMediaEngine : public cricket::MediaEngineInterface {
public:
    cricket::VoiceEngineInterface &voice() override { return _voice; }
    cricket::VideoEngineInterface &video() override { return _video; }

private:
    StubVoiceEngine _voice;
    StubVideoEngine _video;
};

struct TestHarness {
    webrtc::FieldTrialsView fieldTrials;
    StubMediaEngine mediaEngine;
    rtc::UniqueRandomIdGenerator idGenerator;
    tgcalls::ContentNegotiationContext context;

    TestHarness()
        : context(fieldTrials, true, &mediaEngine, &idGenerator) {
        context.copyCodecsFromChannelManager(&mediaEngine, false);
    }
};

tgcalls::signaling::PayloadType makePayloadType(uint32_t id, const std::string &name) {
    tgcalls::signaling::PayloadType pt;
    pt.id = id;
    pt.name = name;
    return pt;
}

void testDuplicateSsrcsInSetAnswerFollowedByRemove() {
    TestHarness harness;
    const std::string audioId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Audio);

    auto offer = harness.context.getPendingOffer();
    assert(offer != nullptr);
    assert(offer->contents.size() == 1);
    const uint32_t audioSsrc = offer->contents[0].ssrc;
    assert(audioSsrc != 0);

    auto answer = std::make_unique<tgcalls::ContentNegotiationContext::NegotiationContents>();
    answer->exchangeId = offer->exchangeId;

    tgcalls::signaling::MediaContent first = offer->contents[0];
    first.payloadTypes = { makePayloadType(111, "opus") };

    tgcalls::signaling::MediaContent duplicate1 = offer->contents[0];
    duplicate1.payloadTypes = { makePayloadType(112, "opus-dup-1") };

    tgcalls::signaling::MediaContent duplicate2 = offer->contents[0];
    duplicate2.payloadTypes = { makePayloadType(113, "opus-dup-2") };

    answer->contents.push_back(first);
    answer->contents.push_back(duplicate1);
    answer->contents.push_back(duplicate2);

    auto response = harness.context.setRemoteNegotiationContent(std::move(answer));
    assert(response == nullptr);

    auto state = harness.context.coordinatedState();
    assert(state != nullptr);
    assert(state->outgoingContents.size() == 1);
    assert(state->outgoingContents[0].ssrc == audioSsrc);
    assert(state->outgoingContents[0].payloadTypes.size() == 1);
    assert(state->outgoingContents[0].payloadTypes[0].id == 111);

    // Unknown ID must be a safe no-op and not read past _outgoingChannelDescriptions.
    harness.context.removeOutgoingChannel("unknown-id");
    assert(harness.context.getPendingOffer() == nullptr);

    // Remove the actual channel and verify cleanup.
    harness.context.removeOutgoingChannel(audioId);
    assert(!harness.context.outgoingChannelSsrc(audioId).has_value());
    state = harness.context.coordinatedState();
    assert(state->outgoingContents.empty());

    // Removing again is a safe no-op.
    harness.context.removeOutgoingChannel(audioId);

    auto nextOffer = harness.context.getPendingOffer();
    assert(nextOffer != nullptr);
    assert(nextOffer->contents.empty());
}

void testConsecutiveRemoveOutgoingChannelBeforeNewAnswer() {
    TestHarness harness;
    const std::string audioId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Audio);
    const std::string videoId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Video);

    auto offer = harness.context.getPendingOffer();
    assert(offer != nullptr);
    assert(offer->contents.size() == 2);

    auto answer = std::make_unique<tgcalls::ContentNegotiationContext::NegotiationContents>();
    answer->exchangeId = offer->exchangeId;
    answer->contents = offer->contents;
    harness.context.setRemoteNegotiationContent(std::move(answer));

    auto state = harness.context.coordinatedState();
    assert(state->outgoingContents.size() == 2);

    // Consecutive removals before a new offer/answer exchange.
    harness.context.removeOutgoingChannel(audioId);
    assert(!harness.context.outgoingChannelSsrc(audioId).has_value());
    assert(harness.context.outgoingChannelSsrc(videoId).has_value());

    // Unknown ID after shrinking _outgoingChannelDescriptions must not read OOB.
    harness.context.removeOutgoingChannel("non-existent");

    harness.context.removeOutgoingChannel(videoId);
    assert(!harness.context.outgoingChannelSsrc(videoId).has_value());

    state = harness.context.coordinatedState();
    assert(state->outgoingContents.empty());

    auto nextOffer = harness.context.getPendingOffer();
    assert(nextOffer != nullptr);
    assert(nextOffer->contents.empty());
}

void testRemoveUnansweredChannelWhenOutgoingChannelsEmpty() {
    TestHarness harness;
    const std::string audioId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Audio);
    const std::string videoId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Video);

    // _outgoingChannels is empty because setAnswer has never been called.
    harness.context.removeOutgoingChannel(videoId);

    auto offer = harness.context.getPendingOffer();
    assert(offer != nullptr);
    assert(offer->contents.size() == 1);
    assert(offer->contents[0].type == tgcalls::signaling::MediaContent::Type::Audio);

    // Remove the remaining channel while the offer is still pending and _outgoingChannels is still empty.
    harness.context.removeOutgoingChannel(audioId);

    auto answer = std::make_unique<tgcalls::ContentNegotiationContext::NegotiationContents>();
    answer->exchangeId = offer->exchangeId;
    answer->contents = offer->contents;
    harness.context.setRemoteNegotiationContent(std::move(answer));

    auto state = harness.context.coordinatedState();
    assert(state->outgoingContents.empty());

    auto nextOffer = harness.context.getPendingOffer();
    assert(nextOffer != nullptr);
    assert(nextOffer->contents.empty());
}

void testNormalAddOfferAnswerRemoveFlow() {
    TestHarness harness;
    const std::string audioId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Audio);

    auto offer1 = harness.context.getPendingOffer();
    assert(offer1 != nullptr);
    assert(offer1->contents.size() == 1);
    const uint32_t audioSsrc = offer1->contents[0].ssrc;
    assert(audioSsrc != 0);

    auto answer1 = std::make_unique<tgcalls::ContentNegotiationContext::NegotiationContents>();
    answer1->exchangeId = offer1->exchangeId;
    answer1->contents = offer1->contents;
    assert(harness.context.setRemoteNegotiationContent(std::move(answer1)) == nullptr);

    assert(harness.context.outgoingChannelSsrc(audioId) == audioSsrc);
    assert(harness.context.coordinatedState()->outgoingContents.size() == 1);
    assert(harness.context.getPendingOffer() == nullptr);

    // Add video channel and negotiate.
    const std::string videoId = harness.context.addOutgoingChannel(tgcalls::signaling::MediaContent::Type::Video);
    auto offer2 = harness.context.getPendingOffer();
    assert(offer2 != nullptr);
    assert(offer2->contents.size() == 2);

    auto answer2 = std::make_unique<tgcalls::ContentNegotiationContext::NegotiationContents>();
    answer2->exchangeId = offer2->exchangeId;
    answer2->contents = offer2->contents;
    assert(harness.context.setRemoteNegotiationContent(std::move(answer2)) == nullptr);

    assert(harness.context.outgoingChannelSsrc(audioId) == audioSsrc);
    assert(harness.context.outgoingChannelSsrc(videoId).has_value());
    assert(harness.context.coordinatedState()->outgoingContents.size() == 2);

    // Remove video channel and renegotiate.
    harness.context.removeOutgoingChannel(videoId);
    assert(!harness.context.outgoingChannelSsrc(videoId).has_value());
    assert(harness.context.outgoingChannelSsrc(audioId) == audioSsrc);
    assert(harness.context.coordinatedState()->outgoingContents.size() == 1);

    auto offer3 = harness.context.getPendingOffer();
    assert(offer3 != nullptr);
    assert(offer3->contents.size() == 1);
    assert(offer3->contents[0].ssrc == audioSsrc);

    auto answer3 = std::make_unique<tgcalls::ContentNegotiationContext::NegotiationContents>();
    answer3->exchangeId = offer3->exchangeId;
    answer3->contents = offer3->contents;
    assert(harness.context.setRemoteNegotiationContent(std::move(answer3)) == nullptr);

    assert(harness.context.coordinatedState()->outgoingContents.size() == 1);
    assert(harness.context.getPendingOffer() == nullptr);

    // Unknown or already-removed ID must remain a no-op without triggering renegotiation.
    harness.context.removeOutgoingChannel(videoId);
    harness.context.removeOutgoingChannel("does-not-exist");
    assert(harness.context.getPendingOffer() == nullptr);
}

} // namespace

int main() {
    testDuplicateSsrcsInSetAnswerFollowedByRemove();
    testConsecutiveRemoveOutgoingChannelBeforeNewAnswer();
    testRemoveUnansweredChannelWhenOutgoingChannelsEmpty();
    testNormalAddOfferAnswerRemoveFlow();
    std::cout << "All ContentNegotiation tests passed." << std::endl;
    return 0;
}
