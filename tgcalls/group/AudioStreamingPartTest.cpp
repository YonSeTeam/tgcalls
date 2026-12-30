#include "group/AudioStreamingPartInternal.h"
#include "group/AudioStreamingPartPersistentDecoder.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

void setFrameChannels(AVFrame *frame, int channels) {
#if LIBAVFORMAT_VERSION_MAJOR >= 59
    av_channel_layout_uninit(&frame->ch_layout);
    frame->ch_layout.order = AV_CHANNEL_ORDER_UNSPEC;
    frame->ch_layout.nb_channels = channels;
#else
    frame->channels = channels;
#endif
}

void setCodecParamsChannels(AVCodecParameters *params, int channels) {
#if LIBAVFORMAT_VERSION_MAJOR >= 59
    av_channel_layout_default(&params->ch_layout, channels);
#else
    params->channels = channels;
#endif
}

void appendLe16(std::vector<uint8_t> &buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xff));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

void appendLe32(std::vector<uint8_t> &buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xff));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

std::vector<uint8_t> makeWavBytes(uint16_t audioFormat, uint16_t numChannels, uint32_t sampleRate, uint16_t bitsPerSample, const uint8_t *payload, size_t payloadSize) {
    std::vector<uint8_t> wav;
    wav.reserve(44 + payloadSize);

    const uint32_t byteRate = sampleRate * numChannels * (bitsPerSample / 8);
    const uint16_t blockAlign = numChannels * (bitsPerSample / 8);
    const uint32_t riffSize = static_cast<uint32_t>(36 + payloadSize);

    wav.insert(wav.end(), {'R', 'I', 'F', 'F'});
    appendLe32(wav, riffSize);
    wav.insert(wav.end(), {'W', 'A', 'V', 'E'});

    wav.insert(wav.end(), {'f', 'm', 't', ' '});
    appendLe32(wav, 16);
    appendLe16(wav, audioFormat);
    appendLe16(wav, numChannels);
    appendLe32(wav, sampleRate);
    appendLe32(wav, byteRate);
    appendLe16(wav, blockAlign);
    appendLe16(wav, bitsPerSample);

    wav.insert(wav.end(), {'d', 'a', 't', 'a'});
    appendLe32(wav, static_cast<uint32_t>(payloadSize));
    wav.insert(wav.end(), payload, payload + payloadSize);

    return wav;
}

void TestConvertFrameFloatPacked() {
    AVFrame *frame = av_frame_alloc();
    CHECK_TRUE(frame != nullptr);

    // 4 stereo samples (8 floats total).
    std::vector<float> samples = {0.0f, 0.5f, -0.5f, 1.0f, -1.0f, 1.5f, -1.5f, 0.25f};
    frame->format = AV_SAMPLE_FMT_FLT;
    frame->nb_samples = 4;
    setFrameChannels(frame, 2);
    frame->data[0] = reinterpret_cast<uint8_t *>(samples.data());

    int channelCount = 0;
    std::vector<int16_t> pcm;
    int outSampleCount = 0;

    bool ok = tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount);
    CHECK_TRUE(ok);
    CHECK_TRUE(channelCount == 2);
    CHECK_TRUE(outSampleCount == 4);
    CHECK_TRUE(pcm.size() == 8);
    CHECK_TRUE(pcm[0] == 0);
    CHECK_TRUE(std::abs(pcm[1] - 16384) <= 1);
    CHECK_TRUE(std::abs(pcm[2] - (-16384)) <= 1);
    CHECK_TRUE(pcm[3] == 32767);
    CHECK_TRUE(pcm[4] == -32767);
    CHECK_TRUE(pcm[5] == 32767);
    CHECK_TRUE(pcm[6] == -32768);
    CHECK_TRUE(std::abs(pcm[7] - 8192) <= 1);

    frame->data[0] = nullptr;
    av_frame_free(&frame);
}

void TestConvertFrameFloatPlanar() {
    AVFrame *frame = av_frame_alloc();
    CHECK_TRUE(frame != nullptr);

    std::vector<float> left = {0.5f, -1.0f, 0.0f};
    std::vector<float> right = {-0.5f, 1.0f, 0.25f};
    frame->format = AV_SAMPLE_FMT_FLTP;
    frame->nb_samples = 3;
    setFrameChannels(frame, 2);
    frame->data[0] = reinterpret_cast<uint8_t *>(left.data());
    frame->data[1] = reinterpret_cast<uint8_t *>(right.data());

    int channelCount = 0;
    std::vector<int16_t> pcm;
    int outSampleCount = 0;

    bool ok = tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount);
    CHECK_TRUE(ok);
    CHECK_TRUE(channelCount == 2);
    CHECK_TRUE(outSampleCount == 3);
    CHECK_TRUE(pcm.size() == 6);
    CHECK_TRUE(std::abs(pcm[0] - 16384) <= 1);
    CHECK_TRUE(std::abs(pcm[1] - (-16384)) <= 1);
    CHECK_TRUE(pcm[2] == -32767);
    CHECK_TRUE(pcm[3] == 32767);
    CHECK_TRUE(pcm[4] == 0);
    CHECK_TRUE(std::abs(pcm[5] - 8192) <= 1);

    frame->data[0] = nullptr;
    frame->data[1] = nullptr;
    av_frame_free(&frame);
}

void TestConvertFrameS16PackedAndPlanar() {
    AVFrame *frame = av_frame_alloc();
    CHECK_TRUE(frame != nullptr);

    std::vector<int16_t> packed = {100, -200, 300, -400};
    frame->format = AV_SAMPLE_FMT_S16;
    frame->nb_samples = 2;
    setFrameChannels(frame, 2);
    frame->data[0] = reinterpret_cast<uint8_t *>(packed.data());

    int channelCount = 0;
    std::vector<int16_t> pcm;
    int outSampleCount = 0;

    CHECK_TRUE(tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));
    CHECK_TRUE(channelCount == 2);
    CHECK_TRUE(outSampleCount == 2);
    CHECK_TRUE(pcm == packed);

    std::vector<int16_t> ch0 = {10, 30};
    std::vector<int16_t> ch1 = {20, 40};
    frame->format = AV_SAMPLE_FMT_S16P;
    frame->data[0] = reinterpret_cast<uint8_t *>(ch0.data());
    frame->data[1] = reinterpret_cast<uint8_t *>(ch1.data());

    CHECK_TRUE(tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));
    CHECK_TRUE(pcm == (std::vector<int16_t>{10, 20, 30, 40}));

    frame->data[0] = nullptr;
    frame->data[1] = nullptr;
    av_frame_free(&frame);
}

void TestConvertFrameRejectsUnsupportedFormatsWithoutAbort() {
    AVFrame *frame = av_frame_alloc();
    CHECK_TRUE(frame != nullptr);

    std::vector<int32_t> s32Data(16, 0);
    frame->nb_samples = 4;
    setFrameChannels(frame, 2);
    frame->data[0] = reinterpret_cast<uint8_t *>(s32Data.data());
    frame->data[1] = reinterpret_cast<uint8_t *>(s32Data.data() + 4);

    const AVSampleFormat unsupportedFormats[] = {
        AV_SAMPLE_FMT_S32,
        AV_SAMPLE_FMT_S32P,
        AV_SAMPLE_FMT_U8,
        AV_SAMPLE_FMT_U8P,
        AV_SAMPLE_FMT_DBL,
        AV_SAMPLE_FMT_DBLP,
        AV_SAMPLE_FMT_NONE,
    };

    for (AVSampleFormat fmt : unsupportedFormats) {
        frame->format = fmt;
        int channelCount = 0;
        std::vector<int16_t> pcm;
        int outSampleCount = 0;

        bool ok = tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount);
        CHECK_TRUE(!ok);
        CHECK_TRUE(channelCount == 0);
        CHECK_TRUE(outSampleCount == 0);
        CHECK_TRUE(pcm.empty());
    }

    frame->data[0] = nullptr;
    frame->data[1] = nullptr;
    av_frame_free(&frame);
}

void TestConvertFrameRejectsInvalidBoundsAndNullPointers() {
    int channelCount = 0;
    std::vector<int16_t> pcm;
    int outSampleCount = 0;

    // Null frame pointer.
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(nullptr, channelCount, pcm, outSampleCount));

    AVFrame *frame = av_frame_alloc();
    CHECK_TRUE(frame != nullptr);

    std::vector<float> dummy(16, 0.0f);
    frame->format = AV_SAMPLE_FMT_FLT;
    frame->data[0] = reinterpret_cast<uint8_t *>(dummy.data());
    setFrameChannels(frame, 2);

    // nb_samples == 0
    frame->nb_samples = 0;
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    // nb_samples < 0
    frame->nb_samples = -1;
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    // nb_samples * channelCount integer overflow
    frame->nb_samples = std::numeric_limits<int>::max();
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    // Invalid channel counts: 0, -1, > AV_NUM_DATA_POINTERS
    frame->nb_samples = 4;
    setFrameChannels(frame, 0);
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    setFrameChannels(frame, -1);
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    setFrameChannels(frame, AV_NUM_DATA_POINTERS + 1);
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    // Channel count mismatch mid-stream
    channelCount = 2;
    setFrameChannels(frame, 1);
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    // Null data[0] for packed formats
    channelCount = 0;
    setFrameChannels(frame, 2);
    frame->data[0] = nullptr;
    frame->format = AV_SAMPLE_FMT_FLT;
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    frame->format = AV_SAMPLE_FMT_S16;
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    // Null data[1] for planar stereo formats
    frame->data[0] = reinterpret_cast<uint8_t *>(dummy.data());
    frame->data[1] = nullptr;
    frame->format = AV_SAMPLE_FMT_FLTP;
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    frame->format = AV_SAMPLE_FMT_S16P;
    CHECK_TRUE(!tgcalls::AudioStreamingPartInternal::convertFrameToPcm(frame, channelCount, pcm, outSampleCount));

    frame->data[0] = nullptr;
    av_frame_free(&frame);
}

void TestPersistentDecoderNullContextAndFormatAllowlist() {
    tgcalls::AudioStreamingPartPersistentDecoder decoder;
    AVFrame *frame = av_frame_alloc();
    AVPacket *packet = av_packet_alloc();
    CHECK_TRUE(frame != nullptr && packet != nullptr);

    // Null codecParameters must fail cleanly.
    CHECK_TRUE(decoder.decode(nullptr, AVRational{1, 48000}, *packet, frame) == -1);

    // Unknown codec -> _codecContext is nullptr -> must return -1 without crashing.
    AVCodecParameters *unknownParams = avcodec_parameters_alloc();
    unknownParams->codec_type = AVMEDIA_TYPE_AUDIO;
    unknownParams->codec_id = AV_CODEC_ID_NONE;
    unknownParams->sample_rate = 48000;
    setCodecParamsChannels(unknownParams, 2);
    CHECK_TRUE(decoder.decode(unknownParams, AVRational{1, 48000}, *packet, frame) == -1);
    avcodec_parameters_free(&unknownParams);

    // Supported format: PCM_F32LE (AV_SAMPLE_FMT_FLT).
    AVCodecParameters *fltParams = avcodec_parameters_alloc();
    fltParams->codec_type = AVMEDIA_TYPE_AUDIO;
    fltParams->codec_id = AV_CODEC_ID_PCM_F32LE;
    fltParams->format = AV_SAMPLE_FMT_FLT;
    fltParams->sample_rate = 48000;
    setCodecParamsChannels(fltParams, 2);

    std::vector<float> fltPayload = {0.5f, -0.5f, 1.0f, -1.0f};
    av_new_packet(packet, static_cast<int>(fltPayload.size() * sizeof(float)));
    std::memcpy(packet->data, fltPayload.data(), fltPayload.size() * sizeof(float));

    int ret = decoder.decode(fltParams, AVRational{1, 48000}, *packet, frame);
    CHECK_TRUE(ret == 0);
    CHECK_TRUE(frame->format == AV_SAMPLE_FMT_FLT);
    CHECK_TRUE(frame->nb_samples == 2);
    av_packet_unref(packet);
    av_frame_unref(frame);

    // Mid-stream switch to unsupported 4-byte format: PCM_S32LE (AV_SAMPLE_FMT_S32).
    AVCodecParameters *s32Params = avcodec_parameters_alloc();
    s32Params->codec_type = AVMEDIA_TYPE_AUDIO;
    s32Params->codec_id = AV_CODEC_ID_PCM_S32LE;
    s32Params->format = AV_SAMPLE_FMT_S32;
    s32Params->sample_rate = 48000;
    setCodecParamsChannels(s32Params, 2);

    std::vector<int32_t> s32Payload = {1000, -1000, 2000, -2000};
    av_new_packet(packet, static_cast<int>(s32Payload.size() * sizeof(int32_t)));
    std::memcpy(packet->data, s32Payload.data(), s32Payload.size() * sizeof(int32_t));

    ret = decoder.decode(s32Params, AVRational{1, 48000}, *packet, frame);
    CHECK_TRUE(ret == -1);
    av_packet_unref(packet);
    av_frame_unref(frame);

    // Mid-stream switch back to supported format: PCM_S16LE (AV_SAMPLE_FMT_S16).
    AVCodecParameters *s16Params = avcodec_parameters_alloc();
    s16Params->codec_type = AVMEDIA_TYPE_AUDIO;
    s16Params->codec_id = AV_CODEC_ID_PCM_S16LE;
    s16Params->format = AV_SAMPLE_FMT_S16;
    s16Params->sample_rate = 48000;
    setCodecParamsChannels(s16Params, 2);

    std::vector<int16_t> s16Payload = {1234, -5678, 4321, -8765};
    av_new_packet(packet, static_cast<int>(s16Payload.size() * sizeof(int16_t)));
    std::memcpy(packet->data, s16Payload.data(), s16Payload.size() * sizeof(int16_t));

    ret = decoder.decode(s16Params, AVRational{1, 48000}, *packet, frame);
    CHECK_TRUE(ret == 0);
    CHECK_TRUE(frame->format == AV_SAMPLE_FMT_S16);
    CHECK_TRUE(frame->nb_samples == 2);
    av_packet_unref(packet);
    av_frame_unref(frame);

    avcodec_parameters_free(&fltParams);
    avcodec_parameters_free(&s32Params);
    avcodec_parameters_free(&s16Params);
    av_packet_free(&packet);
    av_frame_free(&frame);
}

void TestEndToEndWavDecoding() {
    tgcalls::AudioStreamingPartPersistentDecoder decoder;

    // 1. IEEE float 32-bit stereo WAV -> AV_SAMPLE_FMT_FLT (previously triggered heap OOB read).
    {
        constexpr int kNumFrames = 480;
        std::vector<float> fltSamples(kNumFrames * 2);
        for (int i = 0; i < kNumFrames; ++i) {
            fltSamples[i * 2] = 0.5f;
            fltSamples[i * 2 + 1] = -0.25f;
        }
        auto wavBytes = makeWavBytes(3 /* IEEE float */, 2, 48000, 32,
                                     reinterpret_cast<const uint8_t *>(fltSamples.data()),
                                     fltSamples.size() * sizeof(float));

        tgcalls::AudioStreamingPartInternal part(std::move(wavBytes), "wav");
        std::vector<int16_t> outPcm;
        auto res = part.readPcm(decoder, outPcm);
        CHECK_TRUE(res.numSamples == kNumFrames);
        CHECK_TRUE(res.numChannels == 2);
        CHECK_TRUE(outPcm.size() == kNumFrames * 2);
        for (int i = 0; i < kNumFrames; ++i) {
            CHECK_TRUE(std::abs(outPcm[i * 2] - 16384) <= 1);
            CHECK_TRUE(std::abs(outPcm[i * 2 + 1] - (-8192)) <= 1);
        }
    }

    // 2. Signed 32-bit integer PCM stereo WAV -> AV_SAMPLE_FMT_S32 (previously triggered RTC_FATAL).
    {
        constexpr int kNumFrames = 480;
        std::vector<int32_t> s32Samples(kNumFrames * 2, 0x12345678);
        auto wavBytes = makeWavBytes(1 /* PCM */, 2, 48000, 32,
                                     reinterpret_cast<const uint8_t *>(s32Samples.data()),
                                     s32Samples.size() * sizeof(int32_t));

        tgcalls::AudioStreamingPartInternal part(std::move(wavBytes), "wav");
        std::vector<int16_t> outPcm;
        auto res = part.readPcm(decoder, outPcm);
        CHECK_TRUE(res.numSamples == 0);

        // Subsequent read must also cleanly return 0 without hanging or crashing.
        auto res2 = part.readPcm(decoder, outPcm);
        CHECK_TRUE(res2.numSamples == 0);
    }

    // 3. Signed 16-bit PCM stereo WAV -> AV_SAMPLE_FMT_S16 (baseline behavior preserved).
    {
        constexpr int kNumFrames = 480;
        std::vector<int16_t> s16Samples(kNumFrames * 2);
        for (int i = 0; i < kNumFrames; ++i) {
            s16Samples[i * 2] = 12345;
            s16Samples[i * 2 + 1] = -23456;
        }
        auto wavBytes = makeWavBytes(1 /* PCM */, 2, 48000, 16,
                                     reinterpret_cast<const uint8_t *>(s16Samples.data()),
                                     s16Samples.size() * sizeof(int16_t));

        tgcalls::AudioStreamingPartInternal part(std::move(wavBytes), "wav");
        std::vector<int16_t> outPcm;
        auto res = part.readPcm(decoder, outPcm);
        CHECK_TRUE(res.numSamples == kNumFrames);
        CHECK_TRUE(res.numChannels == 2);
        CHECK_TRUE(outPcm == s16Samples);
    }
}

} // namespace

int main() {
    TestConvertFrameFloatPacked();
    TestConvertFrameFloatPlanar();
    TestConvertFrameS16PackedAndPlanar();
    TestConvertFrameRejectsUnsupportedFormatsWithoutAbort();
    TestConvertFrameRejectsInvalidBoundsAndNullPointers();
    TestPersistentDecoderNullContextAndFormatAllowlist();
    TestEndToEndWavDecoding();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
