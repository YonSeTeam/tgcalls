#include "group/AudioStreamingPartValidation.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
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

struct TestChannelUpdate {
    int frameIndex = 0;
    int id = 0;
    uint32_t ssrc = 0;
};

void appendInt32LE(std::string &out, int32_t value) {
    char bytes[4];
    std::memcpy(bytes, &value, sizeof(value));
    out.append(bytes, sizeof(bytes));
}

void appendUInt32LE(std::string &out, uint32_t value) {
    char bytes[4];
    std::memcpy(bytes, &value, sizeof(value));
    out.append(bytes, sizeof(bytes));
}

std::vector<int16_t> makeInterleavedPcm(int numSamples, int numChannels) {
    std::vector<int16_t> pcm(static_cast<size_t>(numSamples) * static_cast<size_t>(numChannels));
    for (int sample = 0; sample < numSamples; ++sample) {
        for (int ch = 0; ch < numChannels; ++ch) {
            pcm[static_cast<size_t>(ch) + static_cast<size_t>(sample) * static_cast<size_t>(numChannels)] =
                static_cast<int16_t>((ch + 1) * 1000 + sample);
        }
    }
    return pcm;
}

void TestValidChannelExtraction() {
    constexpr int kNumSamples = 16;
    constexpr int kNumChannels = 4;
    const auto pcm = makeInterleavedPcm(kNumSamples, kNumChannels);

    for (int ch = 0; ch < kNumChannels; ++ch) {
        std::vector<int16_t> out;
        tgcalls::appendChannelPcmOrSilence(pcm, kNumSamples, kNumChannels, ch, out);
        CHECK_TRUE(out.size() == static_cast<size_t>(kNumSamples));
        for (int j = 0; j < kNumSamples; ++j) {
            CHECK_TRUE(out[static_cast<size_t>(j)] == static_cast<int16_t>((ch + 1) * 1000 + j));
        }
    }
}

void TestNegativeChannelIndexProducesSilenceWithoutOverRead() {
    constexpr int kNumSamples = 16;
    constexpr int kNumChannels = 2;
    const auto pcm = makeInterleavedPcm(kNumSamples, kNumChannels);

    const int invalidIndices[] = { -1, -2, -1024, std::numeric_limits<int32_t>::min() };
    for (int idx : invalidIndices) {
        CHECK_TRUE(!tgcalls::isValidAudioChannelIndex(idx, kNumChannels));
        std::vector<int16_t> out;
        tgcalls::appendChannelPcmOrSilence(pcm, kNumSamples, kNumChannels, idx, out);
        CHECK_TRUE(out.size() == static_cast<size_t>(kNumSamples));
        for (int16_t sample : out) {
            CHECK_TRUE(sample == 0);
        }
    }
}

void TestOversizedChannelIndexProducesSilenceWithoutOverRead() {
    constexpr int kNumSamples = 16;
    constexpr int kNumChannels = 2;
    const auto pcm = makeInterleavedPcm(kNumSamples, kNumChannels);

    const int invalidIndices[] = {
        kNumChannels,
        kNumChannels + 1,
        tgcalls::kMaxAudioStreamingChannels,
        tgcalls::kMaxAudioStreamingChannels + 1,
        std::numeric_limits<int32_t>::max(),
    };
    for (int idx : invalidIndices) {
        CHECK_TRUE(!tgcalls::isValidAudioChannelIndex(idx, kNumChannels));
        std::vector<int16_t> out;
        tgcalls::appendChannelPcmOrSilence(pcm, kNumSamples, kNumChannels, idx, out);
        CHECK_TRUE(out.size() == static_cast<size_t>(kNumSamples));
        for (int16_t sample : out) {
            CHECK_TRUE(sample == 0);
        }
    }
}

void TestInvalidNumChannelsAndUndersizedPcmBufferProduceSilence() {
    const auto pcm = makeInterleavedPcm(4, 2);

    // numChannels <= 0
    for (int numChannels : { 0, -1, std::numeric_limits<int32_t>::min() }) {
        std::vector<int16_t> out;
        tgcalls::appendChannelPcmOrSilence(pcm, 4, numChannels, 0, out);
        CHECK_TRUE(out.size() == 4);
        for (int16_t sample : out) {
            CHECK_TRUE(sample == 0);
        }
    }

    // Undersized PCM buffer (has 8 samples = 4 * 2, but asked for 5 samples * 2 channels)
    {
        std::vector<int16_t> out;
        tgcalls::appendChannelPcmOrSilence(pcm, 5, 2, 1, out);
        CHECK_TRUE(out.size() == 5);
        for (int16_t sample : out) {
            CHECK_TRUE(sample == 0);
        }
    }

    // Overflow check in hasSufficientPcmSamples
    CHECK_TRUE(!tgcalls::hasSufficientPcmSamples(16, std::numeric_limits<int32_t>::max(), 2));
    CHECK_TRUE(!tgcalls::hasSufficientPcmSamples(16, 2, std::numeric_limits<int32_t>::max()));
    CHECK_TRUE(!tgcalls::hasSufficientPcmSamples(0, 1, 1));
}

void TestUpdateChannelMappingRejectsNegativeAndClearsStale() {
    std::vector<tgcalls::AudioChannelMapping> mappings;

    tgcalls::updateAudioChannelMapping(mappings, 1001, 0);
    tgcalls::updateAudioChannelMapping(mappings, 2002, 1);
    CHECK_TRUE(tgcalls::getMappedAudioChannelIndex(mappings, 1001) == 0);
    CHECK_TRUE(tgcalls::getMappedAudioChannelIndex(mappings, 2002) == 1);

    // Negative index for previously mapped SSRC clears stale mapping and does not store negative index
    tgcalls::updateAudioChannelMapping(mappings, 1001, -1);
    CHECK_TRUE(!tgcalls::getMappedAudioChannelIndex(mappings, 1001).has_value());
    CHECK_TRUE(tgcalls::getMappedAudioChannelIndex(mappings, 2002) == 1);
    CHECK_TRUE(mappings.size() == 1);

    // INT32_MIN for unmapped SSRC is also rejected without affecting existing mappings
    tgcalls::updateAudioChannelMapping(mappings, 3003, std::numeric_limits<int32_t>::min());
    CHECK_TRUE(!tgcalls::getMappedAudioChannelIndex(mappings, 3003).has_value());
    CHECK_TRUE(tgcalls::getMappedAudioChannelIndex(mappings, 2002) == 1);
    CHECK_TRUE(mappings.size() == 1);

    // Reassigning channel 1 to SSRC 1001 replaces SSRC 2002's claim on channel 1
    tgcalls::updateAudioChannelMapping(mappings, 1001, 1);
    CHECK_TRUE(tgcalls::getMappedAudioChannelIndex(mappings, 1001) == 1);
    CHECK_TRUE(!tgcalls::getMappedAudioChannelIndex(mappings, 2002).has_value());
}

void TestParseChannelUpdatesFiltersInvalidChannelIds() {
    std::string meta;
    appendInt32LE(meta, 4); // declared channels
    appendInt32LE(meta, 6); // count

    // Entry 0: valid channel 0
    appendInt32LE(meta, 0);
    appendInt32LE(meta, 0);
    appendUInt32LE(meta, 101);

    // Entry 1: negative channel -1 (rejected)
    appendInt32LE(meta, 0);
    appendInt32LE(meta, -1);
    appendUInt32LE(meta, 102);

    // Entry 2: INT32_MIN channel (rejected)
    appendInt32LE(meta, 1);
    appendInt32LE(meta, std::numeric_limits<int32_t>::min());
    appendUInt32LE(meta, 103);

    // Entry 3: channel == kMaxAudioStreamingChannels (8, rejected)
    appendInt32LE(meta, 1);
    appendInt32LE(meta, tgcalls::kMaxAudioStreamingChannels);
    appendUInt32LE(meta, 104);

    // Entry 4: INT32_MAX channel (rejected)
    appendInt32LE(meta, 2);
    appendInt32LE(meta, std::numeric_limits<int32_t>::max());
    appendUInt32LE(meta, 105);

    // Entry 5: valid channel 7 (max valid index)
    appendInt32LE(meta, 2);
    appendInt32LE(meta, tgcalls::kMaxAudioStreamingChannels - 1);
    appendUInt32LE(meta, 106);

    int offset = 0;
    const auto updates = tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset);
    CHECK_TRUE(updates.size() == 2);
    if (updates.size() == 2) {
        CHECK_TRUE(updates[0].frameIndex == 0 && updates[0].id == 0 && updates[0].ssrc == 101);
        CHECK_TRUE(updates[1].frameIndex == 2 && updates[1].id == 7 && updates[1].ssrc == 106);
    }
}

void TestMetadataExceedingDecodedFrameChannelsFallsBackToSilence() {
    // TG_META declares 4 channels and maps SSRC 500 to channel 3 (valid under 8-channel cap)
    std::string meta;
    appendInt32LE(meta, 4);
    appendInt32LE(meta, 1);
    appendInt32LE(meta, 0);
    appendInt32LE(meta, 3);
    appendUInt32LE(meta, 500);

    int offset = 0;
    const auto updates = tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset);
    CHECK_TRUE(updates.size() == 1);

    std::vector<tgcalls::AudioChannelMapping> mappings;
    for (const auto &u : updates) {
        tgcalls::updateAudioChannelMapping(mappings, u.ssrc, u.id);
    }
    const auto mapped = tgcalls::getMappedAudioChannelIndex(mappings, 500);
    CHECK_TRUE(mapped.has_value() && mapped.value() == 3);

    // Actual decoded AVFrame only has 2 channels -> authoritative runtime check emits silence
    constexpr int kNumSamples = 16;
    constexpr int kDecodedChannels = 2;
    const auto pcm = makeInterleavedPcm(kNumSamples, kDecodedChannels);
    std::vector<int16_t> out;
    tgcalls::appendChannelPcmOrSilence(pcm, kNumSamples, kDecodedChannels, mapped.value(), out);
    CHECK_TRUE(out.size() == static_cast<size_t>(kNumSamples));
    for (int16_t sample : out) {
        CHECK_TRUE(sample == 0);
    }
}

void TestParseChannelUpdatesHandlesMalformedPayloads() {
    // Negative count
    {
        std::string meta;
        appendInt32LE(meta, 2);
        appendInt32LE(meta, -1);
        int offset = 0;
        CHECK_TRUE(tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset).empty());
    }

    // Oversized count exceeding remaining bytes
    {
        std::string meta;
        appendInt32LE(meta, 2);
        appendInt32LE(meta, std::numeric_limits<int32_t>::max());
        appendInt32LE(meta, 0);
        int offset = 0;
        CHECK_TRUE(tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset).empty());
    }

    // Truncated entry
    {
        std::string meta;
        appendInt32LE(meta, 2);
        appendInt32LE(meta, 1);
        appendInt32LE(meta, 0);
        appendInt32LE(meta, 0);
        // Missing 4-byte ssrc
        int offset = 0;
        CHECK_TRUE(tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset).empty());
    }

    // Negative offset
    {
        std::string meta(32, '\0');
        int offset = -4;
        CHECK_TRUE(tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset).empty());
    }

    // Empty buffer
    {
        std::string meta;
        int offset = 0;
        CHECK_TRUE(tgcalls::parseAudioChannelUpdates<TestChannelUpdate>(meta, offset).empty());
    }
}

} // namespace

int main() {
    TestValidChannelExtraction();
    TestNegativeChannelIndexProducesSilenceWithoutOverRead();
    TestOversizedChannelIndexProducesSilenceWithoutOverRead();
    TestInvalidNumChannelsAndUndersizedPcmBufferProduceSilence();
    TestUpdateChannelMappingRejectsNegativeAndClearsStale();
    TestParseChannelUpdatesFiltersInvalidChannelIds();
    TestMetadataExceedingDecodedFrameChannelsFallsBackToSilence();
    TestParseChannelUpdatesHandlesMalformedPayloads();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
