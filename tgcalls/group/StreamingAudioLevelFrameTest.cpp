#include "group/StreamingAudioLevelFrame.h"

#include <array>
#include <cstdint>
#include <cstdio>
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

// Simulates webrtc::AudioBuffer::CopyFrom(..., StreamConfig(48000, 1)), which
// unconditionally reads 480 mono int16_t samples from `samples`.
std::array<float, tgcalls::kAudioLevelFrameSamples> simulateAudioBufferCopyFrom(int16_t const *samples) {
    std::array<float, tgcalls::kAudioLevelFrameSamples> out{};
    for (size_t i = 0; i < tgcalls::kAudioLevelFrameSamples; i++) {
        out[i] = static_cast<float>(samples[i]);
    }
    return out;
}

void TestSkipsEmptyFrame() {
    std::vector<int16_t> empty;
    std::array<int16_t, tgcalls::kAudioLevelFrameSamples> padded{};
    padded.fill(1234);
    int16_t const *frameSamples = padded.data();

    bool ready = tgcalls::prepareAudioLevelFrame(empty, padded, frameSamples);

    CHECK_TRUE(!ready);
    CHECK_TRUE(frameSamples == nullptr);
}

void TestZeroPadsShortFrameOfSize(size_t shortSize) {
    // Allocate an exact-sized heap vector so ASan detects any over-read past shortSize.
    std::vector<int16_t> samples(shortSize);
    for (size_t i = 0; i < shortSize; i++) {
        samples[i] = static_cast<int16_t>((i % 200) + 1);
    }

    // Pre-fill padded buffer with non-zero sentinels to verify trailing zero-padding.
    std::array<int16_t, tgcalls::kAudioLevelFrameSamples> padded{};
    padded.fill(static_cast<int16_t>(0x5a5a));
    int16_t const *frameSamples = nullptr;

    bool ready = tgcalls::prepareAudioLevelFrame(samples, padded, frameSamples);

    CHECK_TRUE(ready);
    CHECK_TRUE(frameSamples == padded.data());

    // Reading all 480 samples must not trigger an ASan heap over-read.
    auto copied = simulateAudioBufferCopyFrom(frameSamples);
    for (size_t i = 0; i < shortSize; i++) {
        CHECK_TRUE(copied[i] == static_cast<float>(samples[i]));
    }
    for (size_t i = shortSize; i < tgcalls::kAudioLevelFrameSamples; i++) {
        CHECK_TRUE(copied[i] == 0.0f);
    }
}

void TestPassesExact480SampleFrameDirectly() {
    std::vector<int16_t> samples(tgcalls::kAudioLevelFrameSamples);
    for (size_t i = 0; i < samples.size(); i++) {
        samples[i] = static_cast<int16_t>(i - 240);
    }

    std::array<int16_t, tgcalls::kAudioLevelFrameSamples> padded{};
    int16_t const *frameSamples = nullptr;

    bool ready = tgcalls::prepareAudioLevelFrame(samples, padded, frameSamples);

    CHECK_TRUE(ready);
    CHECK_TRUE(frameSamples == samples.data());

    auto copied = simulateAudioBufferCopyFrom(frameSamples);
    for (size_t i = 0; i < tgcalls::kAudioLevelFrameSamples; i++) {
        CHECK_TRUE(copied[i] == static_cast<float>(samples[i]));
    }
}

void TestBoundsOversizedFrames() {
    constexpr size_t kOversizedSamples = 960;
    std::vector<int16_t> samples(kOversizedSamples);
    for (size_t i = 0; i < samples.size(); i++) {
        samples[i] = static_cast<int16_t>(i % 1000);
    }

    std::array<int16_t, tgcalls::kAudioLevelFrameSamples> padded{};
    int16_t const *frameSamples = nullptr;

    bool ready = tgcalls::prepareAudioLevelFrame(samples, padded, frameSamples);

    CHECK_TRUE(ready);
    CHECK_TRUE(frameSamples == samples.data());

    auto copied = simulateAudioBufferCopyFrom(frameSamples);
    for (size_t i = 0; i < tgcalls::kAudioLevelFrameSamples; i++) {
        CHECK_TRUE(copied[i] == static_cast<float>(samples[i]));
    }

    // Verify AudioFrame::UpdateFrame sample-count clamping against kMaxDataSizeSamples (7680).
    constexpr size_t kMaxDataSizeSamples = 7680;
    CHECK_TRUE(tgcalls::clampAudioFrameSamples(1, kMaxDataSizeSamples) == 1);
    CHECK_TRUE(tgcalls::clampAudioFrameSamples(480, kMaxDataSizeSamples) == 480);
    CHECK_TRUE(tgcalls::clampAudioFrameSamples(kMaxDataSizeSamples, kMaxDataSizeSamples) == kMaxDataSizeSamples);
    CHECK_TRUE(tgcalls::clampAudioFrameSamples(kMaxDataSizeSamples + 1, kMaxDataSizeSamples) == kMaxDataSizeSamples);
    CHECK_TRUE(tgcalls::clampAudioFrameSamples(16000, kMaxDataSizeSamples) == kMaxDataSizeSamples);
}

} // namespace

int main() {
    TestSkipsEmptyFrame();
    TestZeroPadsShortFrameOfSize(1);
    TestZeroPadsShortFrameOfSize(160);
    TestZeroPadsShortFrameOfSize(479);
    TestPassesExact480SampleFrameDirectly();
    TestBoundsOversizedFrames();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
