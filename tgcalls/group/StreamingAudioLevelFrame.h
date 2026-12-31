#ifndef TGCALLS_STREAMING_AUDIO_LEVEL_FRAME_H
#define TGCALLS_STREAMING_AUDIO_LEVEL_FRAME_H

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace tgcalls {

constexpr size_t kAudioLevelFrameSamples = 480;

// Prepares a 480-sample (10 ms @ 48 kHz mono) sample pointer suitable for
// webrtc::AudioBuffer::CopyFrom(..., webrtc::StreamConfig(48000, 1)).
// Returns false when `samples` is empty so empty frames are skipped.
// For short frames (0 < samples.size() < 480), copies the available samples
// into `paddedBuffer`, zero-pads the remaining tail, and sets `outSamples` to
// `paddedBuffer.data()`. For full or oversized frames (>= 480 samples), sets
// `outSamples` directly to `samples.data()` without copying.
inline bool prepareAudioLevelFrame(
    std::vector<int16_t> const &samples,
    std::array<int16_t, kAudioLevelFrameSamples> &paddedBuffer,
    int16_t const *&outSamples) {
    if (samples.empty()) {
        outSamples = nullptr;
        return false;
    }
    if (samples.size() < kAudioLevelFrameSamples) {
        paddedBuffer.fill(0);
        std::copy(samples.begin(), samples.end(), paddedBuffer.begin());
        outSamples = paddedBuffer.data();
        return true;
    }
    outSamples = samples.data();
    return true;
}

// Bounds the mono sample count passed to webrtc::AudioFrame::UpdateFrame so it
// never exceeds `maxFrameSamples` (webrtc::AudioFrame::kMaxDataSizeSamples).
inline size_t clampAudioFrameSamples(size_t sampleCount, size_t maxFrameSamples) {
    return std::min(sampleCount, maxFrameSamples);
}

} // namespace tgcalls

#endif
