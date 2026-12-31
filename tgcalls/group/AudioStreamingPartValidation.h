#ifndef TGCALLS_AUDIO_STREAMING_PART_VALIDATION_H
#define TGCALLS_AUDIO_STREAMING_PART_VALIDATION_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace tgcalls {

constexpr int kMaxAudioStreamingChannels = 8;

struct AudioChannelMapping {
    uint32_t ssrc = 0;
    int channelIndex = 0;

    AudioChannelMapping(uint32_t ssrc_, int channelIndex_) :
        ssrc(ssrc_), channelIndex(channelIndex_) {
    }
};

inline bool isValidAudioChannelIndex(int channelIndex, int numChannels) {
    return numChannels > 0 && channelIndex >= 0 && channelIndex < numChannels;
}

inline bool hasSufficientPcmSamples(size_t pcmBufferSize, int numSamples, int numChannels) {
    if (numSamples <= 0 || numChannels <= 0) {
        return false;
    }
    const size_t samples = static_cast<size_t>(numSamples);
    const size_t channels = static_cast<size_t>(numChannels);
    return pcmBufferSize / channels >= samples;
}

inline void appendChannelPcmOrSilence(
    std::vector<int16_t> const &interleavedPcm,
    int numSamples,
    int numChannels,
    int sourceChannelIndex,
    std::vector<int16_t> &outPcm) {
    if (numSamples <= 0) {
        return;
    }
    const size_t sampleCount = static_cast<size_t>(numSamples);
    if (isValidAudioChannelIndex(sourceChannelIndex, numChannels) &&
        hasSufficientPcmSamples(interleavedPcm.size(), numSamples, numChannels)) {
        const size_t stride = static_cast<size_t>(numChannels);
        const size_t channelOffset = static_cast<size_t>(sourceChannelIndex);
        outPcm.reserve(outPcm.size() + sampleCount);
        for (size_t j = 0; j < sampleCount; ++j) {
            outPcm.push_back(interleavedPcm[channelOffset + j * stride]);
        }
    } else {
        outPcm.insert(outPcm.end(), sampleCount, 0);
    }
}

inline std::optional<int> getMappedAudioChannelIndex(
    std::vector<AudioChannelMapping> const &mappings,
    uint32_t ssrc) {
    for (const auto &it : mappings) {
        if (it.ssrc == ssrc) {
            return it.channelIndex;
        }
    }
    return std::nullopt;
}

inline void updateAudioChannelMapping(
    std::vector<AudioChannelMapping> &mappings,
    uint32_t ssrc,
    int channelIndex) {
    if (channelIndex < 0) {
        for (int i = static_cast<int>(mappings.size()) - 1; i >= 0; --i) {
            if (mappings[static_cast<size_t>(i)].ssrc == ssrc) {
                mappings.erase(mappings.begin() + i);
            }
        }
        return;
    }

    for (int i = static_cast<int>(mappings.size()) - 1; i >= 0; --i) {
        const auto &entry = mappings[static_cast<size_t>(i)];
        if (entry.ssrc == ssrc && entry.channelIndex == channelIndex) {
            return;
        } else if (entry.ssrc == ssrc || entry.channelIndex == channelIndex) {
            mappings.erase(mappings.begin() + i);
        }
    }
    mappings.emplace_back(ssrc, channelIndex);
}

inline std::optional<int32_t> readMetaInt32(std::string const &data, int &offset) {
    if (offset < 0 || offset > std::numeric_limits<int>::max() - 4) {
        return std::nullopt;
    }
    const size_t currentOffset = static_cast<size_t>(offset);
    if (currentOffset > data.length() || data.length() - currentOffset < 4) {
        return std::nullopt;
    }

    int32_t value = 0;
    std::memcpy(&value, data.data() + currentOffset, sizeof(value));
    offset += 4;

    return value;
}

template <typename ChannelUpdateT>
inline std::vector<ChannelUpdateT> parseAudioChannelUpdates(std::string const &data, int &offset) {
    std::vector<ChannelUpdateT> result;

    const auto channels = readMetaInt32(data, offset);
    if (!channels) {
        return {};
    }

    const auto count = readMetaInt32(data, offset);
    if (!count || count.value() < 0) {
        return {};
    }

    const size_t remainingBytes = data.length() - static_cast<size_t>(offset);
    if (static_cast<size_t>(count.value()) > remainingBytes / 12) {
        return {};
    }

    for (int32_t i = 0; i < count.value(); ++i) {
        const auto frameIndex = readMetaInt32(data, offset);
        if (!frameIndex) {
            return {};
        }

        const auto channelId = readMetaInt32(data, offset);
        if (!channelId) {
            return {};
        }

        const auto ssrc = readMetaInt32(data, offset);
        if (!ssrc) {
            return {};
        }

        if (!isValidAudioChannelIndex(channelId.value(), kMaxAudioStreamingChannels)) {
            continue;
        }

        ChannelUpdateT update;
        update.frameIndex = frameIndex.value();
        update.id = channelId.value();
        update.ssrc = static_cast<uint32_t>(ssrc.value());

        result.push_back(update);
    }

    return result;
}

}

#endif
