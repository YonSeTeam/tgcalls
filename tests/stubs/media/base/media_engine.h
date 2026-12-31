#ifndef TESTS_STUBS_MEDIA_BASE_MEDIA_ENGINE_H
#define TESTS_STUBS_MEDIA_BASE_MEDIA_ENGINE_H

#include <string>
#include <vector>

namespace cricket {

enum MediaType {
    MEDIA_TYPE_AUDIO,
    MEDIA_TYPE_VIDEO,
};

struct AudioCodec {
    int id = 0;
    std::string name;
};

struct VideoCodec {
    int id = 0;
    std::string name;
};

using AudioCodecs = std::vector<AudioCodec>;
using VideoCodecs = std::vector<VideoCodec>;

class VoiceEngineInterface {
public:
    virtual ~VoiceEngineInterface() = default;
    virtual AudioCodecs send_codecs() const = 0;
    virtual AudioCodecs recv_codecs() const = 0;
};

class VideoEngineInterface {
public:
    virtual ~VideoEngineInterface() = default;
    virtual VideoCodecs send_codecs() const = 0;
    virtual VideoCodecs recv_codecs() const = 0;
};

class MediaEngineInterface {
public:
    virtual ~MediaEngineInterface() = default;
    virtual VoiceEngineInterface &voice() = 0;
    virtual VideoEngineInterface &video() = 0;
};

} // namespace cricket

#endif
