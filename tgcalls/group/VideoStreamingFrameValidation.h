#ifndef TGCALLS_VIDEO_STREAMING_FRAME_VALIDATION_H
#define TGCALLS_VIDEO_STREAMING_FRAME_VALIDATION_H

extern "C" {
#include <libavutil/frame.h>
#include <libavutil/pixfmt.h>
}

namespace tgcalls {

inline constexpr int kMaxVideoStreamingFrameDimension = 16384;

inline bool isValidI420AVFrame(AVFrame const *frame) {
    if (!frame) {
        return false;
    }
    if (frame->format != AV_PIX_FMT_YUV420P && frame->format != AV_PIX_FMT_YUVJ420P) {
        return false;
    }
    if (frame->width <= 0 || frame->height <= 0) {
        return false;
    }
    if (frame->width > kMaxVideoStreamingFrameDimension || frame->height > kMaxVideoStreamingFrameDimension) {
        return false;
    }
    if (!frame->data[0] || !frame->data[1] || !frame->data[2]) {
        return false;
    }
    const int chromaWidth = (frame->width + 1) / 2;
    if (frame->linesize[0] < frame->width || frame->linesize[1] < chromaWidth || frame->linesize[2] < chromaWidth) {
        return false;
    }
    return true;
}

} // namespace tgcalls

#endif
