#include "group/VideoStreamingFrameValidation.h"

#include <climits>
#include <cstdint>
#include <cstdio>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

uint8_t g_dummyPlaneY[16] = {};
uint8_t g_dummyPlaneU[16] = {};
uint8_t g_dummyPlaneV[16] = {};

AVFrame makeValidFrame(int format, int width, int height) {
    AVFrame frame = {};
    frame.format = format;
    frame.width = width;
    frame.height = height;
    frame.data[0] = g_dummyPlaneY;
    frame.data[1] = g_dummyPlaneU;
    frame.data[2] = g_dummyPlaneV;
    const int chromaWidth = (width + 1) / 2;
    frame.linesize[0] = width;
    frame.linesize[1] = chromaWidth;
    frame.linesize[2] = chromaWidth;
    return frame;
}

void TestAcceptsValidYuv420pFrames() {
    AVFrame evenFrame = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    CHECK_TRUE(tgcalls::isValidI420AVFrame(&evenFrame));

    // Padded strides larger than width / chromaWidth are valid.
    evenFrame.linesize[0] = 672;
    evenFrame.linesize[1] = 352;
    evenFrame.linesize[2] = 352;
    CHECK_TRUE(tgcalls::isValidI420AVFrame(&evenFrame));

    // Odd dimensions round chromaWidth up via (width + 1) / 2.
    AVFrame oddFrame = makeValidFrame(AV_PIX_FMT_YUV420P, 15, 9);
    CHECK_TRUE(oddFrame.linesize[1] == 8);
    CHECK_TRUE(oddFrame.linesize[2] == 8);
    CHECK_TRUE(tgcalls::isValidI420AVFrame(&oddFrame));

    AVFrame minFrame = makeValidFrame(AV_PIX_FMT_YUV420P, 1, 1);
    CHECK_TRUE(tgcalls::isValidI420AVFrame(&minFrame));

    AVFrame maxFrame = makeValidFrame(
        AV_PIX_FMT_YUV420P,
        tgcalls::kMaxVideoStreamingFrameDimension,
        tgcalls::kMaxVideoStreamingFrameDimension
    );
    CHECK_TRUE(tgcalls::isValidI420AVFrame(&maxFrame));
}

void TestAcceptsValidYuvj420pFrames() {
    AVFrame frame = makeValidFrame(AV_PIX_FMT_YUVJ420P, 1280, 720);
    CHECK_TRUE(tgcalls::isValidI420AVFrame(&frame));
}

void TestRejectsNullFrame() {
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(nullptr));
}

void TestRejectsUnsupportedPixelFormats() {
    const int unsupportedFormats[] = {
        AV_PIX_FMT_NONE,
        AV_PIX_FMT_NV12,
        AV_PIX_FMT_GRAY8,
        AV_PIX_FMT_YUV410P,
        AV_PIX_FMT_YUV411P,
    };
    for (int fmt : unsupportedFormats) {
        AVFrame frame = makeValidFrame(fmt, 640, 360);
        CHECK_TRUE(!tgcalls::isValidI420AVFrame(&frame));
    }
}

void TestRejectsInvalidDimensions() {
    AVFrame zeroWidth = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    zeroWidth.width = 0;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&zeroWidth));

    AVFrame zeroHeight = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    zeroHeight.height = 0;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&zeroHeight));

    AVFrame negativeWidth = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    negativeWidth.width = -16;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&negativeWidth));

    AVFrame negativeHeight = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    negativeHeight.height = -16;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&negativeHeight));

    AVFrame oversizedWidth = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    oversizedWidth.width = tgcalls::kMaxVideoStreamingFrameDimension + 1;
    oversizedWidth.linesize[0] = oversizedWidth.width;
    oversizedWidth.linesize[1] = (oversizedWidth.width + 1) / 2;
    oversizedWidth.linesize[2] = (oversizedWidth.width + 1) / 2;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&oversizedWidth));

    AVFrame oversizedHeight = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    oversizedHeight.height = tgcalls::kMaxVideoStreamingFrameDimension + 1;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&oversizedHeight));

    AVFrame overflowWidth = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    overflowWidth.width = INT_MAX;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&overflowWidth));
}

void TestRejectsNullPlanePointers() {
    for (int plane = 0; plane < 3; plane++) {
        AVFrame frame = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
        frame.data[plane] = nullptr;
        CHECK_TRUE(!tgcalls::isValidI420AVFrame(&frame));
    }
}

void TestRejectsNegativeOrUndersizedStrides() {
    for (int plane = 0; plane < 3; plane++) {
        AVFrame negStride = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
        negStride.linesize[plane] = -640;
        CHECK_TRUE(!tgcalls::isValidI420AVFrame(&negStride));

        AVFrame zeroStride = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
        zeroStride.linesize[plane] = 0;
        CHECK_TRUE(!tgcalls::isValidI420AVFrame(&zeroStride));
    }

    AVFrame smallY = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    smallY.linesize[0] = 639;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&smallY));

    AVFrame smallU = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    smallU.linesize[1] = 319;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&smallU));

    AVFrame smallV = makeValidFrame(AV_PIX_FMT_YUV420P, 640, 360);
    smallV.linesize[2] = 319;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&smallV));

    // For odd width 15, chromaWidth is 8; linesize 7 (15 / 2) must be rejected.
    AVFrame oddSmallU = makeValidFrame(AV_PIX_FMT_YUV420P, 15, 9);
    oddSmallU.linesize[1] = 7;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&oddSmallU));

    AVFrame oddSmallV = makeValidFrame(AV_PIX_FMT_YUV420P, 15, 9);
    oddSmallV.linesize[2] = 7;
    CHECK_TRUE(!tgcalls::isValidI420AVFrame(&oddSmallV));
}

} // namespace

int main() {
    TestAcceptsValidYuv420pFrames();
    TestAcceptsValidYuvj420pFrames();
    TestRejectsNullFrame();
    TestRejectsUnsupportedPixelFormats();
    TestRejectsInvalidDimensions();
    TestRejectsNullPlanePointers();
    TestRejectsNegativeOrUndersizedStrides();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
