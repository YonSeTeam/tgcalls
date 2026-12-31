#include "group/AVIOContextImpl.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_set>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failures++;                                               \
        }                                                               \
    } while (0)

struct MockFfmpegState {
    std::unordered_set<void *> liveAvMallocs;
    std::unordered_set<AVIOContext *> liveContexts;
    int avMallocCalls = 0;
    int avFreeCalls = 0;
    int avFreepCalls = 0;
    int avioAllocCalls = 0;
    int avioFreeCalls = 0;
    int invalidFreeCount = 0;
    bool failNextAvMalloc = false;
    bool failNextAvioAllocContext = false;

    void reset() {
        liveAvMallocs.clear();
        liveContexts.clear();
        avMallocCalls = 0;
        avFreeCalls = 0;
        avFreepCalls = 0;
        avioAllocCalls = 0;
        avioFreeCalls = 0;
        invalidFreeCount = 0;
        failNextAvMalloc = false;
        failNextAvioAllocContext = false;
    }
};

MockFfmpegState g_ffmpeg;

} // namespace

extern "C" {

void *av_malloc(size_t size) {
    g_ffmpeg.avMallocCalls++;
    if (g_ffmpeg.failNextAvMalloc) {
        g_ffmpeg.failNextAvMalloc = false;
        return nullptr;
    }
    void *ptr = std::malloc(size == 0 ? 1 : size);
    if (ptr) {
        g_ffmpeg.liveAvMallocs.insert(ptr);
    }
    return ptr;
}

void av_free(void *ptr) {
    if (!ptr) {
        return;
    }
    g_ffmpeg.avFreeCalls++;
    auto it = g_ffmpeg.liveAvMallocs.find(ptr);
    if (it == g_ffmpeg.liveAvMallocs.end()) {
        g_ffmpeg.invalidFreeCount++;
        return;
    }
    g_ffmpeg.liveAvMallocs.erase(it);
    std::free(ptr);
}

void av_freep(void *arg) {
    g_ffmpeg.avFreepCalls++;
    if (!arg) {
        return;
    }
    void *val = nullptr;
    std::memcpy(&val, arg, sizeof(val));
    void *nullVal = nullptr;
    std::memcpy(arg, &nullVal, sizeof(nullVal));
    av_free(val);
}

AVIOContext *avio_alloc_context(
    unsigned char *buffer,
    int buffer_size,
    int write_flag,
    void *opaque,
    int (*read_packet)(void *opaque, uint8_t *buf, int buf_size),
#if defined(LIBAVFORMAT_VERSION_MAJOR) && LIBAVFORMAT_VERSION_MAJOR >= 61
    int (*write_packet)(void *opaque, const uint8_t *buf, int buf_size),
#else
    int (*write_packet)(void *opaque, uint8_t *buf, int buf_size),
#endif
    int64_t (*seek)(void *opaque, int64_t offset, int whence)) {
    (void)write_flag;
    g_ffmpeg.avioAllocCalls++;
    if (g_ffmpeg.failNextAvioAllocContext) {
        g_ffmpeg.failNextAvioAllocContext = false;
        return nullptr;
    }
    AVIOContext *ctx = static_cast<AVIOContext *>(std::calloc(1, sizeof(AVIOContext)));
    if (!ctx) {
        return nullptr;
    }
    ctx->buffer = buffer;
    ctx->buffer_size = buffer_size;
    ctx->opaque = opaque;
    ctx->read_packet = read_packet;
    ctx->write_packet = write_packet;
    ctx->seek = seek;
    g_ffmpeg.liveContexts.insert(ctx);
    return ctx;
}

void avio_context_free(AVIOContext **ps) {
    g_ffmpeg.avioFreeCalls++;
    if (!ps || !*ps) {
        return;
    }
    AVIOContext *ctx = *ps;
    *ps = nullptr;
    auto it = g_ffmpeg.liveContexts.find(ctx);
    if (it == g_ffmpeg.liveContexts.end()) {
        g_ffmpeg.invalidFreeCount++;
        return;
    }
    g_ffmpeg.liveContexts.erase(it);
    std::free(ctx);
}

} // extern "C"

namespace {

void TestNormalReadAndSeek() {
    g_ffmpeg.reset();
    std::vector<uint8_t> data = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'};

    {
        tgcalls::AVIOContextImpl avio(std::move(data));
        AVIOContext *ctx = avio.getContext();
        CHECK_TRUE(ctx != nullptr);
        if (!ctx) {
            return;
        }
        CHECK_TRUE(ctx->buffer != nullptr);
        CHECK_TRUE(ctx->buffer_size == 4 * 1024);
        CHECK_TRUE(g_ffmpeg.liveAvMallocs.count(ctx->buffer) == 1);

        uint8_t out[4] = {};
        CHECK_TRUE(ctx->read_packet(ctx->opaque, out, 3) == 3);
        CHECK_TRUE(out[0] == 'a' && out[1] == 'b' && out[2] == 'c');

        CHECK_TRUE(ctx->seek(ctx->opaque, 0, AVSEEK_SIZE) == 8);
        CHECK_TRUE(ctx->seek(ctx->opaque, 5, SEEK_SET) == 5);
        CHECK_TRUE(ctx->read_packet(ctx->opaque, out, 4) == 3);
        CHECK_TRUE(out[0] == 'f' && out[1] == 'g' && out[2] == 'h');
        CHECK_TRUE(ctx->read_packet(ctx->opaque, out, 4) == AVERROR_EOF);

        CHECK_TRUE(ctx->seek(ctx->opaque, -10, SEEK_SET) == 0);
        CHECK_TRUE(ctx->read_packet(ctx->opaque, out, 2) == 2);
        CHECK_TRUE(out[0] == 'a' && out[1] == 'b');

        CHECK_TRUE(ctx->seek(ctx->opaque, 100, SEEK_SET) == 8);
        CHECK_TRUE(ctx->read_packet(ctx->opaque, out, 1) == AVERROR_EOF);
    }

    CHECK_TRUE(g_ffmpeg.liveAvMallocs.empty());
    CHECK_TRUE(g_ffmpeg.liveContexts.empty());
    CHECK_TRUE(g_ffmpeg.invalidFreeCount == 0);
}

// FFmpeg's libavformat can internally replace AVIOContext::buffer via av_free + av_malloc
// (for example during ffio_set_buf_size). AVIOContextImpl must hand FFmpeg an av_malloc
// buffer and free whatever buffer _context->buffer points to at teardown.
void TestFfmpegBufferReallocationBeforeDestruction() {
    g_ffmpeg.reset();
    std::vector<uint8_t> data = {1, 2, 3, 4};

    {
        tgcalls::AVIOContextImpl avio(std::move(data));
        AVIOContext *ctx = avio.getContext();
        CHECK_TRUE(ctx != nullptr);
        if (!ctx) {
            return;
        }
        unsigned char *initialBuffer = ctx->buffer;
        CHECK_TRUE(initialBuffer != nullptr);
        CHECK_TRUE(g_ffmpeg.liveAvMallocs.count(initialBuffer) == 1);

        av_free(ctx->buffer);
        CHECK_TRUE(g_ffmpeg.invalidFreeCount == 0);

        unsigned char *replacementBuffer = static_cast<unsigned char *>(av_malloc(8 * 1024));
        CHECK_TRUE(replacementBuffer != nullptr);
        ctx->buffer = replacementBuffer;
        ctx->buffer_size = 8 * 1024;
        CHECK_TRUE(g_ffmpeg.liveAvMallocs.count(replacementBuffer) == 1);
    }

    CHECK_TRUE(g_ffmpeg.liveAvMallocs.empty());
    CHECK_TRUE(g_ffmpeg.liveContexts.empty());
    CHECK_TRUE(g_ffmpeg.invalidFreeCount == 0);
    CHECK_TRUE(g_ffmpeg.avFreeCalls == 2);
    CHECK_TRUE(g_ffmpeg.avioFreeCalls == 1);
}

void TestAvMallocFailure() {
    g_ffmpeg.reset();
    g_ffmpeg.failNextAvMalloc = true;
    std::vector<uint8_t> data = {1, 2, 3, 4};

    {
        tgcalls::AVIOContextImpl avio(std::move(data));
        CHECK_TRUE(avio.getContext() == nullptr);
        CHECK_TRUE(g_ffmpeg.avMallocCalls == 1);
        CHECK_TRUE(g_ffmpeg.avioAllocCalls == 0);
    }

    CHECK_TRUE(g_ffmpeg.liveAvMallocs.empty());
    CHECK_TRUE(g_ffmpeg.liveContexts.empty());
    CHECK_TRUE(g_ffmpeg.invalidFreeCount == 0);
    CHECK_TRUE(g_ffmpeg.avFreepCalls == 0);
    CHECK_TRUE(g_ffmpeg.avioFreeCalls == 0);
}

void TestAvioAllocContextFailure() {
    g_ffmpeg.reset();
    g_ffmpeg.failNextAvioAllocContext = true;
    std::vector<uint8_t> data = {1, 2, 3, 4};

    {
        tgcalls::AVIOContextImpl avio(std::move(data));
        CHECK_TRUE(avio.getContext() == nullptr);
        CHECK_TRUE(g_ffmpeg.avMallocCalls == 1);
        CHECK_TRUE(g_ffmpeg.avioAllocCalls == 1);
        CHECK_TRUE(g_ffmpeg.avFreeCalls == 1);
        CHECK_TRUE(g_ffmpeg.liveAvMallocs.empty());
    }

    CHECK_TRUE(g_ffmpeg.liveAvMallocs.empty());
    CHECK_TRUE(g_ffmpeg.liveContexts.empty());
    CHECK_TRUE(g_ffmpeg.invalidFreeCount == 0);
    CHECK_TRUE(g_ffmpeg.avFreepCalls == 0);
    CHECK_TRUE(g_ffmpeg.avioFreeCalls == 0);
}

} // namespace

int main() {
    TestNormalReadAndSeek();
    TestFfmpegBufferReallocationBeforeDestruction();
    TestAvMallocFailure();
    TestAvioAllocContextFailure();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
