#include "utils/gzip.h"

#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <zlib.h>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

std::vector<uint8_t> zlibCompress(std::vector<uint8_t> const &input) {
    z_stream stream{};
    stream.zalloc = Z_NULL;
    stream.zfree = Z_NULL;
    stream.opaque = Z_NULL;
    stream.avail_in = static_cast<uInt>(input.size());
    stream.next_in = const_cast<Bytef *>(input.data());

    std::vector<uint8_t> output;
    if (deflateInit(&stream, Z_DEFAULT_COMPRESSION) != Z_OK) {
        return {};
    }

    output.resize(16384);
    int status = Z_OK;
    while (status == Z_OK) {
        if (stream.total_out >= output.size()) {
            output.resize(output.size() * 2);
        }
        stream.next_out = output.data() + stream.total_out;
        stream.avail_out = static_cast<uInt>(output.size() - stream.total_out);
        status = deflate(&stream, Z_FINISH);
    }
    deflateEnd(&stream);
    if (status != Z_STREAM_END) {
        return {};
    }
    output.resize(stream.total_out);
    return output;
}

void TestRoundTripGzip() {
    // Empty payload.
    {
        std::vector<uint8_t> empty;
        auto compressed = tgcalls::gzipData(empty);
        CHECK_TRUE(compressed.has_value());
        CHECK_TRUE(tgcalls::isGzip(*compressed));
        auto decompressed = tgcalls::gunzipData(*compressed, 1024);
        CHECK_TRUE(decompressed.has_value());
        CHECK_TRUE(decompressed->empty());

        auto unlimited = tgcalls::gunzipData(*compressed, 0);
        CHECK_TRUE(unlimited.has_value());
        CHECK_TRUE(unlimited->empty());
    }

    // Small payload.
    {
        const char *msg = "{\"type\":\"initialSetup\",\"payload\":\"hello world\"}";
        std::vector<uint8_t> payload(msg, msg + std::strlen(msg));
        auto compressed = tgcalls::gzipData(payload);
        CHECK_TRUE(compressed.has_value());
        auto decompressed = tgcalls::gunzipData(*compressed, 1024);
        CHECK_TRUE(decompressed.has_value());
        CHECK_TRUE(*decompressed == payload);
    }

    // Multi-chunk patterned payload.
    {
        std::vector<uint8_t> payload(100000);
        for (size_t i = 0; i < payload.size(); ++i) {
            payload[i] = static_cast<uint8_t>((i * 31 + 17) & 0xff);
        }
        auto compressed = tgcalls::gzipData(payload);
        CHECK_TRUE(compressed.has_value());
        auto decompressed = tgcalls::gunzipData(*compressed, 2 * 1024 * 1024);
        CHECK_TRUE(decompressed.has_value());
        CHECK_TRUE(*decompressed == payload);

        auto unlimited = tgcalls::gunzipData(*compressed, 0);
        CHECK_TRUE(unlimited.has_value());
        CHECK_TRUE(*unlimited == payload);
    }
}

void TestRoundTripZlib() {
    std::vector<uint8_t> payload(4096);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(i & 0x7f);
    }
    auto compressed = zlibCompress(payload);
    CHECK_TRUE(compressed.size() >= 2);
    CHECK_TRUE(tgcalls::isGzip(compressed));

    auto decompressed = tgcalls::gunzipData(compressed, payload.size());
    CHECK_TRUE(decompressed.has_value());
    CHECK_TRUE(*decompressed == payload);

    auto rejected = tgcalls::gunzipData(compressed, payload.size() - 1);
    CHECK_TRUE(!rejected.has_value());
}

void TestExactSizeLimitAndLimitPlusOne() {
    // 1-byte exact limit and 2-byte rejection with limit = 1.
    {
        std::vector<uint8_t> oneByte = {'A'};
        auto compressedOne = tgcalls::gzipData(oneByte);
        CHECK_TRUE(compressedOne.has_value());
        auto ok = tgcalls::gunzipData(*compressedOne, 1);
        CHECK_TRUE(ok.has_value());
        CHECK_TRUE(*ok == oneByte);

        std::vector<uint8_t> twoBytes = {'A', 'B'};
        auto compressedTwo = tgcalls::gzipData(twoBytes);
        CHECK_TRUE(compressedTwo.has_value());
        auto fail = tgcalls::gunzipData(*compressedTwo, 1);
        CHECK_TRUE(!fail.has_value());
    }

    // Larger payload where output buffer fills to exact limit before gzip trailer.
    {
        constexpr size_t kExactSize = 65536;
        std::vector<uint8_t> exactPayload(kExactSize, 0x42);
        auto compressedExact = tgcalls::gzipData(exactPayload);
        CHECK_TRUE(compressedExact.has_value());

        auto ok = tgcalls::gunzipData(*compressedExact, kExactSize);
        CHECK_TRUE(ok.has_value());
        CHECK_TRUE(*ok == exactPayload);

        // sizeLimit + 1 payload must be rejected.
        std::vector<uint8_t> overByOne(kExactSize + 1, 0x42);
        auto compressedOver = tgcalls::gzipData(overByOne);
        CHECK_TRUE(compressedOver.has_value());

        auto fail = tgcalls::gunzipData(*compressedOver, kExactSize);
        CHECK_TRUE(!fail.has_value());
    }
}

void TestFastDecompressionOfHighlyCompressible2MiBStream() {
    constexpr size_t kTwoMiB = 2 * 1024 * 1024;
    std::vector<uint8_t> zeros(kTwoMiB, 0);
    auto compressed = tgcalls::gzipData(zeros);
    CHECK_TRUE(compressed.has_value());
    CHECK_TRUE(compressed->size() < 4096);

    const auto start = std::chrono::steady_clock::now();
    auto decompressed = tgcalls::gunzipData(*compressed, kTwoMiB);
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();

    CHECK_TRUE(decompressed.has_value());
    CHECK_TRUE(decompressed->size() == kTwoMiB);
    CHECK_TRUE(elapsedMs < 1000);

    // 2 MiB + 1 must be rejected quickly as well.
    std::vector<uint8_t> overLimit(kTwoMiB + 1, 0);
    auto compressedOver = tgcalls::gzipData(overLimit);
    CHECK_TRUE(compressedOver.has_value());
    auto rejected = tgcalls::gunzipData(*compressedOver, kTwoMiB);
    CHECK_TRUE(!rejected.has_value());
}

void TestTruncatedAndCorruptGzipStreams() {
    std::vector<uint8_t> payload(1024, 'x');
    auto valid = tgcalls::gzipData(payload);
    CHECK_TRUE(valid.has_value());
    CHECK_TRUE(valid->size() > 18);

    // Truncated at every prefix length from 2 up to valid->size() - 1.
    for (size_t len = 2; len < valid->size(); ++len) {
        std::vector<uint8_t> truncated(valid->begin(), valid->begin() + len);
        auto result = tgcalls::gunzipData(truncated, 4096);
        CHECK_TRUE(!result.has_value());
    }

    // Corrupt CRC32 in trailer (last 8 bytes are CRC32 + ISIZE).
    {
        auto badCrc = *valid;
        badCrc[badCrc.size() - 6] ^= 0xff;
        CHECK_TRUE(!tgcalls::gunzipData(badCrc, 4096).has_value());
    }

    // Corrupt ISIZE in trailer.
    {
        auto badSize = *valid;
        badSize[badSize.size() - 1] ^= 0x01;
        CHECK_TRUE(!tgcalls::gunzipData(badSize, 4096).has_value());
    }

    // Valid gzip magic followed by random garbage.
    {
        std::vector<uint8_t> garbage = {0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02};
        CHECK_TRUE(!tgcalls::gunzipData(garbage, 4096).has_value());
    }

    // Valid zlib magic followed by garbage.
    {
        std::vector<uint8_t> garbage = {0x78, 0x9c, 0xff, 0xff, 0xff, 0xff};
        CHECK_TRUE(!tgcalls::gunzipData(garbage, 4096).has_value());
    }
}

void TestNonGzipInputs() {
    CHECK_TRUE(!tgcalls::gunzipData({}, 1024).has_value());
    CHECK_TRUE(!tgcalls::gunzipData({0x1f}, 1024).has_value());
    CHECK_TRUE(!tgcalls::gunzipData({0x1f, 0x00}, 1024).has_value());
    std::vector<uint8_t> plain = {'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};
    CHECK_TRUE(!tgcalls::gunzipData(plain, 1024).has_value());
}

} // namespace

int main() {
    TestRoundTripGzip();
    TestRoundTripZlib();
    TestExactSizeLimitAndLimitPlusOne();
    TestFastDecompressionOfHighlyCompressible2MiBStream();
    TestTruncatedAndCorruptGzipStreams();
    TestNonGzipInputs();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
