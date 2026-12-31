#include "utils/gzip.h"

#include <algorithm>
#include <limits>
#include <zlib.h>

namespace tgcalls {
namespace {

using uint = decltype(z_stream::avail_in);

} // namespace

bool isGzip(std::vector<uint8_t> const &data) {
    if (data.size() < 2) {
        return false;
    }

    if ((data[0] == 0x1f && data[1] == 0x8b) || (data[0] == 0x78 && data[1] == 0x9c)) {
        return true;
    } else {
        return false;
    }
}

absl::optional<std::vector<uint8_t>> gzipData(std::vector<uint8_t> const &data) {
    z_stream stream;
    stream.zalloc = Z_NULL;
    stream.zfree = Z_NULL;
    stream.opaque = Z_NULL;
    stream.avail_in = (uint)data.size();
    stream.next_in = (Bytef *)(void *)data.data();
    stream.total_out = 0;
    stream.avail_out = 0;

    static const uint ChunkSize = 16384;

    std::vector<uint8_t> output;
    int compression = 9;
    if (deflateInit2(&stream, compression, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY) == Z_OK) {
        output.resize(ChunkSize);

        while (stream.avail_out == 0) {
            if (stream.total_out >= output.size()) {
                output.resize(output.size() + ChunkSize);
            }
            stream.next_out = (uint8_t *)output.data() + stream.total_out;
            stream.avail_out = (uInt)(output.size() - stream.total_out);
            deflate(&stream, Z_FINISH);
        }
        deflateEnd(&stream);
        output.resize(stream.total_out);
    }

    return output;
}

absl::optional<std::vector<uint8_t>> gunzipData(std::vector<uint8_t> const &data, size_t sizeLimit) {
    if (!isGzip(data)) {
        return absl::nullopt;
    }
    if (data.size() > std::numeric_limits<uint>::max()) {
        return absl::nullopt;
    }

    z_stream stream{};
    stream.zalloc = Z_NULL;
    stream.zfree = Z_NULL;
    stream.opaque = Z_NULL;
    stream.avail_in = static_cast<uint>(data.size());
    stream.next_in = const_cast<Bytef *>(data.data());
    stream.total_out = 0;
    stream.avail_out = 0;

    if (inflateInit2(&stream, 47) != Z_OK) {
        return absl::nullopt;
    }

    size_t initialSize = (data.size() > std::numeric_limits<size_t>::max() / 2)
        ? std::numeric_limits<size_t>::max()
        : data.size() * 2;
    if (sizeLimit > 0 && initialSize > sizeLimit) {
        initialSize = sizeLimit;
    }

    std::vector<uint8_t> output(initialSize);
    size_t totalOut = 0;
    int status = Z_OK;
    while (status == Z_OK) {
        if (sizeLimit > 0 && totalOut == sizeLimit) {
            uint8_t probe = 0;
            stream.next_out = &probe;
            stream.avail_out = 1;
            status = inflate(&stream, Z_SYNC_FLUSH);
            if (stream.avail_out == 0) {
                inflateEnd(&stream);
                return absl::nullopt;
            }
            continue;
        }

        if (totalOut == output.size()) {
            size_t nextSize = 0;
            if (output.size() > std::numeric_limits<size_t>::max() / 2) {
                if (sizeLimit > 0) {
                    nextSize = sizeLimit;
                } else {
                    inflateEnd(&stream);
                    return absl::nullopt;
                }
            } else {
                nextSize = output.size() * 2;
                if (sizeLimit > 0 && nextSize > sizeLimit) {
                    nextSize = sizeLimit;
                }
            }
            if (nextSize <= output.size()) {
                inflateEnd(&stream);
                return absl::nullopt;
            }
            output.resize(nextSize);
        }

        const size_t remaining = output.size() - totalOut;
        const uint availOut = static_cast<uint>(
            std::min<size_t>(remaining, std::numeric_limits<uint>::max()));
        stream.next_out = output.data() + totalOut;
        stream.avail_out = availOut;
        status = inflate(&stream, Z_SYNC_FLUSH);
        totalOut += static_cast<size_t>(availOut - stream.avail_out);
    }

    const int endStatus = inflateEnd(&stream);
    if (endStatus != Z_OK || status != Z_STREAM_END) {
        return absl::nullopt;
    }

    output.resize(totalOut);
    return output;
}

}

/*bool TGIsGzippedData(NSData *data) {
    const UInt8 *bytes = (const UInt8 *)data.bytes;
    return data.length >= 2 && ((bytes[0] == 0x1f && bytes[1] == 0x8b) || (bytes[0] == 0x78 && bytes[1] == 0x9c));
}

NSData *TGGZipData(NSData *data, float level) {
    if (data.length == 0 || TGIsGzippedData(data)) {
        return data;
    }

    z_stream stream;
    stream.zalloc = Z_NULL;
    stream.zfree = Z_NULL;
    stream.opaque = Z_NULL;
    stream.avail_in = (uint)data.length;
    stream.next_in = (Bytef *)(void *)data.bytes;
    stream.total_out = 0;
    stream.avail_out = 0;

    static const NSUInteger ChunkSize = 16384;

    NSMutableData *output = nil;
    int compression = (level < 0.0f) ? Z_DEFAULT_COMPRESSION : (int)(roundf(level * 9));
    if (deflateInit2(&stream, compression, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY) == Z_OK) {
        output = [NSMutableData dataWithLength:ChunkSize];
        while (stream.avail_out == 0) {
            if (stream.total_out >= output.length) {
                output.length += ChunkSize;
            }
            stream.next_out = (uint8_t *)output.mutableBytes + stream.total_out;
            stream.avail_out = (uInt)(output.length - stream.total_out);
            deflate(&stream, Z_FINISH);
        }
        deflateEnd(&stream);
        output.length = stream.total_out;
    }

    return output;
}

NSData * _Nullable TGGUnzipData(NSData *data, uint sizeLimit)
{
    if (data.length == 0 || !TGIsGzippedData(data)) {
        return nil;
    }

    z_stream stream;
    stream.zalloc = Z_NULL;
    stream.zfree = Z_NULL;
    stream.avail_in = (uint)data.length;
    stream.next_in = (Bytef *)data.bytes;
    stream.total_out = 0;
    stream.avail_out = 0;

    NSMutableData *output = nil;
    if (inflateInit2(&stream, 47) == Z_OK) {
        int status = Z_OK;
        output = [NSMutableData dataWithCapacity:data.length * 2];
        while (status == Z_OK) {
            if (sizeLimit > 0 && stream.total_out > sizeLimit) {
                return nil;
            }

            if (stream.total_out >= output.length) {
                output.length = output.length + data.length / 2;
            }
            stream.next_out = (uint8_t *)output.mutableBytes + stream.total_out;
            stream.avail_out = (uInt)(output.length - stream.total_out);
            status = inflate(&stream, Z_SYNC_FLUSH);
        }
        if (inflateEnd(&stream) == Z_OK) {
            if (status == Z_STREAM_END) {
                output.length = stream.total_out;
            } else if (sizeLimit > 0 && output.length > sizeLimit) {
                return nil;
            }
        }
    }

    return output;
}

*/
