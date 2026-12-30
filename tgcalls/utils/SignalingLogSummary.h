#ifndef TGCALLS_UTILS_SIGNALING_LOG_SUMMARY_H
#define TGCALLS_UTILS_SIGNALING_LOG_SUMMARY_H

// Header-only helper for summarizing signaling, data-channel, and group-join
// payloads in logs without emitting sensitive credentials, SDP bodies, or IPs.
// WASM discipline: depends only on json11 and the C++17 standard library.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "third-party/json11.hpp"

namespace tgcalls {

inline bool isSafeSignalingTypeToken(std::string const &token) {
    if (token.empty() || token.size() > 64) {
        return false;
    }
    for (unsigned char ch : token) {
        const bool isAlphaNum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
        const bool isPunct = (ch == '_' || ch == '-' || ch == '.');
        if (!isAlphaNum && !isPunct) {
            return false;
        }
    }
    return true;
}

inline std::string summarizeSignalingPayload(std::string const &payload) {
    std::string parsingError;
    const auto json = json11::Json::parse(payload, parsingError);
    if (parsingError.empty() && json.is_object()) {
        const auto &items = json.object_items();
        const auto it = items.find("@type");
        if (it != items.end() && it->second.is_string() && isSafeSignalingTypeToken(it->second.string_value())) {
            return "[redacted @type=" + it->second.string_value() + ", bytes=" + std::to_string(payload.size()) + "]";
        }
    }
    return "[redacted bytes=" + std::to_string(payload.size()) + "]";
}

inline std::string summarizeSignalingPayload(std::vector<uint8_t> const &data) {
    return summarizeSignalingPayload(std::string(data.begin(), data.end()));
}

inline std::string formatSignalingPayloadForLog(std::string const &payload) {
#if defined(TGCALLS_LOG_SENSITIVE_SIGNALING)
    return payload;
#else
    return summarizeSignalingPayload(payload);
#endif
}

inline std::string formatSignalingPayloadForLog(std::vector<uint8_t> const &data) {
#if defined(TGCALLS_LOG_SENSITIVE_SIGNALING)
    return std::string(data.begin(), data.end());
#else
    return summarizeSignalingPayload(data);
#endif
}

inline std::string formatCoreLogMessageForLog(std::string const &message) {
#if defined(TGCALLS_LOG_SENSITIVE_SIGNALING)
    return message;
#else
    static constexpr std::string_view kPrefixes[] = {
        "signaling in: ",
        "signaling out: ",
    };
    for (const auto prefix : kPrefixes) {
        if (message.size() > prefix.size() &&
            message.compare(0, prefix.size(), prefix.data(), prefix.size()) == 0) {
            const size_t restPos = message.find_first_not_of(" \t\r\n", prefix.size());
            if (restPos != std::string::npos && message[restPos] == '{') {
                return std::string(prefix) + summarizeSignalingPayload(message.substr(restPos));
            }
        }
    }
    return message;
#endif
}

} // namespace tgcalls

#endif
