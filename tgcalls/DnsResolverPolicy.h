#ifndef TGCALLS_DNS_RESOLVER_POLICY_H
#define TGCALLS_DNS_RESOLVER_POLICY_H

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "Instance.h"

namespace tgcalls {

inline std::string trimAsciiWhitespace(std::string const &value) {
    size_t start = 0;
    while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start]))) {
        ++start;
    }
    size_t end = value.size();
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        --end;
    }
    return value.substr(start, end - start);
}

inline std::string toLowerAscii(std::string value) {
    for (char &ch : value) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return value;
}

inline std::string stripIpv6Brackets(std::string const &host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

inline std::string normalizeDnsHostname(std::string const &host) {
    std::string normalized = stripIpv6Brackets(trimAsciiWhitespace(host));
    while (!normalized.empty() && normalized.back() == '.') {
        normalized.pop_back();
    }
    return toLowerAscii(std::move(normalized));
}

inline bool isIpv4Literal(std::string const &host) {
    if (host.empty() || host.size() > 15) {
        return false;
    }
    int parts = 0;
    size_t pos = 0;
    while (pos < host.size()) {
        if (parts >= 4) {
            return false;
        }
        size_t dot = host.find('.', pos);
        size_t end = (dot == std::string::npos) ? host.size() : dot;
        size_t len = end - pos;
        if (len == 0 || len > 3) {
            return false;
        }
        if (len > 1 && host[pos] == '0') {
            return false;
        }
        int octet = 0;
        for (size_t i = pos; i < end; ++i) {
            char c = host[i];
            if (c < '0' || c > '9') {
                return false;
            }
            octet = octet * 10 + (c - '0');
        }
        if (octet > 255) {
            return false;
        }
        ++parts;
        if (dot == std::string::npos) {
            break;
        }
        pos = dot + 1;
        if (pos == host.size()) {
            return false;
        }
    }
    return parts == 4;
}

inline bool isIpv6Literal(std::string const &rawHost) {
    std::string host = stripIpv6Brackets(rawHost);
    if (host.size() < 2 || host.size() > 45) {
        return false;
    }
    if (host.find(':') == std::string::npos) {
        return false;
    }
    // Reject zone IDs or whitespace.
    for (char c : host) {
        if (!(std::isxdigit(static_cast<unsigned char>(c)) || c == ':' || c == '.')) {
            return false;
        }
    }

    bool seenDoubleColon = false;
    int groupCount = 0;
    size_t pos = 0;

    if (host[0] == ':') {
        if (host.size() < 2 || host[1] != ':') {
            return false;
        }
        seenDoubleColon = true;
        pos = 2;
        if (pos == host.size()) {
            return true; // "::"
        }
    }

    while (pos < host.size()) {
        size_t colon = host.find(':', pos);
        std::string token = (colon == std::string::npos)
            ? host.substr(pos)
            : host.substr(pos, colon - pos);

        if (token.empty()) {
            return false;
        }

        if (token.find('.') != std::string::npos) {
            // Embedded IPv4 must be the final 32 bits.
            if (colon != std::string::npos) {
                return false;
            }
            if (!isIpv4Literal(token)) {
                return false;
            }
            groupCount += 2;
            break;
        }

        if (token.size() > 4) {
            return false;
        }
        for (char c : token) {
            if (!std::isxdigit(static_cast<unsigned char>(c))) {
                return false;
            }
        }
        ++groupCount;

        if (colon == std::string::npos) {
            break;
        }

        pos = colon + 1;
        if (pos == host.size()) {
            return false; // Trailing single ':'
        }
        if (host[pos] == ':') {
            if (seenDoubleColon) {
                return false;
            }
            seenDoubleColon = true;
            ++pos;
            if (pos == host.size()) {
                break; // Trailing "::"
            }
            if (host[pos] == ':') {
                return false; // ":::"
            }
        }
    }

    if (seenDoubleColon) {
        return groupCount < 8;
    }
    return groupCount == 8;
}

inline bool isNumericIpLiteral(std::string const &host) {
    if (host.empty()) {
        return false;
    }
    return isIpv4Literal(host) || isIpv6Literal(host);
}

inline bool hasAsciiSuffix(std::string const &value, std::string const &suffix) {
    return value.size() >= suffix.size()
        && value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

inline bool isLocalOrReflectorHostname(std::string const &host) {
    const std::string normalized = normalizeDnsHostname(host);
    if (normalized.empty()) {
        return false;
    }
    return normalized == "local"
        || hasAsciiSuffix(normalized, ".local")
        || normalized == "reflector"
        || hasAsciiSuffix(normalized, ".reflector");
}

// Matches synthetic ReflectorPort candidate hostnames:
// "reflector-<uint32>-<uint32>.reflector"
inline bool isSyntheticReflectorHostname(std::string const &host) {
    const std::string normalized = normalizeDnsHostname(host);
    const std::string prefix = "reflector-";
    const std::string suffix = ".reflector";
    if (normalized.size() <= prefix.size() + suffix.size()) {
        return false;
    }
    if (normalized.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    if (!hasAsciiSuffix(normalized, suffix)) {
        return false;
    }
    const std::string middle = normalized.substr(
        prefix.size(),
        normalized.size() - prefix.size() - suffix.size()
    );
    const size_t dash = middle.find('-');
    if (dash == std::string::npos || dash == 0 || dash + 1 >= middle.size()) {
        return false;
    }
    if (middle.find('-', dash + 1) != std::string::npos) {
        return false;
    }
    for (size_t i = 0; i < middle.size(); ++i) {
        if (i == dash) {
            continue;
        }
        if (middle[i] < '0' || middle[i] > '9') {
            return false;
        }
    }
    return true;
}

inline bool isAllowedRemoteCandidateHost(std::string const &host, bool allowSyntheticReflector) {
    if (isNumericIpLiteral(host)) {
        return true;
    }
    if (allowSyntheticReflector && isSyntheticReflectorHostname(host)) {
        return true;
    }
    return false;
}

// Filters inline `a=candidate:` lines in a remote SDP so unresolved hostname
// candidates (including `.local` mDNS names and domain names) are dropped
// before WebRTC parses the session description.
inline std::string sanitizeRemoteSdpCandidates(std::string const &sdp, bool allowSyntheticReflector) {
    std::string result;
    result.reserve(sdp.size());

    size_t pos = 0;
    while (pos < sdp.size()) {
        size_t lineEnd = sdp.find('\n', pos);
        size_t nextPos = (lineEnd == std::string::npos) ? sdp.size() : (lineEnd + 1);
        std::string rawLine = sdp.substr(pos, nextPos - pos);
        pos = nextPos;

        std::string line = rawLine;
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }

        const std::string prefix = "a=candidate:";
        if (line.size() >= prefix.size() && line.compare(0, prefix.size(), prefix) == 0) {
            std::istringstream iss(line.substr(prefix.size()));
            std::string foundation, component, protocol, priority, address;
            if (!(iss >> foundation >> component >> protocol >> priority >> address)
                || !isAllowedRemoteCandidateHost(address, allowSyntheticReflector)) {
                continue;
            }
        }

        result.append(rawLine);
    }

    return result;
}

// Builds the normalized hostname allowlist for FailClosedAsyncDnsResolverFactory.
// Returns an empty set whenever a proxy is active or hostname ICE servers are disabled.
inline std::set<std::string> buildAllowedIceServerHostnames(
    std::vector<RtcServer> const &rtcServers,
    bool hasProxy,
    bool allowHostnameIceServers
) {
    std::set<std::string> allowed;
    if (hasProxy || !allowHostnameIceServers) {
        return allowed;
    }
    for (const auto &server : rtcServers) {
        if (server.host.empty()) {
            continue;
        }
        const bool isReflector = server.isTurn && server.login == "reflector";
        if (isReflector) {
            continue;
        }
        if (isNumericIpLiteral(server.host)) {
            continue;
        }
        if (isLocalOrReflectorHostname(server.host)) {
            continue;
        }
        const std::string normalized = normalizeDnsHostname(server.host);
        if (!normalized.empty()) {
            allowed.insert(normalized);
        }
    }
    return allowed;
}

// Host-side relay clamping for CallCoreHost: never allow "all" (P2P) when
// _enableP2P is false or a proxy is active.
inline std::string resolveCallCoreIceTransportsType(
    bool enableP2P,
    bool hasProxy,
    std::string const &requested
) {
    if (!enableP2P || hasProxy) {
        return "relay";
    }
    return (requested == "all") ? "all" : "relay";
}

struct IceServerUriParts {
    bool isTurn = false;
    std::string host;
    uint16_t port = 0;
    bool hasExplicitPort = false;
};

inline bool parseIceServerUri(std::string const &uri, IceServerUriParts &out) {
    const std::string trimmed = trimAsciiWhitespace(uri);
    const size_t colon = trimmed.find(':');
    if (colon == std::string::npos || colon == 0) {
        return false;
    }
    const std::string scheme = toLowerAscii(trimmed.substr(0, colon));
    uint16_t defaultPort = 3478;
    if (scheme == "turn") {
        out.isTurn = true;
        defaultPort = 3478;
    } else if (scheme == "turns") {
        out.isTurn = true;
        defaultPort = 5349;
    } else if (scheme == "stun") {
        out.isTurn = false;
        defaultPort = 3478;
    } else if (scheme == "stuns") {
        out.isTurn = false;
        defaultPort = 5349;
    } else {
        return false;
    }

    std::string rest = trimmed.substr(colon + 1);
    const size_t query = rest.find('?');
    if (query != std::string::npos) {
        rest = rest.substr(0, query);
    }
    if (rest.empty()) {
        return false;
    }

    std::string hostPart;
    std::string portPart;
    if (rest.front() == '[') {
        const size_t closeBracket = rest.find(']');
        if (closeBracket == std::string::npos || closeBracket == 1) {
            return false;
        }
        hostPart = rest.substr(1, closeBracket - 1);
        if (closeBracket + 1 < rest.size()) {
            if (rest[closeBracket + 1] != ':') {
                return false;
            }
            portPart = rest.substr(closeBracket + 2);
            if (portPart.empty()) {
                return false;
            }
        }
    } else {
        const size_t portColon = rest.rfind(':');
        const size_t firstColon = rest.find(':');
        if (portColon != std::string::npos && portColon == firstColon) {
            hostPart = rest.substr(0, portColon);
            portPart = rest.substr(portColon + 1);
            if (portPart.empty()) {
                return false;
            }
        } else if (firstColon != std::string::npos) {
            // Unbracketed IPv6 literal without port.
            hostPart = rest;
        } else {
            hostPart = rest;
        }
    }

    if (hostPart.empty()) {
        return false;
    }

    if (!portPart.empty()) {
        uint32_t parsedPort = 0;
        for (char c : portPart) {
            if (c < '0' || c > '9') {
                return false;
            }
            parsedPort = parsedPort * 10 + static_cast<uint32_t>(c - '0');
            if (parsedPort > 65535) {
                return false;
            }
        }
        if (parsedPort == 0) {
            return false;
        }
        out.port = static_cast<uint16_t>(parsedPort);
        out.hasExplicitPort = true;
    } else {
        out.port = defaultPort;
        out.hasExplicitPort = false;
    }

    out.host = normalizeDnsHostname(hostPart);
    return !out.host.empty();
}

// Validates a guest-supplied ICE server URI in CallCoreHost against the host's
// configured _rtcServers and hostname resolution policy.
inline bool isAllowedCallCoreIceServerUri(
    std::string const &uri,
    std::vector<RtcServer> const &rtcServers,
    bool hasProxy,
    bool allowHostnameIceServers
) {
    IceServerUriParts parts;
    if (!parseIceServerUri(uri, parts)) {
        return false;
    }

    const bool isIp = isNumericIpLiteral(parts.host);
    if (!isIp) {
        if (hasProxy || !allowHostnameIceServers || isLocalOrReflectorHostname(parts.host)) {
            return false;
        }
    }

    for (const auto &server : rtcServers) {
        if (server.isTcp) {
            continue;
        }
        if (server.isTurn != parts.isTurn) {
            continue;
        }
        if (!isIp && server.isTurn && server.login == "reflector") {
            continue;
        }
        if (server.port != parts.port) {
            continue;
        }
        if (normalizeDnsHostname(server.host) == parts.host) {
            return true;
        }
    }

    return false;
}

} // namespace tgcalls

#endif
