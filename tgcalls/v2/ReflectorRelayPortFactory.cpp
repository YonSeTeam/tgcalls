#include "v2/ReflectorRelayPortFactory.h"

#include "p2p/base/turn_port.h"

#include "v2/ReflectorPort.h"

namespace tgcalls {

namespace {

// YonSeGram: no customizer for relays that are not Telegram's, so nothing adds
// the "Telegram " SOFTWARE attribute to their STUN messages.
void StripExternalTurnCustomizer(webrtc::CreateRelayPortArgs &args, const std::vector<RtcServer> &servers) {
    for (const auto &server : servers) {
        if (server.isExternal && args.server_address->address == webrtc::SocketAddress(server.host, server.port)) {
            args.turn_customizer = nullptr;
            break;
        }
    }
}

} // namespace

ReflectorRelayPortFactory::ReflectorRelayPortFactory(std::vector<RtcServer> servers, bool standaloneReflectorMode, uint32_t standaloneReflectorRoleId, webrtc::SocketFactory *underlyingSocketFactory, bool resolveRemoteCandidateIp) :
_servers(servers),
_standaloneReflectorMode(standaloneReflectorMode),
_standaloneReflectorRoleId(standaloneReflectorRoleId),
_underlyingSocketFactory(underlyingSocketFactory),
_resolveRemoteCandidateIp(resolveRemoteCandidateIp) {
}

ReflectorRelayPortFactory::~ReflectorRelayPortFactory() {
}

std::unique_ptr<webrtc::Port> ReflectorRelayPortFactory::Create(webrtc::CreateRelayPortArgs&& args, webrtc::AsyncPacketSocket* udp_socket) {
    if (args.config->credentials.username == "reflector") {
        uint8_t id = 0;
        for (const auto &server : _servers) {
            webrtc::SocketAddress serverAddress(server.host, server.port);
            if (args.server_address->address == serverAddress) {
                id = server.id;
                break;
            }
        }

        if (id == 0) {
            return nullptr;
        }
        // Read before `args` is moved into the port.
        const int relativePriority = args.relative_priority;

        auto port = ReflectorPort::Create(std::move(args), _underlyingSocketFactory, udp_socket, id, relativePriority, _standaloneReflectorMode, _standaloneReflectorRoleId, _resolveRemoteCandidateIp);
        if (!port) {
            return nullptr;
        }
        return port;
    } else {
        // TurnPort::Create takes the TLS policy and logging id from args.config itself.
        StripExternalTurnCustomizer(args, _servers);
        return webrtc::TurnPort::Create(std::move(args), udp_socket);
    }
}

std::unique_ptr<webrtc::Port> ReflectorRelayPortFactory::Create(webrtc::CreateRelayPortArgs&& args, int min_port, int max_port) {
    if (args.config->credentials.username == "reflector") {
        uint8_t id = 0;
        for (const auto &server : _servers) {
            webrtc::SocketAddress serverAddress(server.host, server.port);
            if (args.server_address->address == serverAddress) {
                id = server.id;
                break;
            }
        }

        if (id == 0) {
            return nullptr;
        }
        // Read before `args` is moved into the port.
        const int relativePriority = args.relative_priority;

        auto port = ReflectorPort::Create(std::move(args), _underlyingSocketFactory, min_port, max_port, id, relativePriority, _standaloneReflectorMode, _standaloneReflectorRoleId, _resolveRemoteCandidateIp);
        if (!port) {
            return nullptr;
        }
        return port;
    } else {
        StripExternalTurnCustomizer(args, _servers);
        return webrtc::TurnPort::Create(std::move(args), min_port, max_port);
    }
}

} // namespace tgcalls
