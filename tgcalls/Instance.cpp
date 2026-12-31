#include "Instance.h"

extern "C" {
#include <openssl/crypto.h>
} // extern "C"

#include <algorithm>
#include <stdarg.h>

namespace tgcalls {
namespace {

struct ZeroingKeyDeleter {
	void operator()(const std::array<uint8_t, EncryptionKey::kSize> *ptr) const noexcept {
		if (ptr) {
			OPENSSL_cleanse(const_cast<uint8_t *>(ptr->data()), ptr->size());
			delete ptr;
		}
	}
};

std::function<void(std::string const &)> globalLoggingFunction;

std::map<std::string, std::shared_ptr<Meta>> &MetaMap() {
	static auto result = std::map<std::string, std::shared_ptr<Meta>>();
	return result;
}

} // namespace

Proxy::~Proxy() {
	if (!password.empty()) {
		OPENSSL_cleanse(&password[0], password.size());
	}
}

RtcServer::~RtcServer() {
	if (!password.empty()) {
		OPENSSL_cleanse(&password[0], password.size());
	}
}

Endpoint::~Endpoint() {
	OPENSSL_cleanse(peerTag, sizeof(peerTag));
}

std::shared_ptr<std::array<uint8_t, EncryptionKey::kSize>> EncryptionKey::CreateBuffer() {
	return std::shared_ptr<std::array<uint8_t, kSize>>(
		new std::array<uint8_t, kSize>{},
		ZeroingKeyDeleter{});
}

EncryptionKey::EncryptionKey(
		std::shared_ptr<const std::array<uint8_t, kSize>> const value,
		bool isOutgoing)
	: isOutgoing(isOutgoing) {
	if (!value) {
		return;
	}
	if (std::get_deleter<ZeroingKeyDeleter>(value) != nullptr) {
		this->value = value;
	} else {
		auto *copy = new std::array<uint8_t, kSize>(*value);
		this->value = std::shared_ptr<const std::array<uint8_t, kSize>>(
			copy,
			ZeroingKeyDeleter{});
	}
}

std::vector<std::string> Meta::Versions() {
	auto &map = MetaMap();
	auto result = std::vector<std::string>();
	result.reserve(map.size());
	for (const auto &entry : map) {
		result.push_back(entry.first);
	}
	return result;
}

int Meta::MaxLayer() {
	auto result = 0;
	for (const auto &entry : MetaMap()) {
		result = std::max(result, entry.second->connectionMaxLayer());
	}
	return result;
}

std::unique_ptr<Instance> Meta::Create(
		const std::string &version,
		Descriptor &&descriptor) {
	const auto i = MetaMap().find(version);

	// Enforce correct protocol version.
	if (version == "2.7.7") {
		descriptor.config.protocolVersion = ProtocolVersion::V0;
	} else if (version == "5.0.0") {
		descriptor.config.protocolVersion = ProtocolVersion::V1;
	}

	return (i != MetaMap().end())
		? i->second->construct(std::move(descriptor))
		: nullptr;
}

void Meta::RegisterOne(std::shared_ptr<Meta> meta) {
	if (meta) {
		const auto versions = meta->versions();
        for (auto &it : versions) {
            MetaMap().emplace(it, meta);
        }
	}
}

void SetLoggingFunction(std::function<void(std::string const &)> loggingFunction) {
	globalLoggingFunction = loggingFunction;
}

} // namespace tgcalls
