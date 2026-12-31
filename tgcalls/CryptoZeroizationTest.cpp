#include "CryptoHelper.h"
#include "Instance.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <type_traits>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
	do {                                                                  \
		if (!(cond)) {                                                    \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
			++g_failures;                                                 \
		}                                                                 \
	} while (0)

bool IsAllZero(const void *ptr, size_t size) {
	const auto *bytes = static_cast<const volatile uint8_t *>(ptr);
	for (size_t i = 0; i < size; ++i) {
		if (bytes[i] != 0) {
			return false;
		}
	}
	return true;
}

bool ContainsSequence(const void *haystack, size_t haystackSize, const void *needle, size_t needleSize) {
	if (needleSize == 0 || needleSize > haystackSize) {
		return false;
	}
	const auto *h = static_cast<const volatile uint8_t *>(haystack);
	const auto *n = static_cast<const uint8_t *>(needle);
	for (size_t i = 0; i + needleSize <= haystackSize; ++i) {
		bool match = true;
		for (size_t j = 0; j < needleSize; ++j) {
			if (h[i + j] != n[j]) {
				match = false;
				break;
			}
		}
		if (match) {
			return true;
		}
	}
	return false;
}

void TestSecureCleanse() {
	uint8_t raw[32];
	std::memset(raw, 0xA5, sizeof(raw));
	CHECK_TRUE(!IsAllZero(raw, sizeof(raw)));
	tgcalls::SecureCleanse(raw, sizeof(raw));
	CHECK_TRUE(IsAllZero(raw, sizeof(raw)));

	std::array<uint8_t, 24> arr{};
	arr.fill(0x5C);
	tgcalls::SecureCleanse(arr);
	CHECK_TRUE(IsAllZero(arr.data(), arr.size()));

	uint8_t cArr[16];
	std::memset(cArr, 0x3F, sizeof(cArr));
	tgcalls::SecureCleanse(cArr);
	CHECK_TRUE(IsAllZero(cArr, sizeof(cArr)));

	std::string secret = "top_secret_token_value";
	tgcalls::SecureCleanse(secret);
	CHECK_TRUE(IsAllZero(secret.data(), secret.size()));

	// Null pointer and zero-size calls must be safe no-ops.
	tgcalls::SecureCleanse(nullptr, 16);
	tgcalls::SecureCleanse(raw, 0);
	std::string empty;
	tgcalls::SecureCleanse(empty);
}

bool RunGuardedErrorPath(uint8_t *buf, size_t size, bool failEarly) {
	std::memset(buf, 0xDE, size);
	tgcalls::ScopeCleanse guard(buf, size);
	if (failEarly) {
		return false;
	}
	return true;
}

void TestScopeCleanse() {
	uint8_t buf[64];
	CHECK_TRUE(RunGuardedErrorPath(buf, sizeof(buf), false));
	CHECK_TRUE(IsAllZero(buf, sizeof(buf)));

	CHECK_TRUE(!RunGuardedErrorPath(buf, sizeof(buf), true));
	CHECK_TRUE(IsAllZero(buf, sizeof(buf)));

	std::array<uint8_t, 32> digest{};
	digest.fill(0x77);
	{
		tgcalls::ScopeCleanse guard(digest);
		CHECK_TRUE(!IsAllZero(digest.data(), digest.size()));
	}
	CHECK_TRUE(IsAllZero(digest.data(), digest.size()));

	{
		tgcalls::ScopeCleanse nullGuard(nullptr, 32);
		tgcalls::ScopeCleanse zeroGuard(buf, 0);
	}
}

void TestAesKeyIvZeroization() {
	alignas(tgcalls::AesKeyIv) unsigned char storage[sizeof(tgcalls::AesKeyIv)];
	std::memset(storage, 0xCC, sizeof(storage));

	auto *keyIv = new (storage) tgcalls::AesKeyIv();
	keyIv->key.fill(0x11);
	keyIv->iv.fill(0x22);
	CHECK_TRUE(!IsAllZero(keyIv->key.data(), keyIv->key.size()));
	CHECK_TRUE(!IsAllZero(keyIv->iv.data(), keyIv->iv.size()));

	// Move constructor must zeroize moved-from key/iv.
	tgcalls::AesKeyIv moved(std::move(*keyIv));
	CHECK_TRUE(IsAllZero(keyIv->key.data(), keyIv->key.size()));
	CHECK_TRUE(IsAllZero(keyIv->iv.data(), keyIv->iv.size()));
	CHECK_TRUE(moved.key[0] == 0x11 && moved.iv[0] == 0x22);

	// Restore non-zero bytes and verify destructor cleanses underlying storage.
	keyIv->key.fill(0x33);
	keyIv->iv.fill(0x44);
	keyIv->~AesKeyIv();
	CHECK_TRUE(IsAllZero(storage, sizeof(storage)));
}

void TestCryptoHelperFunctions() {
	std::array<uint8_t, 256> key{};
	for (size_t i = 0; i < key.size(); ++i) {
		key[i] = static_cast<uint8_t>((i * 37 + 13) & 0xFF);
	}
	std::array<uint8_t, 16> msgKey{};
	for (size_t i = 0; i < msgKey.size(); ++i) {
		msgKey[i] = static_cast<uint8_t>(0xA0 + i);
	}

	// Verify ConcatSHA256 matches OpenSSL SHA256 directly.
	const auto digest = tgcalls::ConcatSHA256(
		tgcalls::MemorySpan{ msgKey.data(), msgKey.size() },
		tgcalls::MemorySpan{ key.data(), 36 });
	std::vector<uint8_t> combined;
	combined.insert(combined.end(), msgKey.begin(), msgKey.end());
	combined.insert(combined.end(), key.begin(), key.begin() + 36);
	std::array<uint8_t, SHA256_DIGEST_LENGTH> expected{};
	SHA256(combined.data(), combined.size(), expected.data());
	CHECK_TRUE(digest == expected);

	// Verify PrepareAesKeyIv + AesProcessCtr roundtrip and rvalue zeroization.
	const std::string plaintext = "end-to-end encrypted voice packet payload";
	std::vector<uint8_t> ciphertext(plaintext.size(), 0);
	std::vector<uint8_t> decrypted(plaintext.size(), 0);

	auto encKeyIv = tgcalls::PrepareAesKeyIv(key.data(), msgKey.data(), 0);
	CHECK_TRUE(!IsAllZero(encKeyIv.key.data(), encKeyIv.key.size()));
	CHECK_TRUE(!IsAllZero(encKeyIv.iv.data(), encKeyIv.iv.size()));

	tgcalls::AesProcessCtr(
		tgcalls::MemorySpan{ plaintext.data(), plaintext.size() },
		ciphertext.data(),
		std::move(encKeyIv));

	// AesProcessCtr must have zeroized encKeyIv before returning.
	CHECK_TRUE(IsAllZero(encKeyIv.key.data(), encKeyIv.key.size()));
	CHECK_TRUE(IsAllZero(encKeyIv.iv.data(), encKeyIv.iv.size()));
	CHECK_TRUE(std::memcmp(ciphertext.data(), plaintext.data(), plaintext.size()) != 0);

	auto decKeyIv = tgcalls::PrepareAesKeyIv(key.data(), msgKey.data(), 0);
	tgcalls::AesProcessCtr(
		tgcalls::MemorySpan{ ciphertext.data(), ciphertext.size() },
		decrypted.data(),
		std::move(decKeyIv));
	CHECK_TRUE(IsAllZero(decKeyIv.key.data(), decKeyIv.key.size()));
	CHECK_TRUE(IsAllZero(decKeyIv.iv.data(), decKeyIv.iv.size()));
	CHECK_TRUE(std::memcmp(decrypted.data(), plaintext.data(), plaintext.size()) == 0);
}

void TestEncryptionKey() {
	// Null input must be handled safely.
	tgcalls::EncryptionKey nullKey(nullptr, true);
	CHECK_TRUE(nullKey.value == nullptr);
	CHECK_TRUE(nullKey.isOutgoing == true);

	// Plain make_shared input must be wrapped into a new buffer with a zeroing deleter.
	auto plainBuf = std::make_shared<std::array<uint8_t, tgcalls::EncryptionKey::kSize>>();
	for (size_t i = 0; i < plainBuf->size(); ++i) {
		(*plainBuf)[i] = static_cast<uint8_t>(i ^ 0x5A);
	}
	std::weak_ptr<const std::array<uint8_t, tgcalls::EncryptionKey::kSize>> wrappedWeak;
	{
		tgcalls::EncryptionKey key1(plainBuf, true);
		CHECK_TRUE(key1.value != nullptr);
		CHECK_TRUE(key1.value.get() != plainBuf.get());
		CHECK_TRUE(*key1.value == *plainBuf);

		// Copying EncryptionKey must share the same zeroing-deleter buffer.
		tgcalls::EncryptionKey key2 = key1;
		CHECK_TRUE(key2.value.get() == key1.value.get());
		wrappedWeak = key1.value;
	}
	CHECK_TRUE(wrappedWeak.expired());

	// Static factory CreateBuffer() must allow zero-copy adoption.
	std::weak_ptr<const std::array<uint8_t, tgcalls::EncryptionKey::kSize>> factoryWeak;
	{
		auto buf = tgcalls::EncryptionKey::CreateBuffer();
		CHECK_TRUE(buf != nullptr);
		CHECK_TRUE(IsAllZero(buf->data(), buf->size()));
		buf->fill(0x9E);
		const auto *rawPtr = buf.get();

		tgcalls::EncryptionKey key(buf, false);
		CHECK_TRUE(key.value.get() == rawPtr);
		CHECK_TRUE(key.isOutgoing == false);
		CHECK_TRUE((*key.value)[0] == 0x9E);
		factoryWeak = key.value;
		buf.reset();
		CHECK_TRUE(!factoryWeak.expired());
	}
	CHECK_TRUE(factoryWeak.expired());
}

void TestCredentialStructAggregatesAndDestructors() {
	static_assert(std::is_aggregate<tgcalls::Proxy>::value, "Proxy must remain an aggregate");
	static_assert(std::is_aggregate<tgcalls::RtcServer>::value, "RtcServer must remain an aggregate");
	static_assert(std::is_aggregate<tgcalls::Endpoint>::value, "Endpoint must remain an aggregate");

#if __cplusplus >= 202002L
	{
		tgcalls::Proxy proxy{
			.host = "127.0.0.1",
			.port = 1080,
			.login = "user",
			.password = "pw123",
		};
		CHECK_TRUE(proxy.port == 1080 && proxy.password == "pw123");

		tgcalls::RtcServer server{
			.id = 7,
			.host = "turn.example",
			.port = 3478,
			.login = "turnuser",
			.password = "turnpw",
			.isTurn = true,
			.isTcp = false,
		};
		CHECK_TRUE(server.id == 7 && server.isTurn && server.password == "turnpw");

		tgcalls::Endpoint endpoint{
			.endpointId = 42,
			.host = { "192.0.2.1", "" },
			.port = 596,
			.type = tgcalls::EndpointType::UdpRelay,
			.peerTag = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
		};
		CHECK_TRUE(endpoint.endpointId == 42 && endpoint.peerTag[15] == 16);
	}
#endif

	// Verify Proxy::~Proxy() cleanses password bytes (using short SSO string for ASan-safe raw inspection).
	{
		alignas(tgcalls::Proxy) unsigned char storage[sizeof(tgcalls::Proxy)];
		std::memset(storage, 0, sizeof(storage));
		const char secret[] = "s3cr3tPw";
		auto *proxy = new (storage) tgcalls::Proxy();
		proxy->host = "proxy.example";
		proxy->port = 1080;
		proxy->login = "alice";
		proxy->password = secret;
		CHECK_TRUE(ContainsSequence(storage, sizeof(storage), secret, sizeof(secret) - 1));
		proxy->~Proxy();
		CHECK_TRUE(!ContainsSequence(storage, sizeof(storage), secret, sizeof(secret) - 1));
	}

	// Verify RtcServer::~RtcServer() cleanses password bytes.
	{
		alignas(tgcalls::RtcServer) unsigned char storage[sizeof(tgcalls::RtcServer)];
		std::memset(storage, 0, sizeof(storage));
		const char secret[] = "tUrnP4ss";
		auto *server = new (storage) tgcalls::RtcServer();
		server->host = "turn.example";
		server->port = 3478;
		server->login = "bob";
		server->password = secret;
		server->isTurn = true;
		CHECK_TRUE(ContainsSequence(storage, sizeof(storage), secret, sizeof(secret) - 1));
		server->~RtcServer();
		CHECK_TRUE(!ContainsSequence(storage, sizeof(storage), secret, sizeof(secret) - 1));
	}

	// Verify Endpoint::~Endpoint() cleanses all 16 bytes of peerTag.
	{
		alignas(tgcalls::Endpoint) unsigned char storage[sizeof(tgcalls::Endpoint)];
		std::memset(storage, 0, sizeof(storage));
		const unsigned char tag[16] = {
			0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
			0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
		};
		auto *endpoint = new (storage) tgcalls::Endpoint();
		endpoint->endpointId = 99;
		std::memcpy(endpoint->peerTag, tag, sizeof(tag));
		CHECK_TRUE(ContainsSequence(storage, sizeof(storage), tag, sizeof(tag)));
		endpoint->~Endpoint();
		CHECK_TRUE(!ContainsSequence(storage, sizeof(storage), tag, sizeof(tag)));
	}
}

} // namespace

int main() {
	TestSecureCleanse();
	TestScopeCleanse();
	TestAesKeyIvZeroization();
	TestCryptoHelperFunctions();
	TestEncryptionKey();
	TestCredentialStructAggregatesAndDestructors();

	if (g_failures > 0) {
		std::printf("CryptoZeroizationTest: %d failure(s)\n", g_failures);
		return 1;
	}
	std::printf("CryptoZeroizationTest: ALL PASSED\n");
	return 0;
}
