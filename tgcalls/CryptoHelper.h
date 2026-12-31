#ifndef TGCALLS_CRYPTO_HELPER_H
#define TGCALLS_CRYPTO_HELPER_H

extern "C" {
#include <cstdint>
#include <openssl/sha.h>
#include <openssl/aes.h>
#ifndef OPENSSL_IS_BORINGSSL
#include <openssl/modes.h>
#endif
#include <openssl/rand.h>
#include <openssl/crypto.h>
} // extern "C"

#include <array>
#include <cstddef>
#include <string>
#include <type_traits>
#include <utility>

namespace tgcalls {

inline void SecureCleanse(void *ptr, size_t size) {
	if (ptr && size > 0) {
		OPENSSL_cleanse(ptr, size);
	}
}

template <typename T, size_t N>
inline void SecureCleanse(std::array<T, N> &arr) {
	static_assert(
		std::is_trivially_copyable<T>::value,
		"SecureCleanse requires trivially copyable elements.");
	SecureCleanse(arr.data(), arr.size() * sizeof(T));
}

template <typename T, size_t N>
inline void SecureCleanse(T (&arr)[N]) {
	static_assert(
		std::is_trivially_copyable<T>::value,
		"SecureCleanse requires trivially copyable elements.");
	SecureCleanse(arr, sizeof(arr));
}

inline void SecureCleanse(std::string &str) {
	if (!str.empty()) {
		SecureCleanse(&str[0], str.size());
	}
}

class ScopeCleanse {
public:
	ScopeCleanse(void *ptr, size_t size) :
		_ptr(ptr),
		_size(size) {
	}

	template <typename T, size_t N>
	explicit ScopeCleanse(std::array<T, N> &arr) :
		_ptr(arr.data()),
		_size(arr.size() * sizeof(T)) {
		static_assert(
			std::is_trivially_copyable<T>::value,
			"ScopeCleanse requires trivially copyable elements.");
	}

	~ScopeCleanse() {
		SecureCleanse(_ptr, _size);
	}

	ScopeCleanse(const ScopeCleanse &) = delete;
	ScopeCleanse &operator=(const ScopeCleanse &) = delete;
	ScopeCleanse(ScopeCleanse &&) = delete;
	ScopeCleanse &operator=(ScopeCleanse &&) = delete;

private:
	void *_ptr = nullptr;
	size_t _size = 0;
};

struct MemorySpan {
	MemorySpan(const void *data, size_t size) :
		data(data),
		size(size) {
	}

	const void *data = nullptr;
	size_t size = 0;
};

struct AesKeyIv {
	std::array<uint8_t, 32> key{};
	std::array<uint8_t, 16> iv{};

	AesKeyIv() = default;
	AesKeyIv(const AesKeyIv &) = default;
	AesKeyIv &operator=(const AesKeyIv &) = default;
	AesKeyIv(AesKeyIv &&other) noexcept :
		key(other.key),
		iv(other.iv) {
		SecureCleanse(other.key);
		SecureCleanse(other.iv);
	}
	AesKeyIv &operator=(AesKeyIv &&other) noexcept {
		if (this != &other) {
			key = other.key;
			iv = other.iv;
			SecureCleanse(other.key);
			SecureCleanse(other.iv);
		}
		return *this;
	}
	~AesKeyIv() {
		SecureCleanse(key);
		SecureCleanse(iv);
	}
};

constexpr auto kSha256Size = size_t(SHA256_DIGEST_LENGTH);

template <typename ...Parts>
void SHA256Update(SHA256_CTX*, Parts &&...parts);

inline void SHA256Update(SHA256_CTX*) {
}

template <typename First, typename ...Others>
inline void SHA256Update(SHA256_CTX *context, First &&span, Others &&...others) {
	static_assert(
		std::is_same<std::decay_t<First>, MemorySpan>::value,
		"Pass some MemorySpan-s here.");

	SHA256_Update(context, span.data, span.size);
	SHA256Update(context, std::forward<Others>(others)...);
}

template <typename ...Parts>
inline std::array<uint8_t, kSha256Size> ConcatSHA256(Parts &&... parts) {
	static_assert(sizeof...(parts) > 0, "empty list");

	auto result = std::array<uint8_t, kSha256Size>();
	auto context = SHA256_CTX();
	ScopeCleanse contextGuard(&context, sizeof(context));
	SHA256_Init(&context);
	SHA256Update(&context, std::forward<Parts>(parts)...);
	SHA256_Final(result.data(), &context);
	return result;
}

AesKeyIv PrepareAesKeyIv(const uint8_t *key, const uint8_t *msgKey, int x);
void AesProcessCtr(MemorySpan from, void *to, AesKeyIv &&aesKeyIv);

} // namespace tgcalls

#endif
