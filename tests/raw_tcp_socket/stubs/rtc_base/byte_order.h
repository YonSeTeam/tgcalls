#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_BYTE_ORDER_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_BYTE_ORDER_H_

#include <cstdint>

namespace rtc {

inline uint32_t GetLE32(const void* memory) {
  const auto* bytes = static_cast<const uint8_t*>(memory);
  return static_cast<uint32_t>(bytes[0]) |
         (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) |
         (static_cast<uint32_t>(bytes[3]) << 24);
}

}  // namespace rtc

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_BYTE_ORDER_H_
