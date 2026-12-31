#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_TIME_UTILS_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_TIME_UTILS_H_

#include <cstdint>

namespace rtc {

inline int64_t TimeMillis() { return 1000; }
inline int64_t TimeMicros() { return 1000000; }

}  // namespace rtc

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_TIME_UTILS_H_
