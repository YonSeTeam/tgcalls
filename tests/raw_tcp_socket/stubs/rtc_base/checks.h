#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_CHECKS_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_CHECKS_H_

#include <cassert>

#define RTC_DCHECK(condition) assert(condition)
#define RTC_DCHECK_LE(a, b) assert((a) <= (b))

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_CHECKS_H_
