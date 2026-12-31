#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_LOGGING_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_LOGGING_H_

#include <sstream>
#include <string>
#include <vector>

namespace rtc {

enum LoggingSeverity {
  LS_VERBOSE,
  LS_INFO,
  LS_WARNING,
  LS_ERROR,
};

inline std::vector<std::string>& TestCapturedWarnings() {
  static std::vector<std::string> warnings;
  return warnings;
}

class TestLogStream {
 public:
  explicit TestLogStream(LoggingSeverity severity) : severity_(severity) {}
  ~TestLogStream() {
    if (severity_ == LS_WARNING) {
      TestCapturedWarnings().push_back(stream_.str());
    }
  }

  template <typename T>
  TestLogStream& operator<<(const T& value) {
    stream_ << value;
    return *this;
  }

 private:
  LoggingSeverity severity_;
  std::ostringstream stream_;
};

}  // namespace rtc

#define RTC_LOG(sev) ::rtc::TestLogStream(::rtc::sev)

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_LOGGING_H_
