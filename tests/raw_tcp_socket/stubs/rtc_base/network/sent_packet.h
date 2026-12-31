#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_NETWORK_SENT_PACKET_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_NETWORK_SENT_PACKET_H_

#include <cstdint>

namespace rtc {

struct PacketInfo {
  int placeholder = 0;
};

struct SentPacket {
  SentPacket(int64_t packet_id,
             int64_t send_time_ms,
             bool info_signaled_after_sent)
      : packet_id(packet_id),
        send_time_ms(send_time_ms),
        info_signaled_after_sent(info_signaled_after_sent) {}

  int64_t packet_id;
  int64_t send_time_ms;
  bool info_signaled_after_sent;
  PacketInfo info;
};

}  // namespace rtc

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_NETWORK_SENT_PACKET_H_
