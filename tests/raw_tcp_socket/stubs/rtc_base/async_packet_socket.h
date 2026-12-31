#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_ASYNC_PACKET_SOCKET_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_ASYNC_PACKET_SOCKET_H_

#include <cstddef>
#include <cstdint>

#include "api/array_view.h"
#include "rtc_base/network/sent_packet.h"
#include "rtc_base/socket_address.h"

namespace webrtc {

class Timestamp {
 public:
  static Timestamp Micros(int64_t value) { return Timestamp(value); }
  int64_t us() const { return value_; }

 private:
  explicit Timestamp(int64_t value) : value_(value) {}
  int64_t value_;
};

}  // namespace webrtc

namespace rtc {

struct PacketOptions {
  int64_t packet_id = -1;
  bool info_signaled_after_sent = false;
};

class ReceivedPacket {
 public:
  ReceivedPacket(ArrayView<const uint8_t> payload,
                 const SocketAddress& source_address,
                 webrtc::Timestamp arrival_time)
      : payload_(payload),
        source_address_(source_address),
        arrival_time_(arrival_time) {}

  ArrayView<const uint8_t> payload() const { return payload_; }
  const SocketAddress& source_address() const { return source_address_; }
  webrtc::Timestamp arrival_time() const { return arrival_time_; }

 private:
  ArrayView<const uint8_t> payload_;
  SocketAddress source_address_;
  webrtc::Timestamp arrival_time_;
};

class AsyncPacketSocket {
 public:
  virtual ~AsyncPacketSocket() = default;
  virtual int Send(const void* pv,
                   size_t cb,
                   const PacketOptions& options) = 0;
  virtual int Close() = 0;
};

inline void CopySocketInformationToPacketInfo(size_t /*packet_size_bytes*/,
                                              const AsyncPacketSocket& /*sock*/,
                                              bool /*is_connectionless*/,
                                              PacketInfo* /*info*/) {}

}  // namespace rtc

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_ASYNC_PACKET_SOCKET_H_
