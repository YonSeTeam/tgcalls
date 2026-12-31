#ifndef TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_ASYNC_TCP_SOCKET_H_
#define TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_ASYNC_TCP_SOCKET_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

#include "api/array_view.h"
#include "rtc_base/async_packet_socket.h"
#include "rtc_base/socket.h"
#include "rtc_base/socket_address.h"

namespace rtc {

class AsyncTCPSocketBase : public AsyncPacketSocket {
 public:
  static Socket* ConnectSocket(Socket* socket,
                               const SocketAddress& /*bind_address*/,
                               const SocketAddress& /*remote_address*/) {
    return socket;
  }

  AsyncTCPSocketBase(Socket* /*socket*/, size_t max_packet_size)
      : max_packet_size_(max_packet_size) {}
  ~AsyncTCPSocketBase() override = default;

  virtual size_t ProcessInput(ArrayView<const uint8_t> data) = 0;

  SocketAddress GetRemoteAddress() const { return remote_address_; }

  void SetError(int error) { error_ = error; }
  int GetError() const { return error_; }

  int Close() override {
    closed_ = true;
    ++close_count_;
    if (close_callback_) {
      close_callback_(this, error_);
    }
    return 0;
  }

  bool IsClosed() const { return closed_; }
  int close_count() const { return close_count_; }
  size_t max_packet_size() const { return max_packet_size_; }

  void RegisterReceivedPacketCallback(
      std::function<void(AsyncPacketSocket*, const ReceivedPacket&)> callback) {
    received_packet_callback_ = std::move(callback);
  }

  void SubscribeCloseEvent(
      const void* /*tag*/,
      std::function<void(AsyncPacketSocket*, int)> callback) {
    close_callback_ = std::move(callback);
  }

 protected:
  void NotifyPacketReceived(const ReceivedPacket& packet) {
    if (received_packet_callback_) {
      received_packet_callback_(this, packet);
    }
  }

  bool IsOutBufferEmpty() const { return outbuf_.empty(); }

  void AppendToOutBuffer(const void* data, size_t len) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    outbuf_.insert(outbuf_.end(), bytes, bytes + len);
  }

  int FlushOutBuffer() {
    const int written = static_cast<int>(outbuf_.size());
    outbuf_.clear();
    return written;
  }

  void ClearOutBuffer() { outbuf_.clear(); }

  struct SignalSentPacketStub {
    void operator()(AsyncPacketSocket*, const SentPacket&) const {}
  } SignalSentPacket;

 private:
  size_t max_packet_size_;
  SocketAddress remote_address_;
  int error_ = 0;
  bool closed_ = false;
  int close_count_ = 0;
  std::vector<uint8_t> outbuf_;
  std::function<void(AsyncPacketSocket*, const ReceivedPacket&)>
      received_packet_callback_;
  std::function<void(AsyncPacketSocket*, int)> close_callback_;
};

}  // namespace rtc

#endif  // TESTS_RAW_TCP_SOCKET_STUBS_RTC_BASE_ASYNC_TCP_SOCKET_H_
