// Standalone host C++ regression tests for rtc::RawTcpSocket::ProcessInput.
//
// Build and run with ASan/UBSan:
//   g++ -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined
//       -fno-omit-frame-pointer -DWEBRTC_POSIX
//       -Itests/raw_tcp_socket/stubs -Itgcalls/v2
//       tests/raw_tcp_socket/RawTcpSocketTest.cpp tgcalls/v2/RawTcpSocket.cpp
//       -o /tmp/raw_tcp_socket_test && /tmp/raw_tcp_socket_test

#include <errno.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "RawTcpSocket.h"
#include "rtc_base/logging.h"

namespace {

constexpr size_t kMaxPacketSize = 64 * 1024;
constexpr size_t kHeaderSize = 4;

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
  do {                                                                    \
    if (!(cond)) {                                                        \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
      ++g_failures;                                                       \
    }                                                                     \
  } while (0)

#define CHECK_EQ(actual, expected)                                        \
  do {                                                                    \
    const auto actual_val = (actual);                                     \
    const auto expected_val = (expected);                                 \
    if (actual_val != expected_val) {                                     \
      std::printf("FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #actual,  \
                  #expected);                                             \
      ++g_failures;                                                       \
    }                                                                     \
  } while (0)

void AppendLE32(std::vector<uint8_t>* out, uint32_t value) {
  out->push_back(static_cast<uint8_t>(value & 0xFFu));
  out->push_back(static_cast<uint8_t>((value >> 8) & 0xFFu));
  out->push_back(static_cast<uint8_t>((value >> 16) & 0xFFu));
  out->push_back(static_cast<uint8_t>((value >> 24) & 0xFFu));
}

void AppendFrame(std::vector<uint8_t>* out, const std::vector<uint8_t>& payload) {
  AppendLE32(out, static_cast<uint32_t>(payload.size()));
  out->insert(out->end(), payload.begin(), payload.end());
}

struct TestHarness {
  rtc::Socket underlying_socket;
  rtc::RawTcpSocket socket;
  std::vector<std::vector<uint8_t>> received_packets;
  int close_events = 0;
  int last_close_error = 0;
  bool in_process_input = false;
  bool close_reentered_process_input = false;

  TestHarness() : socket(&underlying_socket) {
    rtc::TestCapturedWarnings().clear();
    socket.RegisterReceivedPacketCallback(
        [this](rtc::AsyncPacketSocket* sock,
               const rtc::ReceivedPacket& packet) {
          CHECK_EQ(sock, static_cast<rtc::AsyncPacketSocket*>(&socket));
          const auto payload = packet.payload();
          received_packets.emplace_back(payload.data(),
                                        payload.data() + payload.size());
        });
    socket.SubscribeCloseEvent(
        this, [this](rtc::AsyncPacketSocket* sock, int error) {
          CHECK_EQ(sock, static_cast<rtc::AsyncPacketSocket*>(&socket));
          ++close_events;
          last_close_error = error;
          if (!in_process_input) {
            close_reentered_process_input = true;
          }
        });
  }

  size_t Feed(const std::vector<uint8_t>& data) {
    in_process_input = true;
    const size_t processed =
        socket.ProcessInput(rtc::ArrayView<const uint8_t>(data));
    in_process_input = false;
    return processed;
  }
};

void TestValidSingleAndMultiplePackets() {
  TestHarness h;
  std::vector<uint8_t> first = {0x10, 0x20, 0x30};
  std::vector<uint8_t> second = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

  std::vector<uint8_t> stream;
  AppendFrame(&stream, first);
  AppendFrame(&stream, second);

  const size_t processed = h.Feed(stream);
  CHECK_EQ(processed, stream.size());
  CHECK_EQ(h.received_packets.size(), size_t{2});
  CHECK_TRUE(h.received_packets[0] == first);
  CHECK_TRUE(h.received_packets[1] == second);
  CHECK_TRUE(!h.socket.IsClosed());
  CHECK_EQ(h.socket.GetError(), 0);
  CHECK_EQ(h.close_events, 0);
}

void TestZeroLengthPacket() {
  TestHarness h;
  std::vector<uint8_t> empty_payload;
  std::vector<uint8_t> next_payload = {0x42, 0x43};

  std::vector<uint8_t> stream;
  AppendFrame(&stream, empty_payload);
  AppendFrame(&stream, next_payload);

  const size_t processed = h.Feed(stream);
  CHECK_EQ(processed, stream.size());
  CHECK_EQ(h.received_packets.size(), size_t{2});
  CHECK_TRUE(h.received_packets[0].empty());
  CHECK_TRUE(h.received_packets[1] == next_payload);
  CHECK_TRUE(!h.socket.IsClosed());
  CHECK_EQ(h.socket.GetError(), 0);
}

void TestPartialReadsAndIncrementalBufferCompaction() {
  TestHarness h;
  std::vector<uint8_t> p1 = {1, 2, 3, 4};
  std::vector<uint8_t> p2 = {5, 6, 7, 8, 9, 10};

  std::vector<uint8_t> full_stream;
  AppendFrame(&full_stream, p1);
  AppendFrame(&full_stream, p2);

  // Feed 0, 1, 2, 3 bytes (incomplete header).
  for (size_t prefix = 0; prefix < kHeaderSize; ++prefix) {
    std::vector<uint8_t> partial(full_stream.begin(),
                                 full_stream.begin() + prefix);
    CHECK_EQ(h.Feed(partial), size_t{0});
    CHECK_TRUE(h.received_packets.empty());
    CHECK_TRUE(!h.socket.IsClosed());
  }

  // Feed complete first packet + partial second packet (header + 2 bytes).
  const size_t split = (kHeaderSize + p1.size()) + kHeaderSize + 2;
  std::vector<uint8_t> inbuf(full_stream.begin(), full_stream.begin() + split);
  size_t processed = h.Feed(inbuf);
  CHECK_EQ(processed, kHeaderSize + p1.size());
  CHECK_EQ(h.received_packets.size(), size_t{1});
  CHECK_TRUE(h.received_packets[0] == p1);
  CHECK_TRUE(!h.socket.IsClosed());

  // Simulate AsyncTCPSocketBase::OnReadEvent compaction and second Recv().
  const size_t remainder = inbuf.size() - processed;
  std::memmove(inbuf.data(), inbuf.data() + processed, remainder);
  inbuf.resize(remainder);
  inbuf.insert(inbuf.end(), full_stream.begin() + split, full_stream.end());

  processed = h.Feed(inbuf);
  CHECK_EQ(processed, inbuf.size());
  CHECK_EQ(h.received_packets.size(), size_t{2});
  CHECK_TRUE(h.received_packets[1] == p2);
  CHECK_TRUE(!h.socket.IsClosed());
}

void TestMaxPacketSizeAccepted() {
  TestHarness h;
  std::vector<uint8_t> payload(kMaxPacketSize);
  for (size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<uint8_t>(i & 0xFFu);
  }

  std::vector<uint8_t> stream;
  AppendFrame(&stream, payload);

  // One byte short should wait for more data without closing.
  std::vector<uint8_t> short_stream(stream.begin(), stream.end() - 1);
  CHECK_EQ(h.Feed(short_stream), size_t{0});
  CHECK_TRUE(h.received_packets.empty());
  CHECK_TRUE(!h.socket.IsClosed());

  // Exact kMaxPacketSize should succeed.
  CHECK_EQ(h.Feed(stream), stream.size());
  CHECK_EQ(h.received_packets.size(), size_t{1});
  CHECK_TRUE(h.received_packets[0] == payload);
  CHECK_TRUE(!h.socket.IsClosed());
  CHECK_EQ(h.socket.GetError(), 0);
}

void TestOversizedPacketRejected(uint32_t bad_len, size_t trailing_bytes) {
  TestHarness h;
  std::vector<uint8_t> stream;
  AppendLE32(&stream, bad_len);
  stream.insert(stream.end(), trailing_bytes, 0x5Au);

  const size_t processed = h.Feed(stream);
  CHECK_EQ(processed, stream.size());
  CHECK_TRUE(processed <= stream.size());
  CHECK_TRUE(h.received_packets.empty());
  CHECK_TRUE(h.socket.IsClosed());
  CHECK_EQ(h.socket.close_count(), 1);
  CHECK_EQ(h.socket.GetError(), EMSGSIZE);
  CHECK_EQ(h.close_events, 1);
  CHECK_EQ(h.last_close_error, EMSGSIZE);
  CHECK_TRUE(!h.close_reentered_process_input);
  CHECK_TRUE(!rtc::TestCapturedWarnings().empty());
}

void TestMaxPacketSizePlusOneAndWraparoundLengths() {
  const uint32_t bad_lengths[] = {
      static_cast<uint32_t>(kMaxPacketSize + 1),
      0x7FFFFFFFu,
      0x80000000u,
      0xFFFFFFFCu,
      0xFFFFFFFDu,
      0xFFFFFFFEu,
      0xFFFFFFFFu,
  };
  const size_t trailing_sizes[] = {0, 1, 4, 16};

  for (uint32_t bad_len : bad_lengths) {
    for (size_t trailing : trailing_sizes) {
      TestOversizedPacketRejected(bad_len, trailing);
    }
  }
}

void TestValidPacketFollowedByMalformedPacket() {
  const uint32_t bad_lengths[] = {
      static_cast<uint32_t>(kMaxPacketSize + 1),
      0xFFFFFFFCu,
      0xFFFFFFFFu,
  };

  for (uint32_t bad_len : bad_lengths) {
    TestHarness h;
    std::vector<uint8_t> valid_payload = {0xDE, 0xAD, 0xBE, 0xEF};
    std::vector<uint8_t> trailing_valid = {0x11, 0x22};

    std::vector<uint8_t> stream;
    AppendFrame(&stream, valid_payload);
    AppendLE32(&stream, bad_len);
    AppendFrame(&stream, trailing_valid);

    const size_t processed = h.Feed(stream);
    CHECK_EQ(processed, stream.size());
    CHECK_EQ(h.received_packets.size(), size_t{1});
    CHECK_TRUE(h.received_packets[0] == valid_payload);
    CHECK_TRUE(h.socket.IsClosed());
    CHECK_EQ(h.socket.close_count(), 1);
    CHECK_EQ(h.socket.GetError(), EMSGSIZE);
    CHECK_EQ(h.close_events, 1);
    CHECK_EQ(h.last_close_error, EMSGSIZE);
    CHECK_TRUE(!rtc::TestCapturedWarnings().empty());
  }
}

}  // namespace

int main() {
  TestValidSingleAndMultiplePackets();
  TestZeroLengthPacket();
  TestPartialReadsAndIncrementalBufferCompaction();
  TestMaxPacketSizeAccepted();
  TestMaxPacketSizePlusOneAndWraparoundLengths();
  TestValidPacketFollowedByMalformedPacket();

  if (g_failures != 0) {
    std::printf("FAILED: %d assertion(s) failed.\n", g_failures);
    return 1;
  }
  std::printf("PASS: all RawTcpSocket framing tests passed.\n");
  return 0;
}
