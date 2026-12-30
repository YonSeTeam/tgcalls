#include "EncryptedConnection.h"

#include "rtc_base/byte_order.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK_TRUE(cond)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

tgcalls::EncryptionKey makeTestKey(bool isOutgoing) {
    auto bytes = std::make_shared<std::array<uint8_t, 256>>();
    for (size_t i = 0; i < bytes->size(); ++i) {
        (*bytes)[i] = static_cast<uint8_t>((i * 37 + 13) & 0xff);
    }
    return tgcalls::EncryptionKey(bytes, isOutgoing);
}

std::vector<uint8_t> makePattern(size_t size, uint8_t seed) {
    std::vector<uint8_t> data(size);
    for (size_t i = 0; i < size; ++i) {
        data[i] = static_cast<uint8_t>((seed + i * 17) & 0xff);
    }
    return data;
}

void writeU32BE(std::vector<uint8_t> &out, uint32_t value) {
    const uint32_t be = rtc::HostToNetwork32(value);
    const auto *p = reinterpret_cast<const uint8_t *>(&be);
    out.insert(out.end(), p, p + 4);
}

void appendCustomRawMessage(std::vector<uint8_t> &plaintext, uint32_t seq, const std::vector<uint8_t> &payload) {
    writeU32BE(plaintext, seq);
    plaintext.push_back(127); // kCustomId
    writeU32BE(plaintext, static_cast<uint32_t>(payload.size()));
    plaintext.insert(plaintext.end(), payload.begin(), payload.end());
}

void verifySendAndReceiveParity(
    const char *label,
    const std::vector<uint8_t> &payload,
    const std::vector<uint8_t> &prefix
) {
    const auto outgoingKey = makeTestKey(true);
    const auto incomingKey = makeTestKey(false);

    tgcalls::EncryptedConnection legacySender(
        tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
    tgcalls::EncryptedConnection zeroCopySender(
        tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});

    rtc::CopyOnWriteBuffer legacyInput;
    if (!prefix.empty()) {
        legacyInput.AppendData(prefix.data(), prefix.size());
    }
    if (!payload.empty()) {
        legacyInput.AppendData(payload.data(), payload.size());
    }

    const auto legacyEncrypted = legacySender.prepareForSendingRawMessage(legacyInput, false);
    const auto zeroCopyEncrypted = zeroCopySender.prepareForSendingRawMessageView(
        rtc::ArrayView<const uint8_t>(payload.data(), payload.size()),
        rtc::ArrayView<const uint8_t>(prefix.data(), prefix.size()));

    CHECK_TRUE(legacyEncrypted.has_value() == zeroCopyEncrypted.has_value());
    if (!legacyEncrypted || !zeroCopyEncrypted) {
        return;
    }

    CHECK_TRUE(legacyEncrypted->bytes.size() == zeroCopyEncrypted->size());
    if (legacyEncrypted->bytes.size() == zeroCopyEncrypted->size()) {
        CHECK_TRUE(memcmp(
            legacyEncrypted->bytes.data(),
            zeroCopyEncrypted->data(),
            zeroCopyEncrypted->size()) == 0);
    }

    tgcalls::EncryptedConnection legacyReceiver(
        tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});
    tgcalls::EncryptedConnection zeroCopyReceiver(
        tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});

    const auto legacyDecrypted = legacyReceiver.handleIncomingRawPacket(
        reinterpret_cast<const char *>(zeroCopyEncrypted->data()),
        zeroCopyEncrypted->size());
    CHECK_TRUE(legacyDecrypted.has_value());

    std::vector<std::vector<uint8_t>> zeroCopyMessages;
    const bool ok = zeroCopyReceiver.handleIncomingRawPacketView(
        reinterpret_cast<const char *>(legacyEncrypted->bytes.data()),
        legacyEncrypted->bytes.size(),
        [&](rtc::ArrayView<const uint8_t> message) {
            zeroCopyMessages.emplace_back(message.data(), message.data() + message.size());
        });

    CHECK_TRUE(ok);
    CHECK_TRUE(zeroCopyMessages.size() == 1);
    if (legacyDecrypted && zeroCopyMessages.size() == 1) {
        CHECK_TRUE(legacyDecrypted->additional.empty());
        CHECK_TRUE(legacyDecrypted->main.message.size() == zeroCopyMessages[0].size());
        CHECK_TRUE(legacyInput.size() == zeroCopyMessages[0].size());
        if (!zeroCopyMessages[0].empty()) {
            CHECK_TRUE(memcmp(
                legacyDecrypted->main.message.data(),
                zeroCopyMessages[0].data(),
                zeroCopyMessages[0].size()) == 0);
            CHECK_TRUE(memcmp(
                legacyInput.data(),
                zeroCopyMessages[0].data(),
                zeroCopyMessages[0].size()) == 0);
        }
    }
    (void)label;
}

void TestByteForByteParityAcrossPacketTypes() {
    // Simulated RTP packet (version 2, payload type 111).
    auto rtp = makePattern(160, 0x80);
    rtp[0] = 0x80;
    rtp[1] = 0x6f;
    verifySendAndReceiveParity("RTP", rtp, {});

    // Simulated RTCP SR packet (version 2, PT 200).
    auto rtcp = makePattern(52, 0x80);
    rtcp[0] = 0x80;
    rtcp[1] = 200;
    verifySendAndReceiveParity("RTCP", rtcp, {});

    // Simulated SCTP packet with 0xdcdcdcdc prefix.
    const uint32_t magic = 0xdcdcdcdc;
    std::vector<uint8_t> sctpPrefix(
        reinterpret_cast<const uint8_t *>(&magic),
        reinterpret_cast<const uint8_t *>(&magic) + sizeof(magic));
    verifySendAndReceiveParity("SCTP", makePattern(240, 0x42), sctpPrefix);

    // Empty payload without prefix and with prefix.
    verifySendAndReceiveParity("EmptyNoPrefix", {}, {});
    verifySendAndReceiveParity("EmptyWithPrefix", {}, sctpPrefix);

    // Maximum-MTU transport payload:
    // kMaxOuterPacketSize = 1452; overhead = 16 (msgKey) + 9 (seq + id + len) = 25 => max 1427 bytes.
    verifySendAndReceiveParity("MaxMtuNoPrefix", makePattern(1427, 0x11), {});
    verifySendAndReceiveParity("MaxMtuWithPrefix", makePattern(1423, 0x22), sctpPrefix);

    // One byte over max MTU must fail identically in both paths.
    verifySendAndReceiveParity("OverMtuNoPrefix", makePattern(1428, 0x33), {});
    verifySendAndReceiveParity("OverMtuWithPrefix", makePattern(1424, 0x44), sctpPrefix);
}

void TestMultiMessageBundlingParity() {
    const auto outgoingKey = makeTestKey(true);
    const auto incomingKey = makeTestKey(false);

    tgcalls::EncryptedConnection sealer(
        tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});

    // Build a bundled plaintext containing 3 non-single-message kCustomId frames.
    // Note: packetCounter = 10; additional counters must be <= packetCounter and distinct.
    std::vector<uint8_t> plaintext;
    const auto msg1 = makePattern(40, 0x01);
    const auto msg2 = makePattern(75, 0x02);
    const auto msg3 = makePattern(0, 0x03);
    appendCustomRawMessage(plaintext, 10, msg1);
    appendCustomRawMessage(plaintext, 9, msg2);
    appendCustomRawMessage(plaintext, 8, msg3);

    rtc::CopyOnWriteBuffer plainBuf(plaintext.data(), plaintext.size());
    const auto sealed = sealer.encryptFullPlaintextPacket(plainBuf);
    CHECK_TRUE(sealed.has_value());

    tgcalls::EncryptedConnection legacyReceiver(
        tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});
    tgcalls::EncryptedConnection zeroCopyReceiver(
        tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});

    const auto legacyRes = legacyReceiver.handleIncomingRawPacket(
        reinterpret_cast<const char *>(sealed->data()), sealed->size());
    CHECK_TRUE(legacyRes.has_value());

    std::vector<std::vector<uint8_t>> received;
    const bool ok = zeroCopyReceiver.handleIncomingRawPacketView(
        reinterpret_cast<const char *>(sealed->data()),
        sealed->size(),
        [&](rtc::ArrayView<const uint8_t> view) {
            received.emplace_back(view.data(), view.data() + view.size());
        });

    CHECK_TRUE(ok);
    CHECK_TRUE(received.size() == 3);
    if (legacyRes && received.size() == 3) {
        CHECK_TRUE(legacyRes->additional.size() == 2);
        CHECK_TRUE(received[0] == msg1);
        CHECK_TRUE(received[1] == msg2);
        CHECK_TRUE(received[2] == msg3);

        CHECK_TRUE(legacyRes->main.message.size() == received[0].size());
        CHECK_TRUE(memcmp(legacyRes->main.message.data(), received[0].data(), received[0].size()) == 0);
        CHECK_TRUE(legacyRes->additional[0].message.size() == received[1].size());
        CHECK_TRUE(memcmp(legacyRes->additional[0].message.data(), received[1].data(), received[1].size()) == 0);
        CHECK_TRUE(legacyRes->additional[1].message.size() == received[2].size());
    }
}

void TestFailureParity() {
    const auto outgoingKey = makeTestKey(true);
    const auto incomingKey = makeTestKey(false);

    auto checkBothFail = [&](const uint8_t *wire, size_t size) {
        tgcalls::EncryptedConnection legacyRx(
            tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});
        tgcalls::EncryptedConnection zeroCopyRx(
            tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});

        const auto legacyRes = legacyRx.handleIncomingRawPacket(reinterpret_cast<const char *>(wire), size);
        int callbackCount = 0;
        const bool zeroCopyOk = zeroCopyRx.handleIncomingRawPacketView(
            reinterpret_cast<const char *>(wire),
            size,
            [&](rtc::ArrayView<const uint8_t>) {
                callbackCount++;
            });

        CHECK_TRUE(!legacyRes.has_value());
        CHECK_TRUE(!zeroCopyOk);
        CHECK_TRUE(callbackCount == 0);
    };

    // 1. Packet too short (< 21 bytes).
    const std::array<uint8_t, 20> tooShort{};
    checkBothFail(tooShort.data(), tooShort.size());

    // 2. Invalid msgKey hash.
    {
        tgcalls::EncryptedConnection sender(
            tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
        const auto payload = makePattern(64, 0x55);
        const auto wireView = sender.prepareForSendingRawMessageView(
            rtc::ArrayView<const uint8_t>(payload.data(), payload.size()));
        CHECK_TRUE(wireView.has_value());
        std::vector<uint8_t> corrupted(wireView->data(), wireView->data() + wireView->size());
        corrupted[0] ^= 0x01;
        checkBothFail(corrupted.data(), corrupted.size());

        std::vector<uint8_t> corruptedBody(wireView->data(), wireView->data() + wireView->size());
        corruptedBody.back() ^= 0x80;
        checkBothFail(corruptedBody.data(), corruptedBody.size());
    }

    // 3. Truncated length field (only 2 bytes after kCustomId).
    {
        tgcalls::EncryptedConnection sealer(
            tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
        std::vector<uint8_t> plaintext;
        writeU32BE(plaintext, 1 | (uint32_t(1) << 31));
        plaintext.push_back(127);
        plaintext.push_back(0x00);
        plaintext.push_back(0x01);
        const auto sealed = sealer.encryptFullPlaintextPacket(
            rtc::CopyOnWriteBuffer(plaintext.data(), plaintext.size()));
        CHECK_TRUE(sealed.has_value());
        checkBothFail(sealed->data(), sealed->size());
    }

    // 4. Truncated payload (declared length 100, only 10 bytes present).
    {
        tgcalls::EncryptedConnection sealer(
            tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
        std::vector<uint8_t> plaintext;
        writeU32BE(plaintext, 2 | (uint32_t(1) << 31));
        plaintext.push_back(127);
        writeU32BE(plaintext, 100);
        const auto partial = makePattern(10, 0x77);
        plaintext.insert(plaintext.end(), partial.begin(), partial.end());
        const auto sealed = sealer.encryptFullPlaintextPacket(
            rtc::CopyOnWriteBuffer(plaintext.data(), plaintext.size()));
        CHECK_TRUE(sealed.has_value());
        checkBothFail(sealed->data(), sealed->size());
    }

    // 5. Length exceeding 1024 * 1024.
    {
        tgcalls::EncryptedConnection sealer(
            tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
        std::vector<uint8_t> plaintext;
        writeU32BE(plaintext, 3 | (uint32_t(1) << 31));
        plaintext.push_back(127);
        writeU32BE(plaintext, 1024 * 1024 + 1);
        const auto sealed = sealer.encryptFullPlaintextPacket(
            rtc::CopyOnWriteBuffer(plaintext.data(), plaintext.size()));
        CHECK_TRUE(sealed.has_value());
        checkBothFail(sealed->data(), sealed->size());
    }

    // 6. Multi-message packet where second message is truncated (first must NOT be delivered).
    {
        tgcalls::EncryptedConnection sealer(
            tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
        std::vector<uint8_t> plaintext;
        appendCustomRawMessage(plaintext, 5, makePattern(20, 0xaa));
        writeU32BE(plaintext, 4);
        plaintext.push_back(127);
        writeU32BE(plaintext, 50); // truncated
        const auto sealed = sealer.encryptFullPlaintextPacket(
            rtc::CopyOnWriteBuffer(plaintext.data(), plaintext.size()));
        CHECK_TRUE(sealed.has_value());
        checkBothFail(sealed->data(), sealed->size());
    }

    // 7. Replayed sequence counter must fail identically.
    {
        tgcalls::EncryptedConnection sender(
            tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
        tgcalls::EncryptedConnection legacyRx(
            tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});
        tgcalls::EncryptedConnection zeroCopyRx(
            tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});

        const auto payload = makePattern(32, 0x99);
        const auto wireView = sender.prepareForSendingRawMessageView(
            rtc::ArrayView<const uint8_t>(payload.data(), payload.size()));
        CHECK_TRUE(wireView.has_value());
        std::vector<uint8_t> wire(wireView->data(), wireView->data() + wireView->size());

        // First delivery succeeds.
        CHECK_TRUE(legacyRx.handleIncomingRawPacket(reinterpret_cast<const char *>(wire.data()), wire.size()).has_value());
        int count = 0;
        CHECK_TRUE(zeroCopyRx.handleIncomingRawPacketView(
            reinterpret_cast<const char *>(wire.data()),
            wire.size(),
            [&](rtc::ArrayView<const uint8_t>) { count++; }));
        CHECK_TRUE(count == 1);

        // Replay fails identically.
        CHECK_TRUE(!legacyRx.handleIncomingRawPacket(reinterpret_cast<const char *>(wire.data()), wire.size()).has_value());
        CHECK_TRUE(!zeroCopyRx.handleIncomingRawPacketView(
            reinterpret_cast<const char *>(wire.data()),
            wire.size(),
            [&](rtc::ArrayView<const uint8_t>) { count++; }));
        CHECK_TRUE(count == 1);
    }
}

void TestReentrantSendDuringReceiveCallback() {
    const auto peerAKey = makeTestKey(true);
    const auto peerBKey = makeTestKey(false);

    tgcalls::EncryptedConnection peerA(
        tgcalls::EncryptedConnection::Type::Transport, peerAKey, [](int, int) {});
    tgcalls::EncryptedConnection peerB(
        tgcalls::EncryptedConnection::Type::Transport, peerBKey, [](int, int) {});

    // Peer A sends a 2-message bundled packet to Peer B.
    const auto msg1 = makePattern(120, 0x10);
    const auto msg2 = makePattern(140, 0x20);
    std::vector<uint8_t> plaintext;
    appendCustomRawMessage(plaintext, 20, msg1);
    appendCustomRawMessage(plaintext, 19, msg2);
    const auto sealed = peerA.encryptFullPlaintextPacket(
        rtc::CopyOnWriteBuffer(plaintext.data(), plaintext.size()));
    CHECK_TRUE(sealed.has_value());

    std::vector<std::vector<uint8_t>> receivedByB;
    std::vector<std::vector<uint8_t>> repliesSentByB;

    // Inside Peer B's receive callback, synchronously send a large reply packet
    // on the SAME EncryptedConnection (peerB). Separate TX/RX scratch buffers
    // must keep msg1 and msg2 completely intact.
    const bool ok = peerB.handleIncomingRawPacketView(
        reinterpret_cast<const char *>(sealed->data()),
        sealed->size(),
        [&](rtc::ArrayView<const uint8_t> view) {
            const auto replyPayload = makePattern(800, static_cast<uint8_t>(0x80 + receivedByB.size()));
            const auto replyWire = peerB.prepareForSendingRawMessageView(
                rtc::ArrayView<const uint8_t>(replyPayload.data(), replyPayload.size()));
            CHECK_TRUE(replyWire.has_value());
            if (replyWire) {
                repliesSentByB.emplace_back(replyWire->data(), replyWire->data() + replyWire->size());
            }
            // Read `view` AFTER the synchronous send to prove RX scratch was untouched.
            receivedByB.emplace_back(view.data(), view.data() + view.size());
        });

    CHECK_TRUE(ok);
    CHECK_TRUE(receivedByB.size() == 2);
    CHECK_TRUE(repliesSentByB.size() == 2);
    if (receivedByB.size() == 2) {
        CHECK_TRUE(receivedByB[0] == msg1);
        CHECK_TRUE(receivedByB[1] == msg2);
    }

    // Verify Peer A can decrypt both replies that Peer B sent synchronously.
    for (size_t i = 0; i < repliesSentByB.size(); ++i) {
        std::vector<uint8_t> decryptedReply;
        const bool replyOk = peerA.handleIncomingRawPacketView(
            reinterpret_cast<const char *>(repliesSentByB[i].data()),
            repliesSentByB[i].size(),
            [&](rtc::ArrayView<const uint8_t> view) {
                decryptedReply.assign(view.data(), view.data() + view.size());
            });
        CHECK_TRUE(replyOk);
        CHECK_TRUE(decryptedReply == makePattern(800, static_cast<uint8_t>(0x80 + i)));
    }
}

void TestOversizedIncomingPacket() {
    const auto outgoingKey = makeTestKey(true);
    const auto incomingKey = makeTestKey(false);

    tgcalls::EncryptedConnection sealer(
        tgcalls::EncryptedConnection::Type::Transport, outgoingKey, [](int, int) {});
    tgcalls::EncryptedConnection receiver(
        tgcalls::EncryptedConnection::Type::Transport, incomingKey, [](int, int) {});

    // 64 KiB payload (well above kMaxFullPacketSize = 1500, below kMaxIncomingPacketSize = 128 KiB).
    const auto bigPayload = makePattern(64 * 1024, 0xab);
    std::vector<uint8_t> plaintext;
    appendCustomRawMessage(plaintext, 1 | (uint32_t(1) << 31), bigPayload);
    const auto sealed = sealer.encryptFullPlaintextPacket(
        rtc::CopyOnWriteBuffer(plaintext.data(), plaintext.size()));
    CHECK_TRUE(sealed.has_value());

    std::vector<uint8_t> received;
    const bool ok = receiver.handleIncomingRawPacketView(
        reinterpret_cast<const char *>(sealed->data()),
        sealed->size(),
        [&](rtc::ArrayView<const uint8_t> view) {
            received.assign(view.data(), view.data() + view.size());
        });
    CHECK_TRUE(ok);
    CHECK_TRUE(received == bigPayload);

    // Subsequent normal packet still decrypts cleanly after scratch buffer shrink.
    const auto smallPayload = makePattern(100, 0xcd);
    std::vector<uint8_t> smallPlaintext;
    appendCustomRawMessage(smallPlaintext, 2 | (uint32_t(1) << 31), smallPayload);
    const auto smallSealed = sealer.encryptFullPlaintextPacket(
        rtc::CopyOnWriteBuffer(smallPlaintext.data(), smallPlaintext.size()));
    CHECK_TRUE(smallSealed.has_value());

    std::vector<uint8_t> receivedSmall;
    const bool smallOk = receiver.handleIncomingRawPacketView(
        reinterpret_cast<const char *>(smallSealed->data()),
        smallSealed->size(),
        [&](rtc::ArrayView<const uint8_t> view) {
            receivedSmall.assign(view.data(), view.data() + view.size());
        });
    CHECK_TRUE(smallOk);
    CHECK_TRUE(receivedSmall == smallPayload);
}

} // namespace

int main() {
    TestByteForByteParityAcrossPacketTypes();
    TestMultiMessageBundlingParity();
    TestFailureParity();
    TestReentrantSendDuringReceiveCallback();
    TestOversizedIncomingPacket();

    if (g_failures != 0) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("ok\n");
    return 0;
}
