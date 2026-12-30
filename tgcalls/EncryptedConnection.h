#ifndef TGCALLS_ENCRYPTED_CONNECTION_H
#define TGCALLS_ENCRYPTED_CONNECTION_H

#include <cstdint>
#include <memory>
#include "Instance.h"
#include "Message.h"
#include "api/array_view.h"
#include "api/sequence_checker.h"
#include "rtc_base/buffer.h"

namespace rtc {
class ByteBufferReader;
} // namespace rtc

namespace tgcalls {

class EncryptedConnection final {
public:
    enum class Type : uint8_t {
        Signaling,
        Transport,
    };
    EncryptedConnection(
        Type type,
        const EncryptionKey &key,
        std::function<void(int delayMs, int cause)> requestSendService);

    struct EncryptedPacket {
        std::vector<uint8_t> bytes;
        uint32_t counter = 0;
    };
    absl::optional<EncryptedPacket> prepareForSending(const Message &message);
    absl::optional<EncryptedPacket> prepareForSendingRawMessage(rtc::CopyOnWriteBuffer &serialized, bool messageRequiresAck);
    absl::optional<EncryptedPacket> prepareForSendingService(int cause);

    // Zero-copy transport path for non-ACK raw packets. The returned view
    // points into an internal transmit scratch buffer and remains valid until
    // the next outgoing call on this EncryptedConnection.
    absl::optional<rtc::ArrayView<const uint8_t>> prepareForSendingRawMessageView(
        rtc::ArrayView<const uint8_t> payload,
        rtc::ArrayView<const uint8_t> prefix = {});

    struct DecryptedPacket {
        DecryptedMessage main;
        std::vector<DecryptedMessage> additional;
    };
    struct DecryptedRawPacket {
        DecryptedRawMessage main;
        std::vector<DecryptedRawMessage> additional;
    };
    absl::optional<DecryptedPacket> handleIncomingPacket(const char *bytes, size_t size);
    absl::optional<DecryptedRawPacket> handleIncomingRawPacket(const char *bytes, size_t size);

    // Zero-copy receive path for raw packets. Decrypts into a reusable receive
    // scratch buffer and synchronously invokes `onMessage` once per parsed
    // message in order with a non-owning view valid for the duration of the
    // callback. Transmit and receive scratch buffers are separate, so calling
    // prepareForSendingRawMessageView synchronously from inside `onMessage` is
    // safe.
    template <typename Callback>
    bool handleIncomingRawPacketView(const char *bytes, size_t size, Callback &&onMessage) {
        auto *cb = std::addressof(onMessage);
        return handleIncomingRawPacketViewImpl(
            bytes,
            size,
            [](void *ctx, rtc::ArrayView<const uint8_t> message) {
                (*static_cast<decltype(cb)>(ctx))(message);
            },
            const_cast<void *>(static_cast<const void *>(cb)));
    }

    absl::optional<rtc::CopyOnWriteBuffer> encryptRawPacket(rtc::CopyOnWriteBuffer const &buffer);
    absl::optional<rtc::CopyOnWriteBuffer> decryptRawPacket(rtc::CopyOnWriteBuffer const &buffer);

    // Pump-host seam (v2wasm): seal/open a full plaintext packet whose first
    // 4 bytes are the seq chosen by the caller. Additive only — existing
    // methods and their counter handling are untouched.
    absl::optional<rtc::CopyOnWriteBuffer> encryptFullPlaintextPacket(rtc::CopyOnWriteBuffer const &packet);
    // Decrypt + verify + replay-check; returns the full plaintext INCLUDING
    // the 4-byte seq (decryptRawPacket strips it).
    absl::optional<rtc::CopyOnWriteBuffer> decryptFullPlaintextPacket(rtc::CopyOnWriteBuffer const &buffer);

private:
    struct DelayIntervals {
        // In milliseconds.
        int minDelayBeforeMessageResend = 0;
        int maxDelayBeforeMessageResend = 0;
        int maxDelayBeforeAckResend = 0;
    };
    struct MessageForResend {
        rtc::CopyOnWriteBuffer data;
        int64_t lastSent = 0;
    };

    bool enoughSpaceInPacket(const rtc::CopyOnWriteBuffer &buffer, size_t amount) const;
    bool enoughSpaceInPacket(size_t currentSize, size_t amount) const;
    size_t packetLimit() const;
    size_t fullNotAckedLength() const;
    void appendAcksToSend(rtc::CopyOnWriteBuffer &buffer);
    void appendAcksToSend(rtc::Buffer &buffer);
    void appendAdditionalMessages(rtc::CopyOnWriteBuffer &buffer);
    void appendAdditionalMessages(rtc::Buffer &buffer);
    bool handleIncomingRawPacketViewImpl(
        const char *bytes,
        size_t size,
        void (*callback)(void *, rtc::ArrayView<const uint8_t>),
        void *context);
    EncryptedPacket encryptPrepared(const rtc::CopyOnWriteBuffer &buffer);
    bool registerIncomingCounter(uint32_t incomingCounter);
    absl::optional<DecryptedPacket> processPacket(const rtc::Buffer &fullBuffer, uint32_t packetSeq);
    absl::optional<DecryptedRawPacket> processRawPacket(const rtc::Buffer &fullBuffer, uint32_t packetSeq);
    bool registerSentAck(uint32_t counter, bool firstInPacket);
    void ackMyMessage(uint32_t counter);
    void sendAckPostponed(uint32_t incomingSeq);
    bool haveAdditionalMessages() const;
    absl::optional<uint32_t> computeNextSeq(bool messageRequiresAck, bool singleMessagePacket);
    void appendReceivedMessage(
        absl::optional<DecryptedPacket> &to,
        Message &&message,
        uint32_t incomingSeq);
    void appendReceivedRawMessage(
        absl::optional<DecryptedRawPacket> &to,
        rtc::CopyOnWriteBuffer &&message,
        uint32_t incomingSeq);
    absl::optional<EncryptedPacket> prepareForSendingMessageInternal(rtc::CopyOnWriteBuffer &serialized, uint32_t seq, bool messageRequiresAck);

    const char *logHeader() const;

    static DelayIntervals DelayIntervalsByType(Type type);
    static rtc::CopyOnWriteBuffer SerializeEmptyMessageWithSeq(uint32_t seq);

    Type _type = Type();
    EncryptionKey _key;
    uint32_t _counter = 0;
    DelayIntervals _delayIntervals;
    std::vector<uint32_t> _largestIncomingCounters;
    std::vector<uint32_t> _ackedIncomingCounters;
    std::vector<uint32_t> _acksToSendSeqs;
    std::vector<uint32_t> _acksSentCounters;
    std::vector<MessageForResend> _myNotYetAckedMessages;
    std::function<void(int delayMs, int cause)> _requestSendService;
    bool _resendTimerActive = false;
    bool _sendAcksTimerActive = false;

    webrtc::SequenceChecker _sequenceChecker;
    rtc::Buffer _txPlaintextScratch;
    rtc::Buffer _txCiphertextScratch;
    rtc::Buffer _rxPlaintextScratch;

};

} // namespace tgcalls

#endif
