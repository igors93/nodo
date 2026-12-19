#include "FuzzSupport.hpp"

#include "EncryptedFrameFixture.hpp"
#include "core/ProtocolLimits.hpp"

#include <string>

namespace {

using namespace nodo;
using Codec = p2p::EncryptedPeerChannelCodec;

// A frame changed anywhere after sealing must never open.
void tamperedFrameIsRejected(const fuzz::Selected &input) {
  static const fuzz::Bytes original = Codec::encodeFrame(fuzz::sealedFrame("fuzz"));
  fuzz::Bytes frameBytes = original;
  // Each three-byte group edits one byte: a 16-bit offset and an XOR mask.
  for (std::size_t at = 0; at + 2 < input.size; at += 3) {
    const std::size_t offset =
        (static_cast<std::size_t>(input.data[at]) << 8U | input.data[at + 1]) %
        frameBytes.size();
    frameBytes[offset] =
        static_cast<unsigned char>(frameBytes[offset] ^ input.data[at + 2]);
  }
  const auto frame = fuzz::decode("EncryptedPeerChannelCodec::decodeFrame",
                                  [&] { return Codec::decodeFrame(frameBytes); });
  if (!frame.has_value()) {
    return;
  }
  p2p::EncryptedPeerSession receiver = fuzz::fuzzSession(fuzz::kBob, fuzz::kAlice);
  const bool opened = receiver.openFrame(*frame).opened();
  fuzz::observed("EncryptedPeerSession::openFrame", opened);
  fuzz::require(opened == (frameBytes == original), "openFrame",
                "only the exact sealed frame may open");
  if (opened) {
    fuzz::require(!receiver.openFrame(*frame).opened(), "openFrame",
                  "a replayed frame must be rejected");
  }
}

// An authenticated peer controls the plaintext but not its framing.
void sealedPayloadRoundTrips(const std::string &payload) {
  if (payload.size() > core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES) {
    return;
  }
  p2p::EncryptedPeerSession receiver = fuzz::fuzzSession(fuzz::kBob, fuzz::kAlice);
  const auto opened = receiver.openFrame(fuzz::sealedFrame(payload));
  fuzz::observed("EncryptedPeerSession::openFrame", opened.opened());
  fuzz::require(opened.opened() && opened.envelope()->payload() == payload,
                "openFrame", "a sealed payload must round-trip");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 4);
  if (!input.has_value()) {
    return 0;
  }
  switch (input->selector) {
  case 0: {
    const fuzz::Bytes bytes = input->bytes();
    const auto frame = fuzz::canonical(
        "EncryptedPeerChannelCodec::decodeFrame", bytes,
        [&] { return Codec::decodeFrame(bytes); },
        [](const auto &value) { return Codec::encodeFrame(value); });
    if (frame.has_value()) {
      p2p::EncryptedPeerSession receiver = fuzz::fuzzSession(fuzz::kBob, fuzz::kAlice);
      (void)receiver.openFrame(*frame);
    }
    break;
  }
  case 1: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "EncryptedPeerChannelCodec::decodeFrameFromString", text,
        [&] { return Codec::decodeFrameFromString(text); },
        [](const auto &value) { return Codec::encodeFrameToString(value); });
    break;
  }
  case 2:
    tamperedFrameIsRejected(*input);
    break;
  default:
    sealedPayloadRoundTrips(input->text());
    break;
  }
  return 0;
}
