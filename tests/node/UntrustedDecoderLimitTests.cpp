#include "serialization/ObjectCodec.hpp"
#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"

#include "config/ProtocolVersion.hpp"
#include "core/State.hpp"
#include "crypto/Hex.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "p2p/EncryptedPeerChannel.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/ProtocolMessageCodec.hpp"

#include <algorithm>
#include <cctype>
#include <iostream>
#include <new>
#include <string>
#include <vector>

// Regressions for the decoder problems found by the fuzz targets (roadmap
// 2.11): untrusted counts that sized loops or allocations, and formats that
// accepted more than one spelling of the same value.
namespace {

using namespace nodo;
using nodo::test::require;

template <typename Action>
void requireRejected(Action &&action, const std::string &what) {
  try {
    action();
  } catch (const std::bad_alloc &) {
    throw std::runtime_error(what + ": allocated from an untrusted count");
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(what + " was accepted");
}

std::string upper(std::string text) {
  std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
    return static_cast<char>(std::toupper(c));
  });
  return text;
}

void testReaderCountIsBoundedByTheInput() {
  serialization::CanonicalWriter writer;
  writer.writeUInt32(2);
  writer.writeUInt64(1);
  writer.writeUInt64(2);
  serialization::CanonicalReader exact(writer.bytes());
  require(exact.readCount(8) == 2, "a count that fits must be returned");
  requireRejected(
      [&] {
        serialization::CanonicalReader reader(writer.bytes());
        (void)reader.readCount(9);
      },
      "a count larger than the input");
  requireRejected(
      [&] {
        serialization::CanonicalReader reader(writer.bytes());
        (void)reader.readCount(0);
      },
      "a zero element size");
}

void testSnapshotCountsAreBoundedByTheInput() {
  const auto snapshot = [](std::uint32_t accounts, std::uint32_t domains) {
    serialization::CanonicalWriter writer =
        serialization::beginObject(serialization::ObjectKind::STATE_SNAPSHOT);
    const crypto::Hash256 hash = nodo::test::repeatedHash('a');
    writer.writeHash(hash);
    writer.writeString("chain");
    writer.writeString("localnet");
    writer.writeUInt64(1);
    for (int field = 0; field < 4; ++field) {
      writer.writeHash(hash);
    }
    writer.writeInt64(1);
    writer.writeUInt32(accounts);
    writer.writeUInt32(domains);
    return writer.byteString();
  };
  // A count is refused before it drives a loop or an allocation.
  requireRejected(
      [&] { (void)node::FastSyncSnapshot::decode(snapshot(0xffffffffU, 0)); },
      "a snapshot with 2^32-1 accounts");
  requireRejected(
      [&] { (void)node::FastSyncSnapshot::decode(snapshot(0, 0xffffffffU)); },
      "a snapshot with 2^32-1 domains");
  const std::string huge = "18446744073709551615";
  requireRejected(
      [&] {
        (void)core::State::deserialize(
            "NODO_CORE_STATE\naccountCount=" + huge +
            "\nmintRecordCount=0\ngenesisRewardRecordCount=0\ncoinLotCount=0"
            "\nappliedTransactionCount=0\n");
      },
      "a state file with 2^64-1 accounts");
}

void testDomainCountsAreBoundedByTheInput() {
  const auto domain = [](serialization::ObjectKind kind, int zeroCounts) {
    serialization::CanonicalWriter writer = serialization::beginObject(kind);
    for (int index = 0; index < zeroCounts; ++index) {
      writer.writeUInt32(0);
    }
    writer.writeUInt32(0xffffffffU);
    return writer.byteString();
  };
  using Kind = serialization::ObjectKind;
  requireRejected(
      [&] { (void)node::BurnsDomainCodec::decode(domain(Kind::BURN_STATE, 0)); },
      "2^32-1 burns");
  for (int list = 0; list < 3; ++list) {
    requireRejected(
        [&] {
          (void)node::StakingDomainCodec::decode(
              domain(Kind::STAKING_STATE, list));
        },
        "2^32-1 staking entries");
    requireRejected(
        [&] {
          (void)node::GovernanceDomainCodec::decode(
              domain(Kind::GOVERNANCE_STATE, list));
        },
        "2^32-1 governance entries");
  }
}

void testFramesAndStatusHaveOneSpelling() {
  p2p::EncryptedPeerSession alice("node-a", "node-b", "shared-secret", 1);
  p2p::EncryptedPeerSession bob("node-b", "node-a", "shared-secret", 1);
  const auto frame = alice.sealEnvelope(
      p2p::NetworkEnvelope("localnet", "chain", config::kProtocolVersion,
                           p2p::NetworkMessageType::PING, "node-a", 1, 60, "x"),
      1);
  const p2p::EncryptedPeerChannelFrame shouted(
      frame.sessionId(), frame.fromNodeId(), frame.toNodeId(), frame.sequence(),
      frame.createdAt(), frame.nonceHex(), upper(frame.ciphertextHex()),
      upper(frame.authenticationTagHex()));
  require(frame.isValid() && !shouted.isValid(),
          "an uppercase spelling of a frame must be invalid");
  require(!bob.openFrame(shouted).opened() && bob.openFrame(frame).opened(),
          "only the sealed spelling of a frame may open");
  using Codec = p2p::EncryptedPeerChannelCodec;
  const std::string encodedFrame = Codec::encodeFrameToString(frame);
  require(Codec::decodeFrameFromString(encodedFrame).isValid(),
          "canonical binary encrypted frame must decode");
  requireRejected(
      [&] { (void)Codec::decodeFrameFromString(encodedFrame + std::string(1, '\0')); },
      "an encrypted frame with trailing bytes");
  requireRejected(
      [&] {
        (void)Codec::decodeFrameFromString(
            crypto::hexEncode(Codec::encodeFrame(frame)));
      },
      "a legacy hex-encoded frame string");

  const crypto::Hash256 tip = test::testHash("tip");
  const std::string status = node::ChainStatusGossipCodec::encode(
      node::ChainStatusMessage("localnet", "chain", config::kProtocolVersion, 2,
                               tip, 1, tip));
  require(node::ChainStatusGossipCodec::decode(status).has_value() &&
              !node::ChainStatusGossipCodec::decode(status + std::string(1, '\0'))
                   .has_value() &&
              !node::ChainStatusGossipCodec::decode(
                   "NODO_CHAIN_STATUS_V1:" +
                   crypto::hexEncode(
                       reinterpret_cast<const unsigned char *>(status.data()),
                       status.size()))
                   .has_value(),
          "only canonical binary chain status gossip may decode");
}

void testUnknownMessageTypeIsRejected() {
  using Codec = serialization::ProtocolMessageCodec;
  std::vector<unsigned char> bytes = Codec::encodeNetworkEnvelope(
      p2p::NetworkEnvelope("n", "c", "v", p2p::NetworkMessageType::PING, "s", 1,
                           60, "p"));
  // Trailing fields: sender "s", time, TTL and payload "p".
  const std::size_t lastTypeByte = bytes.size() - (5 + 8 + 4 + 5) - 1;
  require(bytes[lastTypeByte] ==
              static_cast<unsigned char>(p2p::NetworkMessageType::PING),
          "test offset of the message type");
  bytes[lastTypeByte] = 0xff;
  requireRejected([&] { (void)Codec::decodeNetworkEnvelope(bytes); },
                  "an unknown message type");
}

} // namespace

int main() {
  try {
    testReaderCountIsBoundedByTheInput();
    testSnapshotCountsAreBoundedByTheInput();
    testDomainCountsAreBoundedByTheInput();
    testFramesAndStatusHaveOneSpelling();
    testUnknownMessageTypeIsRejected();
    std::cout << "Untrusted decoder limit tests passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Untrusted decoder limit tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
