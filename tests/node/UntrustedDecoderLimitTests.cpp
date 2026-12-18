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

void testSnapshotCountsAreBoundedByTheDocument() {
  const std::string hash(64, 'a');
  const auto document = [&](const std::string &accounts,
                            const std::string &domains) {
    return std::string(node::FastSyncSnapshot::SCHEMA_VERSION) +
           "\naccountCount=" + accounts + "\ndomainCount=" + domains +
           "\nblockHash=" + hash + "\n";
  };
  // Each of these used to loop, and insert set entries, up to 2^64-1 times.
  const std::string huge = "18446744073709551615";
  requireRejected(
      [&] { (void)node::FastSyncSnapshot::deserialize(document(huge, "0")); },
      "a snapshot with 2^64-1 accounts");
  requireRejected(
      [&] { (void)node::FastSyncSnapshot::deserialize(document("0", huge)); },
      "a snapshot with 2^64-1 domains");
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
  const auto domain = [](const std::string &type, int zeroCounts) {
    serialization::CanonicalWriter writer;
    writer.writeString("NODO_PROTOCOL_DOMAIN_CODEC_V3");
    writer.writeString(type);
    for (int index = 0; index < zeroCounts; ++index) {
      writer.writeUInt32(0);
    }
    writer.writeUInt32(0xffffffffU);
    return writer.hex();
  };
  requireRejected([&] { (void)node::BurnsDomainCodec::decode(domain("Burns", 0)); },
                  "2^32-1 burns");
  for (int list = 0; list < 3; ++list) {
    requireRejected(
        [&] { (void)node::StakingDomainCodec::decode(domain("Staking", list)); },
        "2^32-1 staking entries");
    requireRejected(
        [&] {
          (void)node::GovernanceDomainCodec::decode(domain("Governance", list));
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
  requireRejected(
      [&] {
        (void)Codec::decodeFrameFromString(
            upper(Codec::encodeFrameToString(frame)));
      },
      "an uppercase frame string");

  const crypto::Hash256 tip = test::testHash("tip");
  const std::string status = node::ChainStatusGossipCodec::encode(
      node::ChainStatusMessage("localnet", "chain", config::kProtocolVersion, 2,
                               tip, 1, tip));
  const std::size_t separator = status.find(':') + 1;
  require(node::ChainStatusGossipCodec::decode(status).has_value() &&
              !node::ChainStatusGossipCodec::decode(
                   status.substr(0, separator) +
                   upper(status.substr(separator)))
                   .has_value(),
          "only lowercase chain status gossip may decode");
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
    testSnapshotCountsAreBoundedByTheDocument();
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
