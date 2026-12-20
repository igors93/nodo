#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "config/GenesisRegistry.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "consensus/QuorumThreshold.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "economics/V1ResourceFee.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "p2p/EncryptedPeerChannel.hpp"
#include "p2p/TcpTransportFrameCodec.hpp"
#include "serialization/ObjectCodec.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace nodo;
using test::require;
using test::testHash;
using Capacity = node::BlockTransportCapacity;
using Decision = consensus::ValidatorVoteDecision;
using Reason = consensus::VoteReason;
using Record = consensus::FinalizedBlockRecord;
constexpr std::int64_t now = 1900000000;
constexpr auto maxBlock = core::ProtocolLimits::MAX_SERIALIZED_BLOCK_BYTES;
const std::string sender(160, 'a');

// Size-only fixtures. Opaque payloads keep the two records below the
// individual cap while varying the fully committed block by one byte.
core::Block sizedBlock(std::size_t size) {
  const auto make = [](std::size_t padding) {
    const auto payload = serialization::beginObject(
        serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE).byteString();
    const auto first = core::LedgerRecord::fromSlashingEvidencePayload(
        testHash("first"), payload + std::string(padding / 2, 'a'), now);
    const auto second = core::LedgerRecord::fromSlashingEvidencePayload(
        testHash("second"), payload + std::string(padding - padding / 2, 'b'), now);
    return core::Block(1, testHash("parent"), {first, second}, now,
                       testHash("state"), testHash("receipts"));
  };
  return make(size - make(0).encode().size());
}

struct Fixture {
  const config::GenesisConfig genesis = config::GenesisRegistry::get("localnet").genesis();
  const core::ValidatorRegistry validators =
      node::ProtocolStateTransition::initialReplayState(genesis).validatorSetHistory.setAt(1);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::KeyPair key =
      crypto::KeyPair::createDeterministicBls12381KeyPair("nodo-localnet-validator-seed");

  consensus::QuorumCertificate sign(const core::Block &block, Decision decision,
                                    const Reason &reason) const {
    const auto message = consensus::ValidatorVoteRecord::buildAggregateSigningPayload(
        block.index(), block.hash(), block.previousHash(), 1, decision, reason, now);
    const auto signature = key.sign(message, provider, crypto::SigningDomain::VALIDATOR_VOTE);
    const auto weight = validators.totalConsensusWeight();
    return {block.index(), block.hash(), block.previousHash(), 1,
            consensus::QuorumThreshold::requiredWeight(weight), weight, weight,
            validators.validatorSetRoot(), {1}, {now}, reason,
            signature.signatures().front().signatureHex(), decision};
  }

  // Historical reason lengths vary. Sign every byte so size alone
  // distinguishes the accepted and rejected certificates.
  Record finality(const core::Block &block, std::size_t reasonBytes) const {
    const auto qc = sign(block, Decision::PRECOMMIT,
                         Reason::fromWire(std::string(reasonBytes, 'r')));
    const Record record(block.index(), block.hash(), block.previousHash(), 1, now, qc);
    require(record.verify(validators, crypto::CryptoPolicy::developmentPolicy(),
                          provider, consensus::VoteProfile::HISTORICAL),
            "Historical fixture must have a validly signed QC");
    return record;
  }
};

std::vector<unsigned char> singleton(const core::Block &block, const Record &record) {
  const node::PersistentBlockSyncItem item(block.index(), block.hash(), block.previousHash(),
      block.encode(), *block.stateRoot(), now, record.encode());
  const node::PersistentBlockSyncBatch batch(sender, 1, 1, {item}, now);
  require(batch.isValid(), "Singleton fixture exceeded an individual field limit");
  return node::PersistentBlockStateSyncCodec::encodeBlockSyncBatch(batch);
}

void roundTrip(const std::string &payload, p2p::NetworkMessageType type) {
  const std::string peer(160, 'b');
  const p2p::NetworkEnvelope message(sender, peer, sender, type, sender, now, 1, payload);
  p2p::EncryptedPeerSession tx(sender, peer, "transport-capacity", now);
  p2p::EncryptedPeerSession rx(peer, sender, "transport-capacity", now);
  const auto sealed = p2p::EncryptedPeerChannelCodec::encodeFrameToString(
      tx.sealEnvelope(message, now));
  const p2p::NetworkEnvelope outer(sender, peer, sender, type, sender, now, 1, sealed);
  const auto frame = p2p::TcpTransportFrameCodec::encodeTransportMessage(
      {sender, peer, outer, now});
  const auto decoded = p2p::TcpTransportFrameCodec::decodeTransportMessage(frame);
  const auto opened = rx.openFrame(p2p::EncryptedPeerChannelCodec::decodeFrameFromString(
      decoded.envelope().payload()));
  require(opened.opened() && opened.envelope()->payload() == payload,
          "Maximum-sized payload failed encrypted TCP round trip");
}

void testProposal(const Fixture &f, const core::Block &full) {
  constexpr std::size_t maxSet = economics::V1ResourceFee::kMaxAccountedValidators;
  require(Capacity::fitsCandidate(sizedBlock(maxBlock - 1), maxSet - 1) &&
          Capacity::fitsCandidate(full, maxSet - 1) && Capacity::fitsCandidate(full, maxSet) &&
          !Capacity::fitsCandidate(full, maxSet + 1) && !Capacity::fitsCandidate(full, 0) &&
          !Capacity::fitsCandidate(full, std::numeric_limits<std::size_t>::max()),
          "Incorrect validator or block-size boundary");
  bool rejected = false;
  try {
    (void)sizedBlock(maxBlock + 1);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected && full.encode().size() == maxBlock,
          "Canonical block length must include both committed roots");
  const auto prevote = f.sign(full, Decision::PREVOTE, Reason::prevote());
  const auto address = f.validators.eligibleValidatorAddresses().at(0);
  const auto proposal = node::SignedBlockProposalMessage::sign(
      full, address, f.key.publicKey(), f.key.privateKeyForSigningOnly(), 2, now,
      f.provider, f.genesis.deterministicId(),
      consensus::ProposalJustification::unlockQuorumCertificate(prevote));
  const auto bytes = proposal.encode();
  require(node::SignedBlockProposalMessage::decode(bytes).verify(
              address, f.validators, crypto::CryptoPolicy::developmentPolicy(), f.provider),
          "Maximum-sized proposal lost its signed header or PREVOTE justification");
  roundTrip(bytes, p2p::NetworkMessageType::BLOCK_PROPOSAL);
}

void testFinalized(const Fixture &f, const core::Block &full) {
  const auto small = sizedBlock(512);
  const auto fixed = f.finality(small, 1).encode().size() - 1;
  const auto framed = singleton(full, f.finality(full, 1)).size() - 1;
  for (std::size_t n = 0; n < 3; ++n) {
    const bool fits = n <= 1;
    const auto recordBytes = maxBlock - 1 + n;
    const auto field = f.finality(small, recordBytes - fixed);
    require(field.encode().size() == recordBytes &&
            Capacity::fitsFinalized(small, 1, field) == fits,
            "Wrong finalization record field boundary");
    const auto batchBytes = Capacity::kMaxSyncResponseBytes - 1 + n;
    const auto record = f.finality(full, batchBytes - framed);
    const auto batch = singleton(full, record);
    require(batch.size() == batchBytes && Capacity::fitsFinalized(full, 1, record) == fits,
            "Individually legal block and QC exceeded singleton transport capacity");
    if (n == 1) {
      const auto decoded = node::PersistentBlockStateSyncCodec::decodeBlockSyncBatch(batch);
      require(decoded.lastItem()->serializedFinalizedRecord() == record.encode() &&
              decoded.lastItem()->serializedBlock() == full.encode(),
              "Exact singleton lost block or finality bytes");
      roundTrip(std::string(batch.begin(), batch.end()), p2p::NetworkMessageType::BLOCK_SYNC_RESPONSE);
    }
  }
}
} // namespace

int main() {
  try {
    const Fixture fixture;
    const auto full = sizedBlock(maxBlock);
    testProposal(fixture, full);
    testFinalized(fixture, full);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "Block transport capacity test failed: " << e.what() << '\n';
    return 1;
  }
}
