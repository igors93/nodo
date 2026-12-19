#ifndef NODO_FUZZ_V1_CHECKS_HPP
#define NODO_FUZZ_V1_CHECKS_HPP

#include "FuzzSupport.hpp"

#include "serialization/V1CanonicalCodec.hpp"

#include <optional>
#include <variant>

// Protocol v1 rules (docs/spec/protocol-v1.md, ADR 0008) that every accepted
// object must satisfy. They are restated here from the specification instead
// of reusing the codec's own validation, so a weakened codec check is found.
namespace nodo::fuzz {

using V1 = serialization::V1CanonicalCodec;
using V1Primitives = serialization::V1EncodingPrimitives;

inline bool strictlySorted(const std::vector<V1::Digest> &ids) {
  for (std::size_t index = 1; index < ids.size(); ++index) {
    if (!(ids[index - 1] < ids[index])) {
      return false;
    }
  }
  return true;
}

inline void checkV1Rules(const V1::ParameterSet &p) {
  constexpr const char *kName = "v1 joint capacity";
  require(p.maxTxBytes >= 428 && p.maxTxBytes <= 262144 &&
              p.maxBlockBytes >= p.maxTxBytes + 64034 &&
              p.maxBlockBytes <= 1048576,
          kName, "mandatory records, evidence or one user cannot fit");
  require(p.maxTxUnits >= p.maxTxBytes + 44124 &&
              p.maxTxUnits <= 4194304 && p.maxBlockUnits >= 5000000 &&
              p.maxBlockUnits <= 16777216 && p.maxTxUnits <= p.maxBlockUnits / 2 &&
              p.maxBlockUnits - p.maxTxUnits >= 1577278,
          kName, "insufficient execution headroom");
}

inline void checkV1Rules(const V1::Genesis &genesis) {
  checkV1Rules(genesis.parameters);
}

inline void checkV1Rules(const V1::Transaction &tx) {
  constexpr const char *kName = "v1 transaction";
  require(tx.type >= 1 && tx.type <= 13, kName, "type is outside 1..13");
  require(tx.nonce > 0 && tx.expiryHeight > 0, kName,
          "nonce and expiry height must be positive");
  require(tx.inputLots.size() <= 128 && strictlySorted(tx.inputLots), kName,
          "input lots must be sorted, unique and at most 128");
  if (V1::verifyTransactionSignature(tx)) {
    V1::Transaction changed = tx;
    changed.signature[0] ^= 1U;
    require(!V1::verifyTransactionSignature(changed), kName,
            "a changed signature must not verify");
    changed = tx;
    changed.genesisHash[0] ^= 1U;
    require(!V1::verifyTransactionSignature(changed), kName,
            "a signature must not be valid on another chain");
  }
}

inline void checkV1Rules(const V1::Vote &vote) {
  constexpr const char *kName = "v1 vote";
  require(vote.height > 0 && vote.voteTime > 0, kName,
          "height and time must be positive");
  require(vote.step == 1 || vote.step == 2, kName, "step is outside 1..2");
}

inline void checkV1Rules(const V1::QuorumCertificate &qc) {
  constexpr const char *kName = "v1 quorum certificate";
  require(qc.height > 0 && (qc.step == 1 || qc.step == 2), kName,
          "height or step is out of range");
  require(!qc.votes.empty() && qc.votes.size() <= 9619, kName,
          "vote count is outside 1..9619");
  require(qc.totalWeight > 0 &&
              qc.requiredWeight == qc.totalWeight - (qc.totalWeight - 1) / 3,
          kName, "required weight is not floor(2W/3)+1");
  require(qc.signedWeight >= qc.requiredWeight &&
              qc.signedWeight <= qc.totalWeight,
          kName, "signed weight does not reach quorum");
  for (std::size_t index = 0; index < qc.votes.size(); ++index) {
    const V1::QcVote &vote = qc.votes[index];
    checkV1Rules(V1::certificateVote(qc, vote));
    require(index == 0 ||
                qc.votes[index - 1].validatorId < vote.validatorId,
            kName, "voters must be sorted and unique");
  }
}

inline void checkV1Rules(const V1::BlockBody &body) {
  constexpr const char *kName = "v1 block body";
  require(body.transactions.size() <= 4096 && body.evidence.size() <= 32 &&
              body.systemRecords.size() <= 4096,
          kName, "a list exceeds its cap");
  for (const V1::Transaction &tx : body.transactions) {
    checkV1Rules(tx);
  }
}

inline void checkV1Rules(const V1::Header &header) {
  constexpr const char *kName = "v1 header";
  require(header.time > 0 && header.protocolVersion == 1 &&
              header.ruleSetHash != V1::Digest{},
          kName, "invalid time or active rules");
  require((header.nextProtocolVersion == 1 &&
           header.nextRuleSetHash == header.ruleSetHash) ||
              (header.height > 0 && header.nextProtocolVersion == 2),
          kName, "invalid next rules");
  require(header.height != 0 || header.parentId == V1::Digest{},
          kName, "genesis has a parent");
  require(header.height > 1 || header.parentQcHash == V1::Digest{},
          kName, "genesis and height 1 have no parent QC");
}

// A round authorizes either its own new value or one certified since then.
inline void checkV1Authorization(const V1::Header &header, std::uint64_t round,
                                 const V1::Digest &proposer,
                                 std::optional<std::uint64_t> validRound) {
  require(header.height > 0 &&
              (validRound.has_value()
                   ? header.round <= *validRound && *validRound < round
                   : header.round == round && header.proposer == proposer),
          "v1 proposal", "the round does not authorize this value");
}

inline void checkV1Rules(const V1::SignedProposalHeader &proposal) {
  checkV1Rules(proposal.header);
  checkV1Authorization(proposal.header, proposal.round, proposal.proposer,
                       proposal.validRound);
  require(proposal.validRound.has_value() ==
              (proposal.prevoteQcHash != V1::Digest{}),
          "v1 signed proposal", "valid round and QC hash must come together");
}

// Every container that names a parent must carry its exact certificate.
inline void checkV1Parent(const V1::Header &header,
                          const std::optional<V1::QuorumCertificate> &qc) {
  constexpr const char *kName = "v1 parent certificate";
  require(qc.has_value() == (header.height > 1), kName,
          "only height 1 has no parent certificate");
  if (qc.has_value()) {
    checkV1Rules(*qc);
    require(qc->step == 2 && qc->height + 1 == header.height &&
                qc->blockId == std::optional<V1::Digest>(header.parentId) &&
                qc->chainId == header.chainId &&
                qc->genesisHash == header.genesisHash &&
                V1Primitives::hash("QC", V1::encodeQuorumCertificate(*qc)) ==
                    header.parentQcHash,
            kName, "it is not the certificate that the header commits to");
  }
}

inline void checkV1Commitments(const V1::Header &header,
                               const V1::BlockBody &body) {
  constexpr const char *kName = "v1 header commitments";
  checkV1Rules(header);
  checkV1Rules(body);
  const Bytes bodyBytes = V1::encodeBlockBody(body);
  require(header.bodyBytes == bodyBytes.size() &&
              header.bodyRoot == V1Primitives::hash("BODY", bodyBytes),
          kName, "the header does not commit to its body");
  std::vector<Bytes> transactions;
  for (const V1::Transaction &tx : body.transactions) {
    transactions.push_back(V1::encodeTransaction(tx));
  }
  require(header.txRoot == V1Primitives::merkleRoot("tx", transactions), kName,
          "the transaction root does not match");
}

inline void checkV1Rules(const V1::Proposal &proposal) {
  checkV1Commitments(proposal.header, proposal.body);
  checkV1Parent(proposal.header, proposal.parentQc);
  checkV1Authorization(proposal.header, proposal.round, proposal.proposer,
                       proposal.validRound);
  require(proposal.validRound.has_value() ==
              proposal.validPrevoteQc.has_value(),
          "v1 proposal", "valid round and prevote QC must come together");
  if (proposal.validPrevoteQc.has_value()) {
    checkV1Rules(*proposal.validPrevoteQc);
    require(proposal.validPrevoteQc->step == 1 &&
                proposal.validPrevoteQc->round == *proposal.validRound &&
                proposal.validPrevoteQc->blockId ==
                    std::optional<V1::Digest>(V1::hashHeader(proposal.header)),
            "v1 proposal", "proof of lock does not certify this value");
  }
}

inline void checkV1Rules(const V1::FinalizedArtifact &artifact) {
  checkV1Commitments(artifact.header, artifact.body);
  checkV1Parent(artifact.header, artifact.parentQc);
  std::uint64_t combined = artifact.header.bodyBytes;
  for (const auto &r : artifact.receipts) {
    combined += 88 + 32 * r.effectIds.size();
  }
  require(artifact.receipts.size() <= 8192 && combined <= 2096313,
          "v1 artifact", "insufficient room for certificates and sync");
  checkV1Rules(artifact.finalQc);
  require(artifact.finalQc.step == 2 &&
              artifact.finalQc.round >= artifact.header.round &&
              artifact.finalQc.blockId ==
                  std::optional<V1::Digest>(V1::hashHeader(artifact.header)),
          "v1 finalized artifact", "the final QC is for another block");
}

inline void checkV1Rules(const V1::StateSnapshot &snapshot) {
  constexpr const char *kName = "v1 state snapshot";
  checkV1Rules(snapshot.header);
  require(!snapshot.leaves.empty() && snapshot.header.height > 0 &&
              snapshot.firstIndex < snapshot.leafCount &&
              snapshot.leaves.size() <=
                  snapshot.leafCount - snapshot.firstIndex,
          kName, "the page is outside the state");
  std::vector<Bytes> leaves;
  std::size_t size = 0;
  for (const V1::StateLeaf &leaf : snapshot.leaves) {
    leaves.push_back(V1::encodeStateLeaf(leaf));
    size += leaves.back().size() + 4;
  }
  require(leaves.size() == 1 || size <= 262144, kName,
          "a page with several leaves passes its limit");
  if (snapshot.leaves.size() == snapshot.leafCount) {
    require(snapshot.rangeProof.empty() &&
                snapshot.header.stateRoot ==
                    V1Primitives::merkleRoot("state", leaves),
            kName, "the state root does not match its leaves");
  }
}

inline void checkV1Rules(const V1::NetworkEnvelope &envelope) {
  require(envelope.type >= 1 && envelope.type <= 21, "v1 network envelope",
          "message type is outside 1..21");
  require(envelope.payloadHash ==
              V1Primitives::hash("NET-PAYLOAD", envelope.payloadBytes),
          "v1 network envelope", "the payload hash does not match");
}

// The remaining kinds carry no rule beyond canonical encoding here.
template <typename Other> void checkV1Rules(const Other &) {}

// Decodes any top-level kind. `only` keeps a target on its kind.
inline void checkV1TopLevel(const Bytes &bytes,
                            std::optional<V1::Kind> only = std::nullopt) {
  constexpr const char *kName = "V1CanonicalCodec::decodeTopLevel";
  // The kind is the last two bytes of the eight-byte prefix.
  if (only.has_value() && bytes.size() >= 8 &&
      bytes[7] != static_cast<unsigned char>(*only)) {
    return;
  }
  const auto object = canonical(
      kName, bytes, [&] { return V1::decodeTopLevel(bytes); },
      [](const auto &value) { return V1::encodeTopLevel(value); });

  // Malformed input must never escape the signature checker as an exception.
  const auto gate = decode("V1CanonicalCodec::verifyObjectSignatures",
                           [&] {
                             return V1::verifyObjectSignatures(
                                 bytes,
                                 [](std::uint64_t) {
                                   return static_cast<const V1::ValidatorSet *>(
                                       nullptr);
                                 });
                           });
  require(gate.has_value(), "V1CanonicalCodec::verifyObjectSignatures",
          "the gate must fail closed without throwing");
  if (!object.has_value()) {
    require(!*gate, kName, "the gate passed an undecodable object");
    return;
  }
  if (observer) {
    observed(("V1 kind " + std::to_string(static_cast<unsigned>(object->kind))).c_str());
    if (const auto *tx = std::get_if<V1::Transaction>(&object->object)) {
      observed(("V1 transaction " + std::to_string(tx->type)).c_str());
    }
  }

  require(bytes.size() <= V1Primitives::maxObjectBytes(object->kind), kName,
          "an accepted object exceeds its byte cap");
  std::visit([](const auto &value) { checkV1Rules(value); }, object->object);

  Bytes changed = bytes;
  changed.push_back(0);
  require(!decode(kName, [&] { return V1::decodeTopLevel(changed); }), kName,
          "a trailing byte was accepted");
  changed.resize(bytes.size() - 1);
  require(!decode(kName, [&] { return V1::decodeTopLevel(changed); }), kName,
          "a truncated object was accepted");
}

} // namespace nodo::fuzz

#endif
