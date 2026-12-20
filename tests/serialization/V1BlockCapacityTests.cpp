#include "../common/TestFramework.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

// Wire-size fixtures for ADR 0009. The roots, receipt effects and QC signers
// are synthetic. State replay and historical signature checks are separate.
namespace {
using Codec = nodo::serialization::V1CanonicalCodec;
using Primitives = nodo::serialization::V1EncodingPrimitives;
using Bytes = std::vector<unsigned char>;
using nodo::test::require;

const std::string chain(64, 'a');
constexpr std::uint32_t members = Codec::MAX_VALIDATORS;

Codec::Digest id(std::uint32_t n) {
  Codec::Digest result{};
  result[30] = static_cast<unsigned char>(n >> 8);
  result[31] = static_cast<unsigned char>(n);
  return result;
}

Codec::Transaction transaction(bool execute) {
  const auto seed = id(1);
  Codec::Transaction tx;
  tx.chainId = chain;
  tx.type = execute ? 13 : 2;
  tx.senderKey = Codec::deriveEd25519PublicKey(seed);
  tx.nonce = execute ? 1 : 2;
  tx.expiryHeight = 3'000;
  tx.fee = 50'000;
  if (execute) {
    tx.decodedPayload = Codec::GovernanceExecutePayload{id(1)};
    for (std::uint32_t i = 1; i <= 128; ++i) {
      tx.inputLots.push_back(id(i));
    }
  } else {
    tx.decodedPayload = Codec::BurnPayload{};
    tx.amount = 1;
    tx.inputLots.push_back(id(129));
  }
  tx.signature = Codec::signDomainPreimage(
      "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), seed);
  return tx;
}

Codec::Evidence maximumEvidence(std::uint32_t index) {
  const auto seed = id(index);
  Codec::Proposal proposal;
  auto &h = proposal.header;
  h.chainId = chain;
  h.height = 1'440 + index;
  h.time = 1;
  h.ruleSetHash = h.nextRuleSetHash = id(1);
  h.proposer = Codec::deriveValidatorId(Codec::deriveEd25519PublicKey(seed));
  auto sign = [&](std::uint32_t content) {
    h.bodyRoot = id(content);
    proposal.proposer = h.proposer;
    proposal.signature = Codec::signDomainPreimage(
        "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(proposal), seed);
    return Codec::encodeSignedProposalHeader(Codec::signedProposalHeader(proposal));
  };
  return {2, sign(1), sign(2)};
}

Codec::BlockBody settlement() {
  Codec::BlockBody body;
  body.transactions.push_back(transaction(true));
  for (std::uint32_t i = 1; i <= 32; ++i) {
    body.evidence.push_back(maximumEvidence(i));
  }
  std::sort(body.evidence.begin(), body.evidence.end(),
            [](const auto &a, const auto &b) {
              return Codec::hashEvidence(a) < Codec::hashEvidence(b);
            });
  auto &records = body.systemRecords;
  for (const auto &proof : body.evidence) {
    require(Codec::encodeEvidence(proof).size() == 1459,
            "each proof must reach the maximum evidence size");
    records.push_back({1, Codec::hashEvidence(proof), {}, Bytes(32, 1)});
  }
  const Codec::UpgradeScheduleStateValue upgrade{
      1, 2, id(1), id(2), id(3), id(4), {}, 1};
  records.push_back({8, id(1), {}, Codec::encodeStateValue(11, upgrade)});
  records.push_back({6, id(1), {}, Bytes(32, 1)});
  for (std::uint32_t i = 1; i <= 128; ++i) {
    records.push_back({2, id(i), {}, Bytes(32, 1)});
  }
  records.push_back({3, id(1), {}, Bytes(32, 1)});
  records.push_back({10, id(1), {}, Bytes(32, 1)});
  records.push_back({9, id(1), {}, Bytes(32, 1)});
  return body;
}

std::vector<Codec::Receipt> makeReceipts(const Codec::BlockBody &body) {
  std::vector<Codec::Receipt> receipts;
  for (const auto &tx : body.transactions) {
    const bool execute = tx.type == 13;
    Codec::Receipt r;
    r.txOrRecordId = Codec::hashTransaction(tx);
    r.fee = tx.fee;
    // Use the independent encoding limit for the larger user receipt.
    const std::uint32_t effects = execute ? 256 : 3;
    for (std::uint32_t i = 1; i <= effects; ++i) {
      r.effectIds.push_back(id(i));
    }
    r.units = Codec::encodeTransaction(tx).size() + Codec::encodeReceipt(r).size() +
              1024 + 128 * tx.inputLots.size() + 64 * effects +
              (execute ? 1536 : 128);
    receipts.push_back(r);
  }
  for (const auto &record : body.systemRecords) {
    const auto bytes = Codec::encodeSystemRecord(record).size() + 4;
    require(bytes == (record.tag == 8 ? 238U : 105U),
            "system record must include its outer length");
    const auto units = bytes + 124 + 1024 + 64 +
                       (record.tag == 10 ? 128 * members : 0);
    receipts.push_back({Codec::hashSystemRecord(record), units, 0,
                        {record.affectedId}, {}});
  }
  return receipts;
}

Codec::QuorumCertificate certificate(std::uint64_t height, Codec::Digest block) {
  Codec::QuorumCertificate qc;
  qc.chainId = chain;
  qc.height = height;
  qc.step = 2;
  qc.blockId = block;
  qc.totalWeight = qc.signedWeight = members;
  qc.requiredWeight = 2 * members / 3 + 1;
  for (std::uint32_t i = 1; i <= members; ++i) {
    qc.votes.push_back({id(i), 1, {}});
  }
  require(Codec::encodeQuorumCertificate(qc).size() == 218 + members * 108,
          "QC must include its network and every nested vote entry");
  return qc;
}

void checkContainers(Codec::FinalizedArtifact &a, const Codec::ParameterSet &p) {
  auto &h = a.header;
  h.chainId = chain;
  h.height = 2880;
  h.time = 1;
  h.parameterRoot = Codec::hashParameterSet(p);
  h.ruleSetHash = h.nextRuleSetHash = id(1);
  h.parentId = id(2);
  a.parentQc = certificate(h.height - 1, h.parentId);
  h.parentQcHash = Codec::hashQuorumCertificate(*a.parentQc);
  h.bodyBytes = p.maxBlockBytes;
  h.bodyRoot = Codec::hashBlockBody(a.body);
  std::vector<Bytes> tx, evidence, receipts;
  for (const auto &t : a.body.transactions) {
    tx.push_back(Codec::encodeTransaction(t));
  }
  for (const auto &e : a.body.evidence) {
    evidence.push_back(Codec::encodeEvidence(e));
  }
  for (const auto &r : a.receipts) {
    receipts.push_back(Codec::encodeReceipt(r));
  }
  h.txRoot = Primitives::merkleRoot("tx", tx);
  h.evidenceRoot = Primitives::merkleRoot("evidence", evidence);
  h.receiptRoot = Primitives::merkleRoot("receipt", receipts);
  require(Codec::encodeHeader(h).size() == 572, "longest V1 header");
  a.finalQc = certificate(h.height, Codec::hashHeader(h));
  const auto bytes = Codec::encodeFinalizedArtifact(a);
  constexpr auto nestedReceipts = 8280 + (88 + 32 * 3) + 165 * 120;
  require(bytes.size() == 569 + p.maxBlockBytes + 2 * (218 + members * 108) + nestedReceipts &&
              Codec::encodeFinalizedArtifact(Codec::decodeFinalizedArtifact(bytes)) ==
                  bytes,
          "settlement and all receipt and QC framing must fit the final artifact");

  Codec::NetworkEnvelope range;
  range.chainId = chain;
  range.type = 13;
  range.createdAt = 1;
  range.ttlSeconds = 1;
  range.decodedPayload = Codec::BlockRangeResponseMessage{1, {a}};
  range.payloadBytes = Codec::encodeNetworkPayload(range.type, range.decodedPayload);
  range.payloadHash = Primitives::hash("NET-PAYLOAD", range.payloadBytes);
  const auto frame = Codec::encodeNetworkFrame(range);
  require(frame.size() == bytes.size() + 8 + 262 + 4 &&
              Codec::decodeNetworkFrame(frame).payloadBytes == range.payloadBytes,
          "single-block sync adds range, envelope and frame overhead");
}

void testReceiptTransportLimit() {
  // Encoding fixtures, with deliberately large effect vectors. For 267
  // one-input transactions and two system steps the combined size is
  // 470 + 267*(273+88) + payload bytes + 32*effect count.
  Codec::ParameterSet p{
      1440, 60, 100, 262144, 1048576, 16777216, 524288, 1, 1, 100, 1000,
      2, 3333, 2, 2419200, 1814400, 1209600, 30, 500, 500, 2419200};
  Codec::BlockBody body;
  body.systemRecords = {{10, id(1), {}, Bytes(32, 1)},
                        {9, id(2), {}, Bytes(32, 2)}};
  const auto burn = transaction(false);
  for (std::uint32_t i = 1; i <= 267; ++i) {
    auto tx = burn;
    tx.nonce = i;
    tx.inputLots = {id(i)};
    body.transactions.push_back(tx);
  }
  auto &first = body.transactions.front();
  first.amount = 0;
  first.type = 7;
  first.decodedPayload = Codec::ValidatorRegisterPayload{burn.senderKey, id(1)};
  auto receipts = makeReceipts(body);
  std::size_t nested = 2 * 120;
  for (std::size_t i = 0; i < body.transactions.size(); ++i) {
    auto &r = receipts[i];
    r.effectIds.clear();
    const std::uint32_t count = i < 3 ? 235 : 234;
    for (std::uint32_t j = 1; j <= count; ++j) {
      r.effectIds.push_back(id(j));
    }
    const auto size = Codec::encodeReceipt(r).size();
    nested += size - 4;
    r.units = Codec::encodeTransaction(body.transactions[i]).size() + size +
              1024 + 128 + 64 * count + (i == 0 ? 1024 : 128);
  }
  const std::vector<std::uint32_t> outputs(body.transactions.size(), 0);
  require(Codec::encodeBlockBody(body).size() + nested == 2'096'313 &&
              Codec::validateBlockCapacity(p, body, receipts, members, outputs) > 0,
          "actual body and framed receipts must fit the last transport byte");
  // Switch to a 65-byte payload and update the matching meter and ID.
  first.type = 12;
  first.decodedPayload = Codec::GovernanceVotePayload{id(1), 1, id(2)};
  receipts.front().txOrRecordId = Codec::hashTransaction(first);
  receipts.front().units -= 1024 - 512 - 1;
  require(Codec::encodeBlockBody(body).size() + nested == 2'096'314,
          "only one extra transport byte");
  bool rejected = false;
  try {
    (void)Codec::validateBlockCapacity(p, body, receipts, members, outputs);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected, "reject an artifact that could strand singleton sync");

  // Replace a burn with a 62-byte parameter proposal and remove two
  // receipt effects. The aggregate is now one byte below the limit.
  auto &second = body.transactions[1];
  second.type = 11;
  second.amount = 100;
  second.decodedPayload = Codec::GovernanceProposePayload{
      1, id(3), {}, {1, Codec::ParameterChangeAction{1, 2, 3}}, 9};
  auto &receipt = receipts[1];
  receipt.effectIds.resize(receipt.effectIds.size() - 2);
  receipt.txOrRecordId = Codec::hashTransaction(second);
  receipt.units = Codec::encodeTransaction(second).size() +
                  Codec::encodeReceipt(receipt).size() + 1024 + 128 +
                  64 * receipt.effectIds.size() + 768;
  nested = 0;
  for (const auto &r : receipts) nested += Codec::encodeReceipt(r).size() - 4;
  require(Codec::encodeBlockBody(body).size() + nested == 2'096'312 &&
              Codec::validateBlockCapacity(p, body, receipts, members, outputs) > 0,
          "one byte of headroom for singleton sync");
}

void testCapacity() {
  auto longest = transaction(false);
  longest.type = 11;
  longest.amount = 100;
  const Codec::GovernanceAction action{
      4, Codec::ProtocolUpgradeAction{2, 14401, id(1), id(2), id(3)}};
  longest.decodedPayload =
      Codec::GovernanceProposePayload{4, id(4), {}, action, 9};
  longest.signature = Codec::signDomainPreimage(
      "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(longest), id(1));
  require(Codec::encodeTransaction(longest).size() == 428,
          "minimum transaction cap must fit the longest one-input payload");

  Codec::FinalizedArtifact a;
  a.body = settlement();
  a.receipts = makeReceipts(a.body);
  Codec::ParameterSet p{
      1440, 60, 100, 4373, 68407, 5000000, 50000, 1, 1, 100, 1000,
      2, 3333, 2, 2419200, 1814400, 1209600, 30, 500, 500, 2419200};
  require(Codec::encodeTransaction(a.body.transactions.front()).size() == 4373 &&
              Codec::encodeBlockBody(a.body).size() == p.maxBlockBytes,
          "one full user slot plus settlement, 32 proofs, slashes and upgrade");
  // Both transactions spend exact lots with no change outputs.
  const auto total = Codec::validateBlockCapacity(
      p, a.body, a.receipts, members, std::array<std::uint32_t, 1>{0});
  require(total == a.receipts.front().units + 32 * (1459 + 2560) +
                       164 * 1317 + 1450 + 128 * members,
          "charge every record, receipt, proof and liveness entry once");

  // The second transaction leaves slack in both individual transaction
  // checks. Reducing both caps by one now isolates the aggregate limit.
  a.body.transactions.push_back(transaction(false));
  p.maxTxBytes += 273;
  p.maxBlockBytes += 273;
  a.receipts = makeReceipts(a.body);
  constexpr std::array<std::uint32_t, 2> newLots{0, 0};
  a.header.resourceUnits =
      Codec::validateBlockCapacity(p, a.body, a.receipts, members, newLots);
  require(Codec::encodeBlockBody(a.body).size() == p.maxBlockBytes &&
              a.header.resourceUnits == total + a.receipts[1].units,
          "framed one-input burn must fit exactly");
  checkContainers(a, p);
  const auto rejects = [&] {
    try {
      (void)Codec::validateBlockCapacity(p, a.body, a.receipts, members, newLots);
    } catch (const std::invalid_argument &) {
      return true;
    }
    return false;
  };
  --a.receipts.front().units;
  require(rejects(), "understated transaction units must fail");
  ++a.receipts.front().units;
  --a.receipts.back().units;
  require(rejects(), "understated system units must fail");
  ++a.receipts.back().units;
  a.receipts.back().effectIds.front()[0] ^= 1;
  require(rejects(), "receipt must identify its record's affected ID");
  a.receipts.back().effectIds.front()[0] ^= 1;
  const auto last = a.receipts.back();
  a.receipts.pop_back();
  require(rejects(), "receipt count must cover all system records");
  const auto priority = a.body.systemRecords.back();
  a.body.systemRecords.pop_back();
  require(rejects(), "mandatory priority record cannot be omitted");
  a.body.systemRecords.push_back(priority);
  a.receipts.push_back(last);
  require(!rejects(), "restoring the exact-fit block must restore validity");
  --p.maxTxBytes;
  --p.maxBlockBytes;
  require(Codec::decodeParameterSet(Codec::encodeParameterSet(p)) == p,
          "the smaller parameter set must be admissible");
  require(rejects(), "one aggregate byte over must fail");
}
} // namespace

int main() {
  try {
    testCapacity();
    testReceiptTransportLimit();
    std::cout << "V1 block capacity tests passed\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "V1 block capacity tests failed: " << e.what() << '\n';
    return 1;
  }
}
