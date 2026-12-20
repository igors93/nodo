#include "node/V1ValidationContext.hpp"

#include "economics/V1ResourceFee.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"

namespace nodo::node {
namespace {
using Chain = V1ValidationContext;
using Codec = Chain::Codec;
using Bytes = Chain::Bytes;
using Encoding = serialization::V1EncodingPrimitives;

template <class Values, class Encode>
Codec::Digest commitment(std::string_view domain, const Values &values, Encode encode) {
  std::vector<Bytes> encoded;
  for (const auto &v : values) {
    encoded.push_back(encode(v));
  }
  return Encoding::merkleRoot(domain, encoded);
}
} // namespace

Codec::Proposal V1ValidationContext::buildCandidate(
    std::uint64_t round, const std::optional<Codec::QuorumCertificate> &parentQc,
    const std::vector<Codec::Transaction> &transactions,
    const std::vector<Codec::Evidence> &evidence,
    std::vector<Codec::Receipt> *receipts) const {
  auto validator = selectValidator();
  using Meter = economics::V1ResourceFee;
  Execution::require(transactions.size() <= Meter::kMaxTransactionsPerBlock &&
                         evidence.size() <= Meter::kMaxEvidencePerBlock, "B_SIZE");
  Codec::Proposal p;
  auto &h = p.header;
  h = validator.candidate(round, parentQc);
  h.baseFeePerUnit = nextPrice();
  p.round = round;
  p.proposer = h.proposer;
  p.parentQc = parentQc;
  p.body.transactions = transactions;
  p.body.evidence = evidence;
  (void)Codec::validateBlockInputCapacity(m_state.parametersAt(epoch(h.height)), p.body);
  std::vector<Digest> signers;
  if (parentQc) {
    for (const auto &v : parentQc->votes) {
      signers.push_back(v.validatorId);
    }
  }
  std::vector<Execution::Offense> offenses;
  for (const auto &proof : evidence) {
    offenses.push_back(authenticate(proof, h.time));
  }
  auto result = Execution::build(m_state, validatorHistory(), m_genesis, h, p.body, signers, offenses);
  p.body.systemRecords = std::move(result.records);
  h.bodyBytes = static_cast<std::uint32_t>(Codec::encodeBlockBody(p.body).size());
  h.bodyRoot = Codec::hashBlockBody(p.body);
  h.txRoot = commitment("tx", transactions, Codec::encodeTransaction);
  h.evidenceRoot = commitment("evidence", evidence, Codec::encodeEvidence);
  h.receiptRoot = commitment("receipt", result.receipts, Codec::encodeReceipt);
  h.resourceUnits = result.units;
  h.stateRoot = result.state.root();
  h.nextValidatorSetRoot = Codec::hashValidatorSet(result.state.active);
  const auto next = result.state.upgrades.find(Execution::add(h.height, 1));
  if (next != result.state.upgrades.end() && next->second.status == 1) {
    h.nextProtocolVersion = next->second.toVersion;
    h.nextRuleSetHash = next->second.nextRulesHash;
  }
  (void)Codec::encodeProposal(p);
  if (receipts) {
    *receipts = std::move(result.receipts);
  }
  return p;
}

bool RuntimeBlockPipeline::commitCertifiedBlock(
    Chain &chain, const Bytes &proposal, const Bytes &certificate) {
  try {
    const auto p = Codec::decodeProposal(proposal);
    const auto qc = Codec::decodeQuorumCertificate(certificate);
    // A delayed QC may come from a different round for this immutable
    // value. The artifact codec binds its height, block ID and creation round.
    auto receipts = chain.checkProposal(proposal).receipts;
    // Only locally generated receipts go into the record. The same validator
    // authenticates the PRECOMMIT proof and replays it before installation.
    return FinalizedBlockStore::persist(chain, Codec::encodeFinalizedArtifact(
        {p.header, p.body, std::move(receipts), p.parentQc, qc}));
  } catch (const std::exception &e) {
    chain.m_error = e.what();
    return false;
  }
}

} // namespace nodo::node

namespace nodo::consensus {

std::vector<unsigned char> BlockProductionPhase::produce(
    const node::V1ValidationContext &chain, const std::vector<unsigned char> &proposal) {
  using Codec = node::V1ValidationContext::Codec;
  // Verify the signed round first. Rebuild the value using its creation
  // round, which can precede the envelope round on a reproposal.
  if (!chain.verifyProposal(proposal)) {
    return {};
  }
  const auto p = Codec::decodeProposal(proposal);
  const auto value = chain.buildCandidate(p.header.round, p.parentQc,
                                           p.body.transactions, p.body.evidence);
  if (value.header != p.header || value.body != p.body) {
    return {};
  }
  return Codec::encodeHeader(value.header);
}

bool BlockVotingPhase::validateForPrevote(const node::V1ValidationContext &chain,
                                          const std::vector<unsigned char> &proposal) {
  return chain.verifyProposal(proposal);
}

} // namespace nodo::consensus
