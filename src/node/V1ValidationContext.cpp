#include "node/V1ValidationContext.hpp"

#include "consensus/V1GenesisState.hpp"
#include "economics/V1ResourceFee.hpp"

#include <algorithm>
#include <limits>

namespace nodo::node {

namespace {
using Chain = V1ValidationContext;
using Codec = Chain::Codec;
using Encoding = serialization::V1EncodingPrimitives;
using Genesis = consensus::V1GenesisState;
using Meter = economics::V1ResourceFee;

void check(bool ok, std::string_view code) {
  Chain::Execution::require(ok, code);
}

Codec::Genesis pinnedGenesis(const std::string &chain, const Codec::Digest &hash,
                            const Codec::Digest &rules, const Chain::Bytes &bytes) {
  auto g = Codec::decodeGenesis(bytes);
  check(g.chainId == chain && g.ruleSetHash == rules && Codec::hashGenesis(g) == hash,
        "GENESIS_NETWORK");
  return g;
}

template <class Check> bool accepts(Check verify) {
  try {
    verify();
    return true;
  } catch (const std::exception &) {
    return false;
  }
}
} // namespace

V1ValidationContext::V1ValidationContext(
    const std::string &chain, const Digest &hash, const Digest &rules, const Bytes &genesis)
    : m_genesis(pinnedGenesis(chain, hash, rules, genesis)), m_hash(hash),
      m_state(Execution::State::restore(Genesis::derive(m_genesis))),
      m_sets{{0, m_genesis.validators}} {
  check(m_state.active == m_genesis.validators, "GENESIS_SET");
  m_root = m_state.root();
  (void)selectValidator();
}

std::uint64_t V1ValidationContext::epoch(std::uint64_t height) const {
  return (height - 1) / m_genesis.parameters.epochLengthBlocks;
}

const Codec::Header *V1ValidationContext::finalizedHeader(std::uint64_t height) const {
  return height && height < nextHeight() ? &m_headers.at(height - 1).header : nullptr;
}

const Codec::ValidatorSet *V1ValidationContext::validatorsAt(std::uint64_t height) const {
  if (!height || height > nextHeight() ||
      (height == nextHeight() && !m_headers.empty() &&
       m_headers.back().header.nextProtocolVersion != Encoding::kVersion)) {
    return nullptr;
  }
  const auto it = m_sets.find(epoch(height));
  return it == m_sets.end() ? nullptr : &it->second;
}

V1ValidationContext::Admission V1ValidationContext::selectValidator() const {
  // Dispatch by the previously executed schedule, never by an incoming prefix.
  // No fallback to ADR 0016 or to V1 at a successor's activation height.
  const auto height = nextHeight();
  const auto *set = validatorsAt(height);
  check(!m_storageFailed && set && *set == m_state.active, "UNSUPPORTED_RULES");
  Admission::Context c;
  c.chainId = chainId();
  c.genesisHash = m_hash;
  c.ruleSetHash = m_genesis.ruleSetHash;
  c.genesisTime = m_genesis.genesisTime;
  c.validators = *set;
  c.parameters = m_state.parametersAt(epoch(height));
  c.schedule = m_state.schedule;
  if (const auto *parent = finalizedHeader(height - 1)) {
    check(parent->stateRoot == m_root, "PARENT_STATE");
    c.parent = *parent;
    c.parentValidators = m_sets.at(epoch(height - 1));
  }
  auto validator = Admission::create(std::move(c));
  check(validator.has_value(), "UNSUPPORTED_RULES");
  return std::move(*validator);
}

bool V1ValidationContext::verifySnapshot(const Codec::StateSnapshot &page) const {
  return accepts([&] {
    const auto *header = finalizedHeader(page.header.height);
    check(header && *header == page.header, "SNAPSHOT_ANCHOR");
    (void)Codec::encodeStateSnapshot(page);
  });
}

bool V1ValidationContext::verifyStatus(const Codec::StatusMessage &s) const {
  const auto *h = finalizedHeader(s.height);
  if (!h) {
    return false;
  }
  const auto &entry = m_headers.at(s.height - 1);
  return s.blockId == Codec::hashHeader(*h) && s.qcHash == entry.certificate &&
         s.setRoot == h->validatorSetRoot && s.protocolVersion == h->protocolVersion &&
         s.ruleSetHash == h->ruleSetHash && s.nextActivationHeight == entry.pendingHeight &&
         s.nextProtocolVersion == (entry.pendingHeight ? 2 : h->protocolVersion) &&
         s.nextRuleSetHash == (entry.pendingHeight ? entry.pendingRules : h->ruleSetHash);
}

bool V1ValidationContext::verifyTransaction(const Codec::Transaction &tx) const {
  return accepts([&] {
    const auto *parent = finalizedHeader(nextHeight() - 1);
    Codec::Header h;
    h.height = nextHeight();
    h.chainId = chainId();
    h.genesisHash = m_hash;
    h.baseFeePerUnit = nextPrice();
    const auto start = parent ? parent->time : m_genesis.genesisTime;
    check(!m_storageFailed && validatorsAt(h.height) &&
              !__builtin_add_overflow(start, m_genesis.parameters.targetBlockSeconds, &h.time),
          "TX_CONTEXT");
    Execution::previewTransaction(m_state, m_sets, m_genesis, h, tx);
  });
}

Chain::Execution::Offense V1ValidationContext::authenticate(
    const Codec::Evidence &proof, std::int64_t now) const {
  const auto wire = Codec::encodeEvidence(proof);
  const auto id = Codec::hashEvidence(proof);
  check(!m_state.evidence.contains(id) &&
            Codec::verifyObjectSignatures(wire, [this](auto h) { return validatorsAt(h); }),
        "EVIDENCE_AUTH");
  Execution::Offense offense{id, {}, 0, proof.kind};
  if (proof.kind == 1) {
    const auto v = Codec::decodeVote(proof.firstSignedObject);
    check(v.chainId == chainId() && v.genesisHash == m_hash, "VOTE_NETWORK");
    offense.validator = v.validatorId;
    offense.height = v.height;
  } else {
    for (const auto *object : {&proof.firstSignedObject, &proof.secondSignedObject}) {
      const auto p = Codec::decodeSignedProposalHeader(*object);
      const auto &h = p.header;
      const auto *canonical = finalizedHeader(h.height);
      check(canonical && h.chainId == chainId() && h.genesisHash == m_hash &&
                h.ruleSetHash == canonical->ruleSetHash && h.parentId == canonical->parentId &&
                h.validatorSetRoot == canonical->validatorSetRoot &&
                h.parameterRoot == canonical->parameterRoot, "EVIDENCE_PARENT");
      const auto &order = m_headers.at(h.height - 1).order;
      check(!order.empty(), "EVIDENCE_AGE");
      const auto &members = m_sets.at(epoch(h.height)).entries;
      const auto authorized = [&](std::uint64_t round) {
        return members.at(order.at(round % order.size())).validatorId;
      };
      check(authorized(p.round) == p.proposer && authorized(h.round) == h.proposer,
            "EVIDENCE_PROPOSER");
      offense.validator = p.proposer;
      offense.height = h.height;
    }
  }
  check(finalizedHeader(offense.height) != nullptr, "EVIDENCE_HEIGHT");
  const auto start = offense.height == 1 ? m_genesis.genesisTime :
                     m_headers.at(offense.height - 2).header.time;
  check(start > 0 && now >= start &&
            static_cast<std::uint64_t>(now - start) <= m_genesis.parameters.evidenceMaxAgeSeconds,
        "EVIDENCE_AGE");
  return offense;
}

bool V1ValidationContext::verifyEvidence(const Codec::Evidence &proof) const {
  return accepts([&] {
    check(validatorsAt(nextHeight()) && !m_headers.empty(), "EVIDENCE_HISTORY");
    // Earliest possible inclusion. Check again with the actual QC-derived time.
    std::int64_t earliest = 0;
    check(!__builtin_add_overflow(m_headers.back().header.time,
                                  m_genesis.parameters.targetBlockSeconds, &earliest),
          "B_TIME");
    (void)authenticate(proof, earliest);
  });
}

std::uint64_t V1ValidationContext::nextPrice() const {
  auto price = m_state.parametersAt(epoch(nextHeight())).feePerUnit;
  if (const auto *parent = finalizedHeader(nextHeight() - 1)) {
    price = Meter::nextBaseFee(parent->baseFeePerUnit, parent->resourceUnits,
        m_state.parametersAt(epoch(parent->height)).maxBlockUnits, price).value();
  }
  return price;
}

Chain::Execution::Result V1ValidationContext::execute(
    const Codec::Proposal &p, const Admission::Result &admission) const {
  check(admission.outcome == Admission::Outcome::ADMITTED, Admission::name(admission.outcome));
  const auto &h = p.header;
  check(h.baseFeePerUnit == nextPrice(), "BASE_FEE");
  std::vector<Execution::Offense> offenses;
  for (const auto &proof : p.body.evidence) {
    offenses.push_back(authenticate(proof, admission.time));
  }
  auto result = Execution::run(m_state, m_sets, m_genesis, h, p.body,
                               admission.parentSigners, offenses);
  const auto next = result.state.upgrades.find(Execution::add(h.height, 1));
  const bool activate = next != result.state.upgrades.end() && next->second.status == 1;
  check(h.nextProtocolVersion == (activate ? next->second.toVersion : Encoding::kVersion) &&
            h.nextRuleSetHash == (activate ? next->second.nextRulesHash : m_genesis.ruleSetHash),
        "NEXT_RULES");
  check(h.nextValidatorSetRoot == Codec::hashValidatorSet(result.state.active), "NEXT_SET");
  check(h.resourceUnits == result.units, "UNITS");
  std::vector<Bytes> receipts;
  for (const auto &receipt : result.receipts) {
    receipts.push_back(Codec::encodeReceipt(receipt));
  }
  check(Encoding::merkleRoot("receipt", receipts) == h.receiptRoot, "RECEIPT_ROOT");
  check(result.state.root() == h.stateRoot, "STATE_ROOT");
  return result;
}

Chain::Execution::Result V1ValidationContext::checkProposal(const Bytes &bytes) const {
  auto validator = selectValidator();
  const auto admission = validator.admit(bytes);
  check(admission.outcome == Admission::Outcome::ADMITTED, Admission::name(admission.outcome));
  return execute(Codec::decodeProposal(bytes), admission);
}

bool V1ValidationContext::verifyProposal(const Bytes &bytes) const {
  return accepts([&] { (void)checkProposal(bytes); });
}

V1ValidationContext::Validated V1ValidationContext::checkArtifact(const Bytes &bytes) const {
  auto validator = selectValidator();
  auto a = Codec::decodeFinalizedArtifact(bytes);
  const auto admission = validator.admitFinalized(a);
  Codec::Proposal p;
  p.header = a.header;
  p.body = std::move(a.body);
  auto result = execute(p, admission);
  check(result.receipts == a.receipts, "RECEIPTS");
  return {a.header, Codec::hashQuorumCertificate(a.finalQc), std::move(result), validator.order()};
}

void V1ValidationContext::apply(Validated validated) {
  const auto &header = validated.header;
  Finalized entry{header, validated.certificate, 0, {}, std::move(validated.order)};
  for (const auto &[height, upgrade] : validated.result.state.upgrades) {
    if (upgrade.status == 1) {
      entry.pendingHeight = height;
      entry.pendingRules = upgrade.nextRulesHash;
    }
  }
  auto &next = validated.result.state;
  // A boundary block is certified by the old set. Retain it for parent
  // certificates and evidence when the next height starts a new epoch.
  if (epoch(header.height) != epoch(header.height + 1)) {
    check(m_sets.emplace(epoch(header.height + 1), next.active).second, "SET_HISTORY");
  }
  m_headers.push_back(std::move(entry));
  m_state = std::move(next);
  m_root = header.stateRoot;
}

void V1ValidationContext::discardExpiredOrders() noexcept {
  // Only signed-proposal evidence needs historical proposer permutations.
  // Valid block times increase. Keep the inclusive age boundary, and never
  // discard orders while a batch can still roll back to an earlier time.
  if (m_headers.empty()) {
    return;
  }
  const auto now = m_headers.back().header.time;
  while (m_firstOrder < m_headers.size()) {
    const auto start = m_firstOrder == 0 ? m_genesis.genesisTime
                                         : m_headers[m_firstOrder - 1].header.time;
    if (now <= start || static_cast<std::uint64_t>(now - start) <=
                            m_genesis.parameters.evidenceMaxAgeSeconds) {
      break;
    }
    std::vector<std::uint16_t>().swap(m_headers[m_firstOrder++].order);
  }
}

} // namespace nodo::node
