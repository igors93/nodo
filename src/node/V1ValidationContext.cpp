#include "node/V1ValidationContext.hpp"

#include "consensus/V1GenesisState.hpp"
#include "economics/V1ResourceFee.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"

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
      m_state(Execution::State::restore(Genesis::derive(m_genesis))) {
  check(m_state.active == m_genesis.validators, "GENESIS_SET");
  m_sets.append(Codec::encodeValidatorSet(m_genesis.validators));
  m_root = m_state.root();
  (void)selectValidator();
}

std::uint64_t V1ValidationContext::nextHeight() const {
  check(m_finalizedHeight != std::numeric_limits<std::uint64_t>::max(), "HEIGHT_OVERFLOW");
  return m_finalizedHeight + 1;
}

std::uint64_t V1ValidationContext::epoch(std::uint64_t height) const {
  return (height - 1) / m_genesis.parameters.epochLengthBlocks;
}

std::size_t V1ValidationContext::cachedHeaderCount() const {
  return static_cast<std::size_t>(std::count_if(
      m_recentHeaders.begin(), m_recentHeaders.end(),
      [](const auto &entry) { return entry != nullptr; }));
}

void V1ValidationContext::appendFinalized(Finalized entry) {
  check(entry.header.height == nextHeight() && !entry.order.empty() &&
            entry.order.size() <= Codec::MAX_VALIDATORS, "HEADER_HISTORY");
  serialization::CanonicalWriter writer;
  writer.writeBytes(Codec::encodeHeader(entry.header));
  writer.writeHash(crypto::Hash256(entry.certificate));
  writer.writeUInt64(entry.pendingHeight);
  writer.writeHash(crypto::Hash256(entry.pendingRules));
  writer.writeUInt32(static_cast<std::uint32_t>(entry.order.size()));
  for (const auto rank : entry.order) {
    writer.writeUInt16(rank);
  }
  const auto height = entry.header.height;
  const auto slot = height % kHeaderWindow;
  auto cached = std::make_shared<const Finalized>(std::move(entry));
  m_headers.append(writer.bytes());
  if (m_firstHeaderHeight == 0) {
    m_firstHeaderHeight = height;
  }
  m_finalizedHeight = height;
  m_recentHeaders[slot] = std::move(cached);
}

std::shared_ptr<const Chain::Finalized>
V1ValidationContext::finalizedAt(std::uint64_t height) const {
  if (!m_firstHeaderHeight || height < m_firstHeaderHeight || height > m_finalizedHeight) {
    return nullptr;
  }
  const auto &cached = m_recentHeaders[height % kHeaderWindow];
  if (cached && cached->header.height == height) {
    return cached;
  }
  // Old queries cannot displace the recent window used by admission. Recheck
  // the position and network in addition to scratch-file integrity.
  serialization::CanonicalReader reader(m_headers.at(height - m_firstHeaderHeight),
      Encoding::maxObjectBytes(Encoding::Kind::HEADER));
  auto entry = std::make_shared<Finalized>();
  entry->header = Codec::decodeHeader(reader.readBytes());
  check(entry->header.height == height && entry->header.chainId == chainId() &&
            entry->header.genesisHash == m_hash &&
            entry->header.ruleSetHash == m_genesis.ruleSetHash, "HEADER_HISTORY");
  entry->certificate = reader.readHash().bytes();
  entry->pendingHeight = reader.readUInt64();
  entry->pendingRules = reader.readHash().bytes();
  const auto count = reader.readCount(2);
  check(count && count <= Codec::MAX_VALIDATORS, "PROPOSER_HISTORY");
  std::vector<bool> seen(count);
  entry->order.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    const auto rank = reader.readUInt16();
    check(rank < count && !seen[rank], "PROPOSER_HISTORY");
    seen[rank] = true;
    entry->order.push_back(rank);
  }
  reader.requireFullyConsumed();
  return entry;
}

std::shared_ptr<const Codec::Header>
V1ValidationContext::finalizedHeader(std::uint64_t height) const {
  const auto entry = finalizedAt(height);
  if (!entry) {
    return nullptr;
  }
  return {entry, &entry->header};
}

Chain::Execution::SetHandle V1ValidationContext::setForEpoch(std::uint64_t index) const {
  if (index >= m_sets.size()) {
    return nullptr;
  }
  if (const auto cached = m_setCache.get(index)) {
    return *cached;
  }
  auto result = std::make_shared<const Codec::ValidatorSet>(
      Codec::decodeValidatorSet(m_sets.at(index)));
  m_setCache.put(index, result);
  return result;
}

Chain::Execution::HistoryView V1ValidationContext::validatorHistory() const {
  return Execution::HistoryView([this](std::uint64_t index) {
    return setForEpoch(index);
  }, m_genesis, m_lineage);
}

Chain::Execution::SetHandle V1ValidationContext::validatorsAt(std::uint64_t height) const {
  if (!height || height > nextHeight() ||
      (height == nextHeight() && height > 1 &&
       finalizedAt(height - 1)->header.nextProtocolVersion != Encoding::kVersion)) {
    return nullptr;
  }
  return setForEpoch(epoch(height));
}

V1ValidationContext::Admission V1ValidationContext::selectValidator() const {
  // Dispatch by the previously executed schedule, never by an incoming prefix.
  // No fallback to ADR 0016 or to V1 at a successor's activation height.
  const auto height = nextHeight();
  const auto set = validatorsAt(height);
  check(!m_storageFailed && set && *set == m_state.active, "UNSUPPORTED_RULES");
  Admission::Context c;
  c.chainId = chainId();
  c.genesisHash = m_hash;
  c.ruleSetHash = m_genesis.ruleSetHash;
  c.genesisTime = m_genesis.genesisTime;
  c.validators = *set;
  c.parameters = m_state.parametersAt(epoch(height));
  c.schedule = m_state.schedule;
  if (const auto parent = finalizedHeader(height - 1)) {
    check(parent->stateRoot == m_root, "PARENT_STATE");
    c.parent = *parent;
    const auto previous = validatorsAt(height - 1);
    check(previous != nullptr, "SET_HISTORY");
    c.parentValidators = *previous;
  }
  auto validator = Admission::create(std::move(c));
  check(validator.has_value(), "UNSUPPORTED_RULES");
  return std::move(*validator);
}

bool V1ValidationContext::verifySnapshot(const Codec::StateSnapshot &page) const {
  return accepts([&] {
    const auto header = finalizedHeader(page.header.height);
    check(header && *header == page.header, "SNAPSHOT_ANCHOR");
    (void)Codec::encodeStateSnapshot(page);
  });
}

bool V1ValidationContext::verifyStatus(const Codec::StatusMessage &s) const {
  const auto entry = finalizedAt(s.height);
  if (!entry) {
    return false;
  }
  const auto &h = entry->header;
  return s.blockId == Codec::hashHeader(h) && s.qcHash == entry->certificate &&
         s.setRoot == h.validatorSetRoot && s.protocolVersion == h.protocolVersion &&
         s.ruleSetHash == h.ruleSetHash && s.nextActivationHeight == entry->pendingHeight &&
         s.nextProtocolVersion == (entry->pendingHeight ? 2 : h.protocolVersion) &&
         s.nextRuleSetHash == (entry->pendingHeight ? entry->pendingRules : h.ruleSetHash);
}

Codec::Header V1ValidationContext::previewHeader() const {
  const auto parent = finalizedHeader(finalizedHeight());
  Codec::Header h;
  h.height = nextHeight();
  h.chainId = chainId();
  h.genesisHash = m_hash;
  h.baseFeePerUnit = nextPrice();
  const auto start = parent ? parent->time : m_genesis.genesisTime;
  check(!m_storageFailed && validatorsAt(h.height) &&
            !__builtin_add_overflow(start, m_state.parametersAt(epoch(h.height)).targetBlockSeconds, &h.time),
        "TX_CONTEXT");
  return h;
}

bool V1ValidationContext::verifyTransaction(const Codec::Transaction &tx) const {
  return accepts([&] {
    Execution::previewTransaction(m_state, validatorHistory(), m_genesis, previewHeader(), tx);
  });
}

Chain::Execution::Offense V1ValidationContext::authenticate(
    const Codec::Evidence &proof, std::int64_t now) const {
  const auto wire = Codec::encodeEvidence(proof);
  const auto id = Codec::hashEvidence(proof);
  // The codec borrows raw pointers for this verification only.
  std::vector<Execution::SetHandle> pinned;
  check(!m_state.evidence.contains(id) &&
            Codec::verifyObjectSignatures(wire, [&](auto h) {
              pinned.push_back(validatorsAt(h));
              return pinned.back().get();
            }),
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
      const auto entry = finalizedAt(h.height);
      check(entry && h.chainId == chainId() && h.genesisHash == m_hash &&
                h.ruleSetHash == entry->header.ruleSetHash && h.parentId == entry->header.parentId &&
                h.validatorSetRoot == entry->header.validatorSetRoot &&
                h.parameterRoot == entry->header.parameterRoot, "EVIDENCE_PARENT");
      const auto &order = entry->order;
      check(!order.empty(), "EVIDENCE_AGE");
      const auto electorate = validatorsAt(h.height);
      check(electorate != nullptr, "SET_HISTORY");
      const auto &members = electorate->entries;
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
                     finalizedAt(offense.height - 1)->header.time;
  check(start > 0 && now >= start &&
            static_cast<std::uint64_t>(now - start) <= m_genesis.parameters.evidenceMaxAgeSeconds,
        "EVIDENCE_AGE");
  return offense;
}

bool V1ValidationContext::verifyEvidence(const Codec::Evidence &proof) const {
  return accepts([&] {
    check(validatorsAt(nextHeight()) && finalizedHeight() != 0, "EVIDENCE_HISTORY");
    // Earliest possible inclusion. Check again with the actual QC-derived time.
    std::int64_t earliest = 0;
    check(!__builtin_add_overflow(finalizedAt(finalizedHeight())->header.time,
                                  m_genesis.parameters.targetBlockSeconds, &earliest),
          "B_TIME");
    (void)authenticate(proof, earliest);
  });
}

std::uint64_t V1ValidationContext::nextPrice() const {
  const auto floor = m_state.parametersAt(epoch(nextHeight())).feePerUnit;
  if (!finalizedHeight()) return floor;
  const auto parent = finalizedHeader(finalizedHeight());
  check(parent && parent->height == finalizedHeight() && parent->stateRoot == m_root,
        "PARENT_STATE");
  const auto price = Meter::nextBaseFee(parent->baseFeePerUnit, parent->resourceUnits,
      m_state.parametersAt(epoch(parent->height)).maxBlockUnits, floor);
  check(price.has_value(), "BASE_FEE");
  return *price;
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
  auto result = Execution::run(m_state, validatorHistory(), m_genesis, h, p.body,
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
  auto &next = validated.result.state;
  entry.pendingHeight = next.pendingUpgradeHeight();
  if (entry.pendingHeight) {
    entry.pendingRules = next.upgrades.at(entry.pendingHeight).nextRulesHash;
  }
  // A boundary block is certified by the old set. Retain it for parent
  // certificates and evidence when the next height starts a new epoch.
  if (epoch(header.height) != epoch(header.height + 1)) {
    check(m_sets.size() == epoch(header.height + 1), "SET_HISTORY");
    m_sets.append(Codec::encodeValidatorSet(next.active));
  }
  appendFinalized(std::move(entry));
  m_state = std::move(next);
  m_root = header.stateRoot;
}

} // namespace nodo::node
