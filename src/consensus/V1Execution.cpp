#include "consensus/V1Execution.hpp"
#include "V1ExecutionIndex.hpp"
#include "consensus/V1GenesisState.hpp"
#include "economics/V1ResourceFee.hpp"

#include <algorithm>
#include <limits>

namespace nodo::consensus {
namespace {
using Meter = economics::V1ResourceFee;
using Codec = V1Execution::Codec;
} // namespace

// Genesis is immutable for a validation context. Authenticate it once and
// retain the exact cumulative issuance at each disjoint range boundary.
// Sparse schedules require the completed prefix plus at most one partial row.
struct V1Execution::HistoryLineage {
  Digest hash;
  std::uint64_t supply = 0;
  std::vector<std::uint64_t> prefix{0};

  explicit HistoryLineage(const Codec::Genesis &g) : hash(Codec::hashGenesis(g)) {
    for (const auto &lot : g.initialLots) supply = add(supply, lot.amount);
    for (const auto &r : g.issuanceRanges) {
      prefix.push_back(add(prefix.back(), product(r.lastEpoch - r.firstEpoch + 1,
                                                 r.unitsPerEpoch)));
    }
  }

  void verifyLots(const State &s, const Codec::Genesis &g) const {
    // Every original coin, including a consumed one, retains its identity.
    // An equal live total cannot authorize reassignment of an allocation.
    for (const auto &key : g.initialAccounts) {
      const auto *account = s.accounts.get(Codec::deriveAccountId(key));
      require(account && account->key == key, "BACKING");
    }
    for (const auto &initial : g.initialLots) {
      const auto *lot = s.lots.get(initial.lotId);
      require(lot && !lot->createdHeight && lot->originId == initial.originId &&
              lot->owner == initial.owner && lot->amount == initial.amount &&
              (lot->status == initial.status || lot->status == 5 ||
               (initial.status == 2 && (lot->status == 3 || lot->status == 6))) &&
              (initial.status == 2 || !lot->unlockTime), "BACKING");
    }
    for (const auto &position : g.initialStakes) {
      const auto *stake = s.stakes.get(position.positionId);
      const auto *validator = s.validators.get(position.validatorId);
      require(stake && stake->owner == position.owner && stake->validatorId == position.validatorId &&
              validator && validator->positionId == position.positionId, "BACKING");
      for (const auto &key : position.lotIds) {
        const auto status = s.lots.at(key).status;
        if (status != 2 && status != 3) continue;
        const auto &list = status == 2 ? stake->lockedLots : stake->unbondingLots;
        require(std::binary_search(list.begin(), list.end(), key), "BACKING");
      }
    }

    // The full audit counts each issuance exactly once, including spent
    // inputs. Verify these actual entries against the pinned schedule,
    // without enumerating an untrusted range of epoch numbers.
    const auto reserve = digest("TREASURY");
    const auto &ranges = g.issuanceRanges;
    const auto length = g.parameters.epochLengthBlocks;
    for (const auto &[key, lot] : s.lots) {
      if (lot.owner != reserve || !lot.createdHeight || key != lot.originId) continue;
      const auto epoch = (lot.createdHeight - 1) / length;
      auto seed = bytes(hash);
      const auto number = u64(epoch);
      seed.insert(seed.end(), number.begin(), number.end());
      const auto it = std::ranges::lower_bound(ranges, epoch, {}, &Codec::IssuanceRange::lastEpoch);
      require(lot.createdHeight % length == 0 && key == digest("ISSUANCE", seed) &&
              it != ranges.end() && it->firstEpoch <= epoch && it->unitsPerEpoch == lot.amount,
              "SUPPLY");
    }
  }

  static std::uint64_t product(std::uint64_t count, std::uint64_t rate) {
    std::uint64_t total = 0;
    require(!__builtin_mul_overflow(count, rate, &total), "SUPPLY");
    return total;
  }

  std::uint64_t issuedBefore(const Codec::Genesis &g, std::uint64_t epoch) const {
    const auto &ranges = g.issuanceRanges;
    const auto it = std::ranges::lower_bound(ranges, epoch, {}, &Codec::IssuanceRange::lastEpoch);
    auto issued = prefix.at(static_cast<std::size_t>(it - ranges.begin()));
    if (it != ranges.end() && epoch > it->firstEpoch)
      issued = add(issued, product(epoch - it->firstEpoch, it->unitsPerEpoch));
    return issued;
  }
};

std::shared_ptr<const V1Execution::HistoryLineage>
V1Execution::indexGenesis(const Codec::Genesis &genesis) {
  return std::make_shared<const HistoryLineage>(genesis);
}

V1Execution::V1Execution(const State &initial, const HistoryView &sets,
                         const Codec::Genesis &origin, const Codec::Header &block,
                         const std::vector<Digest> &participants,
                         const std::vector<Offense> &proofs)
    : state(initial), history(sets), genesis(origin), header(block),
      signers(participants), offenses(proofs), height(header.height),
      epoch((height - 1) / genesis.parameters.epochLengthBlocks),
      offset((height - 1) % genesis.parameters.epochLengthBlocks), now(header.time),
      params(state.parametersAt(epoch)), boundary(offset + 1 == params.epochLengthBlocks),
      scheduled(state.parameters), upgrades(state.upgrades) {
  // A caller can modify the public state tables outside execution. Rebuild
  // from primary data in that case, never from the old secondary indexes.
  const bool current = state.matchesCommitment();
  if (!current) {
    state.audit();
    state.committed.reset();
    state.checkpoint();
  }
  const auto pinned = history.m_origin == &genesis ? history.m_lineage : nullptr;
  const auto allocation = pinned ? pinned : indexGenesis(genesis);
  require(header.genesisHash == allocation->hash, "NETWORK");
  require(state.supply.genesis == allocation->supply &&
          state.supply.minted == allocation->issuedBefore(genesis, epoch), "SUPPLY");
  if (!pinned) {
    // Direct callers lack a node context which validated the allocation.
    // Equal total supply alone would allow reassignment of the original lots.
    const auto originState = V1GenesisState::derive(genesis);
    if (height == 1) require(state.root() == root(originState), "BACKING");
  }
  if (!current || !pinned || state.checkedHistory != pinned) {
    allocation->verifyLots(state, genesis);
    validateStoredVotes();
  }
  state.checkedHistory = pinned;
  remaining = state.index().treasuryBalance;
  if (const auto *amount = state.index().spent.get(epoch)) spent = *amount;
  bodyBytes = Meter::kBodyFramingBytes;
  scheduleSurcharge = state.active.entries.size() * Meter::kValidatorUnits;
  reserveRecord(false, scheduleSurcharge);
  reserveRecord(false);
}

void V1Execution::checkCapacity() const {
  require(bodyBytes <= params.maxBlockBytes &&
              Meter::fitsFinalizedArtifact(bodyBytes, nestedReceiptBytes) &&
              recordCount <= Meter::kMaxSystemRecordsPerBlock, "SIZE");
  require(add(units, reservedUnits) <= params.maxBlockUnits, "UNITS");
}

// Reserve the exact nested record, fee-free receipt and work when the
// obligation becomes known. Set growth is charged at execution of tag 10.
void V1Execution::reserveRecord(bool extended, std::uint64_t surcharge) {
  const auto size = extended ? Meter::kUpgradeRecordBytes : Meter::kRecordBytes;
  ++recordCount;
  bodyBytes = add(bodyBytes, size);
  nestedReceiptBytes = add(nestedReceiptBytes, Meter::kSystemReceiptBytes - 4);
  reservedUnits = add(reservedUnits, add(surcharge,
      Meter::kRecordUnits + size - Meter::kRecordBytes));
  checkCapacity();
}

std::int64_t V1Execution::deadline(std::uint64_t duration) const {
  require(now > 0 && duration <= static_cast<std::uint64_t>(
              std::numeric_limits<std::int64_t>::max() - now), "HEIGHT");
  return now + static_cast<std::int64_t>(duration);
}

void V1Execution::credit(const Digest &owner, std::uint64_t amount) {
  const auto *prior = state.accounts.get(owner);
  auto account = prior ? *prior : Codec::AccountStateValue{};
  account.available = add(account.available, amount);
  state.accounts.insert_or_assign(owner, account);
}

V1Execution::Digest V1Execution::output(const Digest &key, const Digest &origin,
                                        const Digest &owner, std::uint64_t amount,
                                        std::uint8_t status, std::int64_t unlock) {
  require(amount && state.lots.emplace(key, Codec::CoinLotStateValue{
      origin, owner, amount, height, status, unlock}), "LOT");
  return key;
}

void V1Execution::transactionReceipt(const Codec::Transaction &tx,
                                      std::uint32_t outputs, std::uint32_t txBytes) {
  Codec::Receipt receipt;
  receipt.txOrRecordId = Codec::hashTransaction(tx);
  receipt.fee = tx.fee;
  receipt.postStateRoot = state.checkpoint(&receipt.effectIds);
  const Meter::Parameters limits{params.maxTxBytes, params.maxBlockBytes, params.maxTxUnits,
                                 params.maxBlockUnits, params.feeBase, params.feePerUnit};
  require(receipt.effectIds.size() <= Meter::kMaxEffects, "SIZE");
  const auto receiptBytes = static_cast<std::uint32_t>(Codec::encodeReceipt(receipt).size());
  const auto cost = Meter::transactionUnits(
      limits, {tx.type, txBytes, receiptBytes,
               static_cast<std::uint32_t>(tx.inputLots.size()), outputs,
               static_cast<std::uint32_t>(receipt.effectIds.size())});
  require(cost.has_value(), "SIZE");
  receipt.units = *cost;
  const auto fee = Meter::minimumFee(limits, header.baseFeePerUnit, receipt.units);
  require(fee && tx.fee >= *fee, "FEE");
  units = add(units, receipt.units);
  require(units <= 3 * params.maxBlockUnits / 4, "USER_UNITS");
  bodyBytes = add(bodyBytes, txBytes - 4);
  nestedReceiptBytes = add(nestedReceiptBytes, receiptBytes - 4);
  checkCapacity();
  receipts.push_back(std::move(receipt));
}

void V1Execution::record(std::uint8_t tag, const Digest &affected,
                         std::uint8_t domain, const Bytes &key, std::uint64_t surcharge) {
  const auto prior = state.committedValue(domain, key);
  const auto before = prior.empty() ? Digest{} : Codec::hashStateValue(prior);
  const auto postRoot = state.checkpoint();
  const auto after = state.committedValue(domain, key);
  require(!after.empty(), "RECORD_KEY");
  appendRecord({tag, affected, before,
                tag == 8 ? after : bytes(Codec::hashStateValue(after))},
               surcharge, postRoot);
}

void V1Execution::setRecord(const Codec::ValidatorSet &oldSet) {
  const auto postRoot = state.checkpoint();
  appendRecord({3, digest("VALIDATOR-SET"), Codec::hashStateValue(Codec::encodeValidatorSet(oldSet)),
                bytes(Codec::hashStateValue(Codec::encodeValidatorSet(state.active)))},
               0, postRoot);
}

void V1Execution::appendRecord(Codec::SystemRecord record, std::uint64_t surcharge,
                               const Digest &postRoot) {
  const auto size = static_cast<std::uint32_t>(4 + Codec::encodeSystemRecord(record).size());
  const auto base = Meter::systemRecordUnits({size, Meter::kSystemReceiptBytes, 1});
  require(base.has_value(), "SIZE");
  const auto cost = add(*base, surcharge);
  // Epoch-only work depends on the actual state after users and penalties.
  // Each other record already owns its slot from admission or the prefix.
  if (record.tag == 2 || record.tag == 3 || record.tag == 4 || record.tag == 6)
    reserveRecord(false);
  const auto reserved = add(*base, record.tag == 10 ? scheduleSurcharge : 0);
  require(reservedUnits >= reserved, "UNITS");
  reservedUnits -= reserved;
  units = add(units, cost);
  checkCapacity();
  receipts.push_back({Codec::hashSystemRecord(record), cost, 0, {record.affectedId},
                      postRoot});
  records.push_back(std::move(record));
}

void V1Execution::previewTransaction(
    const State &initial, const HistoryView &history, const Codec::Genesis &genesis,
    const Codec::Header &h, const Codec::Transaction &tx) {
  (void)previewTransactions(initial, history, genesis, h, {tx});
}

std::vector<V1Execution::Codec::Receipt> V1Execution::previewTransactions(
    const State &initial, const HistoryView &history, const Codec::Genesis &genesis,
    const Codec::Header &h, const std::vector<Codec::Transaction> &transactions) {
  require(genesis.parameters.epochLengthBlocks && h.height && h.time > 0 &&
              h.chainId == genesis.chainId && initial.parameters.at(0) == genesis.parameters &&
              initial.schedule.lastFinalizedHeight == h.height - 1 &&
              transactions.size() <= Meter::kMaxTransactionsPerBlock, "TX_CONTEXT");
  const std::vector<Digest> signers;
  const std::vector<Offense> offenses;
  V1Execution preview(initial, history, genesis, h, signers, offenses);
  const auto activation = preview.state.pendingUpgradeHeight();
  require(!activation || activation > h.height, "NETWORK");
  for (const auto &tx : transactions) {
    require(tx.chainId == h.chainId && tx.genesisHash == h.genesisHash &&
                Codec::verifyTransactionSignature(tx), "TX_NETWORK");
    preview.transaction(tx);
  }
  return std::move(preview.receipts);
}

V1Execution::Result V1Execution::run(
    const State &initial, const HistoryView &history, const Codec::Genesis &genesis,
    const Codec::Header &header, const Codec::BlockBody &body,
    const std::vector<Digest> &signers, const std::vector<Offense> &offenses) {
  auto result = build(initial, history, genesis, header, body, signers, offenses);
  require(result.records == body.systemRecords, "SYSTEM_RECORDS");
  return result;
}

V1Execution::Result V1Execution::build(
    const State &initial, const HistoryView &history, const Codec::Genesis &genesis,
    const Codec::Header &header, const Codec::BlockBody &body,
    const std::vector<Digest> &signers, const std::vector<Offense> &offenses) {
  require(header.height && header.time > 0 && genesis.parameters.epochLengthBlocks &&
              initial.parameters.at(0) == genesis.parameters &&
              initial.schedule.lastFinalizedHeight == header.height - 1 &&
              body.evidence.size() == offenses.size(), "CONTEXT");
  require(body.transactions.size() <= Meter::kMaxTransactionsPerBlock &&
              body.evidence.size() <= Meter::kMaxEvidencePerBlock &&
              body.systemRecords.size() <= Meter::kMaxSystemRecordsPerBlock,
          "SIZE");
  V1Execution e(initial, history, genesis, header, signers, offenses);
  require(header.protocolVersion == 1 && header.ruleSetHash == genesis.ruleSetHash &&
              header.chainId == genesis.chainId,
          "NETWORK");
  const auto activation = e.state.pendingUpgradeHeight();
  require(!activation || activation > header.height, "NETWORK");
  const auto active = history(e.epoch);
  require(active && *active == initial.active, "FROZEN_SET");
  std::uint64_t proofUnits = 0;
  for (const auto &proof : body.evidence) {
    const auto length = static_cast<std::uint32_t>(Codec::encodeEvidence(proof).size());
    const auto charge = Meter::evidenceUnits(length);
    require(charge.has_value(), "SIZE");
    proofUnits = add(proofUnits, *charge);
    e.reservedUnits = add(e.reservedUnits, *charge);
    e.bodyBytes = add(e.bodyBytes, length - 4);
    e.reserveRecord(false); // Every proof produces a slash, even at zero loss.
  }
  std::vector<std::uint32_t> outputs;
  std::set<Digest> ids;
  for (const auto &tx : body.transactions) {
    require(tx.chainId == header.chainId && tx.genesisHash == header.genesisHash, "NETWORK");
    require(Codec::verifyTransactionSignature(tx), "AUTH");
    require(ids.insert(Codec::hashTransaction(tx)).second, "DUPLICATE");
    const auto before = e.state.lots.size();
    e.transaction(tx);
    outputs.push_back(static_cast<std::uint32_t>(e.state.lots.size() - before));
  }
  for (std::size_t i = 0; i < offenses.size(); ++i) {
    const auto &proof = body.evidence[i];
    const auto &offense = offenses[i];
    const auto encoded = Codec::encodeEvidence(proof);
    require(digest("EVIDENCE", encoded) == offense.id && proof.kind == offense.kind &&
            offense.height && offense.height < header.height, "EVIDENCE");
    // The pair is canonical and names a single signer. Never let a caller
    // direct a valid proof to another position or choose another epoch's weight.
    if (proof.kind == 1) {
      const auto vote = Codec::decodeVote(proof.firstSignedObject);
      require(vote.validatorId == offense.validator && vote.height == offense.height &&
              vote.chainId == header.chainId && vote.genesisHash == header.genesisHash,
              "EVIDENCE");
    } else {
      const auto p = Codec::decodeSignedProposalHeader(proof.firstSignedObject);
      require(p.proposer == offense.validator && p.header.height == offense.height &&
              p.header.chainId == header.chainId && p.header.genesisHash == header.genesisHash,
              "EVIDENCE");
    }
    if (history.m_origin != &genesis || !history.m_lineage) {
      const auto past = history((offense.height - 1) / e.params.epochLengthBlocks);
      require(past && Codec::verifyObjectSignatures(encoded, [&](std::uint64_t h) {
        return h == offense.height ? past.get() : nullptr;
      }), "EVIDENCE");
    }
  }
  require(e.reservedUnits >= proofUnits, "UNITS");
  e.reservedUnits -= proofUnits;
  e.units = add(e.units, proofUnits);
  e.slash();
  e.settle();
  e.advance();
  // Each checkpoint has already reconciled all modified ledger entries,
  // supply and backing links. Verify the two schedule records together.
  e.state.auditMembership();
  require(!e.reservedUnits && e.records.size() == e.recordCount, "SYSTEM_RECORDS");
  const auto count = std::max(initial.active.entries.size(), e.state.active.entries.size());
  const Codec::BlockBody executed{body.transactions, body.evidence, e.records};
  require(Codec::validateBlockCapacity(e.params, executed, e.receipts,
              static_cast<std::uint32_t>(count), outputs) == e.units, "CAPACITY");
  return {std::move(e.state), std::move(e.receipts), std::move(e.records), e.units};
}

} // namespace nodo::consensus
