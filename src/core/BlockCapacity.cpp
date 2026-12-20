#include "core/BlockCapacity.hpp"

#include "core/TransactionTypePolicy.hpp"
#include "economics/EpochEmissionPolicy.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>

namespace nodo::core {

static_assert(Block::MAX_SERIALIZED_BYTES == BlockCapacity::limits.maxBlockBytes);
static_assert(Transaction::MAX_ENCODED_BYTES == BlockCapacity::limits.maxTxBytes);
static_assert(ProtocolLimits::MAX_SLASHING_EVIDENCE_PER_BLOCK ==
              BlockCapacity::Meter::kMaxEvidencePerBlock);
static_assert(static_cast<unsigned>(TransactionType::COUNT) == 13);

std::size_t BlockCapacity::transactionLimit(std::uint64_t networkLimit) {
  return static_cast<std::size_t>(
      std::min<std::uint64_t>(networkLimit, Meter::kMaxTransactionsPerBlock));
}

bool BlockCapacity::supportsEpoch(std::size_t validators) {
  if (!validators || validators > Meter::kMaxAccountedValidators) return false;
  // The development ledger emits up to two work records, a score and a
  // reward per participant. V1 settles a bounded list in a different codec.
  // Keep one full user slot, its longest action and all slash steps available
  // even if every validator proposes, votes and receives a reward.
  constexpr auto prefix = 8U;
  constexpr auto address = 1U + 20U;
  constexpr auto framing = 4U + prefix + 1U + 32U + 8U + 4U;
  constexpr auto work = framing + prefix + address + 8U + 2U + 64U + 4U + 8U;
  constexpr auto score = framing + prefix + address + 3U * 8U + 1U + 32U + 8U;
  static const auto policy = 4 + economics::EpochEmissionPolicy::developmentDefaultPolicy()
                                    .policyVersion().size();
  const auto reward = framing + prefix + address + 3U * 8U + 1U + 64U + policy;
  const auto summary = framing + prefix + 7U * 8U + 4U + policy + 32U;
  const auto settlementBytes = summary + validators * (2 * work + score + reward);
  const auto settlementRecords = 1 + 4 * validators;
  const auto records = settlementRecords + 2 + Meter::kMaxEvidencePerBlock + 1;
  const auto body = committedFramingBytes() + settlementBytes + framing + limits.maxTxBytes +
                    Meter::kMaxEvidencePerBlock * (framing + Meter::kMaxEvidenceBytes);
  const auto receipts = records * (Meter::kSystemReceiptBytes - 4) + 4 + Meter::kMaxUserReceiptBytes;
  const auto mandatory = settlementBytes +
      settlementRecords * (Meter::kSignatureUnits + Meter::kEffectUnits + Meter::kSystemReceiptBytes) +
      2 * Meter::kRecordUnits + Meter::kValidatorUnits * validators +
      Meter::kMaxEvidencePerBlock * (Meter::kMaxEvidenceBytes + Meter::kEvidenceOverhead +
                                     Meter::kRecordUnits) +
      Meter::kRecordUnits + Meter::kUpgradeRecordBytes - Meter::kRecordBytes;
  return records <= Meter::kMaxSystemRecordsPerBlock && body <= limits.maxBlockBytes &&
         Meter::fitsFinalizedArtifact(body, receipts) &&
         mandatory + limits.maxTxUnits <= limits.maxBlockUnits;
}

std::uint64_t BlockCapacity::nextPrice(const BlockHeader &parent) {
  if (!parent.height) return limits.feePerUnitFloor;
  const auto &work = parent.resources;
  const auto price = Meter::nextBaseFee(work.baseFeePerUnit, work.resourceUnits,
                                         limits.maxBlockUnits, limits.feePerUnitFloor);
  if (!price || !work.resourceUnits)
    throw std::invalid_argument("Missing or invalid metered parent.");
  return *price;
}

bool BlockCapacity::feeCovered(const Transaction &tx, std::uint64_t units,
                               std::uint64_t price, std::uint64_t feeBase) {
  auto parameters = limits;
  parameters.feeBase = feeBase;
  const auto required = Meter::minimumFee(parameters, price, units);
  return required && tx.fee().rawUnits() >= *required;
}

std::size_t BlockCapacity::committedFramingBytes(bool metered) {
  // Both roots have fixed widths. Probe their presence before executing a
  // draft, including when the last selected transaction fills the block.
  static const auto bytes = [] {
    BlockHeader header{};
    header.stateRoot = crypto::Hash256::zero();
    header.receiptsRoot = crypto::Hash256::zero();
    auto writer = serialization::beginObject(serialization::ObjectKind::BLOCK);
    writer.writeString(header.encode());
    return writer.byteString().size();
  }();
  return bytes + (metered ? 3 * sizeof(std::uint64_t) : 0);
}

std::size_t BlockCapacity::nestedBytes(const LedgerRecord &record) {
  return 4 + record.encode().size();
}

std::string BlockCapacity::checkBody(const Block &block, std::uint64_t networkLimit) {
  const auto maxUsers = transactionLimit(networkLimit);
  std::size_t users = 0, proofs = 0, records = 2; // schedule and liveness
  const auto bytes = block.encode().size() +
      (!block.stateRoot() + !block.receiptsRoot()) * crypto::Hash256::SIZE;
  if (!maxUsers || bytes > limits.maxBlockBytes) {
    return "Block capacity exceeded by the committed block size or invalid limits.";
  }
  for (const auto &record : block.records()) {
    if (record.type() == LedgerRecordType::TRANSACTION) {
      if (++users > maxUsers || record.payload().size() > limits.maxTxBytes) {
        return "Block capacity exceeded by the transaction count or size.";
      }
    } else {
      if (record.type() == LedgerRecordType::SLASHING_EVIDENCE &&
          (++proofs > Meter::kMaxEvidencePerBlock ||
           !Meter::evidenceUnits(static_cast<std::uint32_t>(record.payload().size())))) {
        return "Block capacity exceeded by slashing evidence.";
      }
      if (++records > Meter::kMaxSystemRecordsPerBlock) {
        return "Block capacity exceeded by mandatory records.";
      }
    }
  }
  return {};
}

std::optional<std::uint64_t> BlockCapacity::transactionUnits(
    TransactionType type, std::size_t txBytes, std::size_t receiptBytes,
    ExecutedLots lots, std::size_t effects) {
  const auto surcharge = Meter::typeSurcharge(static_cast<std::uint8_t>(type) + 1U);
  if (!surcharge || type >= TransactionType::COUNT || txBytes < 8 ||
      txBytes > limits.maxTxBytes || receiptBytes < 8 ||
      receiptBytes > Meter::kMaxUserReceiptBytes || lots.inputs > Meter::kMaxInputLots ||
      lots.created > Meter::kMaxNewLots || effects > Meter::kMaxEffects) {
    return std::nullopt;
  }
  // Unlike V1, a development receipt includes addresses and touched domain
  // names. Charge the exact encoded size and each committed domain effect.
  const auto units = txBytes + receiptBytes + Meter::kSignatureUnits +
                     Meter::kInputLotUnits * lots.inputs +
                     Meter::kNewLotUnits * lots.created +
                     Meter::kEffectUnits * effects + *surcharge;
  if (units > limits.maxTxUnits) return std::nullopt;
  return units;
}

bool BlockCapacity::charge(const Transaction &tx, const TransactionExecutionResult &result,
                           bool metered) {
  const auto &receipt = result.receipt();
  if (!result.success() || !receipt.applied() || !receipt.isValid() ||
      receipt.transactionId() != tx.id() || receipt.transactionType() != tx.type() ||
      receipt.fee() != tx.fee()) {
    return false;
  }
  if (receipt.resourceUnits()) return false;
  return add(tx, receipt.encode().size() + (metered ? 8 : 0),
             result.executedLots(), receipt.touchedDomains().size());
}

std::optional<std::uint64_t> BlockCapacity::estimate(const Transaction &tx) {
  BlockCapacity meter;
  if (!meter.chargeCached(tx)) return std::nullopt;
  return meter.lastUnits();
}

bool BlockCapacity::chargeCached(const Transaction &tx, bool metered) {
  // A persisted account-based tip carries the receipts root only. For an
  // applied receipt the two accounts and the protocol's domain names are
  // its only variable-width fields. Neither the digest nor the nonce value
  // changes its length. Automatic selection reserves its bounded input
  // window and the two output slots even when change is zero.
  const auto &domains = TransactionTypePolicyRegistry::policyFor(tx.type()).touchedDomains;
  auto writer = serialization::beginObject(serialization::ObjectKind::RECEIPT);
  serialization::writeAccount(writer, tx.fromAddress());
  serialization::writeAccount(writer, tx.toAddress());
  for (const auto &domain : domains) writer.writeString(domain);
  if (metered) writer.writeString("coin_lots");
  constexpr auto fixed = 2 * crypto::Hash256::SIZE + 2 + 4 * 8 + 2 * 4;
  return add(tx, fixed + writer.byteString().size() + (metered ? 8 : 0),
             {metered && !tx.hasExplicitInputCoinLotIds()
                  ? TransactionTypePolicyRegistry::automaticInputs : tx.inputCoinLotIds().size(),
              metered ? 2U : 0U},
             domains.size() + (metered ? 1U : 0U));
}

bool BlockCapacity::add(const Transaction &tx, std::size_t encoded, ExecutedLots lots,
                        std::size_t effects) {
  if (m_transactions.size() >= Meter::kMaxTransactionsPerBlock) return false;
  const auto units = transactionUnits(tx.type(), tx.encode().size(), encoded, lots, effects);
  if (!units) return false;
  m_transactions.push_back(*units);
  m_receiptBytes += 4 + encoded;
  if (tx.type() == TransactionType::GOVERNANCE_EXECUTE) ++m_actions;
  return true;
}

std::optional<std::uint64_t> BlockCapacity::finish(const Block &committed,
                                                    std::size_t validators) const {
  if (!committed.isValid() || committed.isGenesisBlock() || !supportsEpoch(validators))
    return std::nullopt;
  const auto bytes = committed.encode().size();
  // This profile executes schedule, participation, penalties and governance
  // effects without separate wire receipts. Budget a whole system step and
  // its framed receipt for each. Execution records can carry the longest action.
  std::vector<std::uint64_t> system{
      Meter::kRecordUnits, Meter::kRecordUnits + Meter::kValidatorUnits * validators};
  // Development executions have one regular action. Only V1 upgrade
  // records carry a larger payload. Legacy capacity used the worst case.
  system.insert(system.end(), m_actions, Meter::kRecordUnits +
                (committed.metered() ? 0 : Meter::kUpgradeRecordBytes - Meter::kRecordBytes));
  std::vector<std::uint64_t> evidence;
  std::size_t users = 0;
  for (const auto &record : committed.records()) {
    if (record.type() == LedgerRecordType::TRANSACTION) {
      ++users;
      continue;
    }
    if (record.type() == LedgerRecordType::SLASHING_EVIDENCE) {
      const auto units = Meter::evidenceUnits(
          static_cast<std::uint32_t>(record.payload().size()));
      if (!units) return std::nullopt;
      evidence.push_back(*units);
      system.push_back(Meter::kRecordUnits);
    } else {
      system.push_back(nestedBytes(record) + Meter::kSystemReceiptBytes +
                       Meter::kSignatureUnits + Meter::kEffectUnits);
    }
  }
  const auto receipts = m_receiptBytes + system.size() * (Meter::kSystemReceiptBytes - 4);
  if (users != m_transactions.size() || !Meter::fitsFinalizedArtifact(bytes, receipts))
    return std::nullopt;
  return Meter::blockUnits(limits, static_cast<std::uint32_t>(bytes),
                           m_transactions, evidence, system);
}

} // namespace nodo::core
