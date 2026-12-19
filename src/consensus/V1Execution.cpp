#include "consensus/V1Execution.hpp"
#include "economics/V1ResourceFee.hpp"

#include <algorithm>
#include <limits>

namespace nodo::consensus {
namespace {
using Meter = economics::V1ResourceFee;
using Codec = V1Execution::Codec;
using Bytes = V1Execution::Bytes;

const Codec::StateLeaf *lookup(const std::vector<Codec::StateLeaf> &values,
                               std::uint8_t domain, const Bytes &key) {
  const auto target = std::tie(domain, key);
  const auto it = std::lower_bound(
      values.begin(), values.end(), target, [](const auto &item, const auto &id) {
        return std::tie(item.domain, item.key) < id;
      });
  return it != values.end() && std::tie(it->domain, it->key) == target ? &*it : nullptr;
}
} // namespace

V1Execution::V1Execution(const State &initial, const History &sets,
                         const Codec::Genesis &origin, const Codec::Header &block,
                         const std::vector<Digest> &participants,
                         const std::vector<Offense> &proofs)
    : state(initial), history(sets), genesis(origin), header(block),
      signers(participants), offenses(proofs), height(header.height),
      epoch((height - 1) / genesis.parameters.epochLengthBlocks),
      offset((height - 1) % genesis.parameters.epochLengthBlocks), now(header.time),
      params(state.parametersAt(epoch)), boundary(offset + 1 == params.epochLengthBlocks),
      previous(state.leaves()), scheduled(state.parameters), upgrades(state.upgrades) {
  validateStoredVotes();
  for (const auto &[id, lot] : state.lots) {
    if (lot.status == 4) {
      remaining = add(remaining, lot.amount);
    }
  }
  for (const auto &[id, spend] : state.spends) {
    if (spend.executionEpoch == epoch) {
      spent = add(spent, spend.amount);
    }
  }
}

std::int64_t V1Execution::deadline(std::uint64_t duration) const {
  require(now > 0 && duration <= static_cast<std::uint64_t>(
              std::numeric_limits<std::int64_t>::max() - now), "HEIGHT");
  return now + static_cast<std::int64_t>(duration);
}

void V1Execution::credit(const Digest &owner, std::uint64_t amount) {
  auto &balance = state.accounts[owner].available;
  balance = add(balance, amount);
}

V1Execution::Digest V1Execution::output(const Digest &key, const Digest &origin,
                                        const Digest &owner, std::uint64_t amount,
                                        std::uint8_t status, std::int64_t unlock) {
  require(amount && state.lots.emplace(key, Codec::CoinLotStateValue{
      origin, owner, amount, height, status, unlock}).second, "LOT");
  return key;
}

void V1Execution::transactionReceipt(const Codec::Transaction &tx,
                                      std::uint32_t outputs) {
  auto values = state.leaves();
  Codec::Receipt receipt;
  receipt.txOrRecordId = Codec::hashTransaction(tx);
  receipt.fee = tx.fee;
  for (const auto &v : values) {
    const auto *prior = lookup(previous, v.domain, v.key);
    if (!prior || prior->valueBytes != v.valueBytes) {
      Bytes key{v.domain, 0, 0, 0, static_cast<unsigned char>(v.key.size())};
      key.insert(key.end(), v.key.begin(), v.key.end());
      receipt.effectIds.push_back(digest("EFFECT", key));
    }
  }
  const Meter::Parameters limits{params.maxTxBytes, params.maxBlockBytes, params.maxTxUnits,
                                 params.maxBlockUnits, params.feeBase, params.feePerUnit};
  receipt.units = Meter::transactionUnits(
      limits, {tx.type, static_cast<std::uint32_t>(Codec::encodeTransaction(tx).size()),
               static_cast<std::uint32_t>(Codec::encodeReceipt(receipt).size()),
               static_cast<std::uint32_t>(tx.inputLots.size()), outputs,
               static_cast<std::uint32_t>(receipt.effectIds.size())}).value();
  require(tx.fee >= Meter::minimumFee(limits, header.baseFeePerUnit, receipt.units).value(),
          "FEE");
  units = add(units, receipt.units);
  require(units <= 3 * params.maxBlockUnits / 4, "USER_UNITS");
  receipt.postStateRoot = root(values);
  receipts.push_back(std::move(receipt));
  previous = std::move(values);
}

void V1Execution::record(std::uint8_t tag, const Digest &affected,
                         std::uint8_t domain, const Bytes &key, std::uint64_t surcharge) {
  const auto *prior = lookup(previous, domain, key);
  const auto before = prior ? Codec::hashStateValue(prior->valueBytes) : Digest{};
  previous = state.leaves();
  const auto *after = lookup(previous, domain, key);
  require(after != nullptr, "RECORD_KEY");
  appendRecord({tag, affected, before,
                tag == 8 ? after->valueBytes : bytes(Codec::hashStateValue(after->valueBytes))},
               surcharge);
}

void V1Execution::setRecord(const Codec::ValidatorSet &oldSet) {
  previous = state.leaves();
  appendRecord({3, digest("VALIDATOR-SET"), Codec::hashStateValue(Codec::encodeValidatorSet(oldSet)),
                bytes(Codec::hashStateValue(Codec::encodeValidatorSet(state.active)))}, 0);
}

void V1Execution::appendRecord(Codec::SystemRecord record, std::uint64_t surcharge) {
  const auto size = static_cast<std::uint32_t>(4 + Codec::encodeSystemRecord(record).size());
  const auto cost = add(Meter::systemRecordUnits({size, Meter::kSystemReceiptBytes, 1}).value(),
                        surcharge);
  units = add(units, cost);
  require(units <= params.maxBlockUnits, "UNITS");
  receipts.push_back({Codec::hashSystemRecord(record), cost, 0, {record.affectedId},
                      root(previous)});
  records.push_back(std::move(record));
}

void V1Execution::previewTransaction(
    const State &initial, const History &history, const Codec::Genesis &genesis,
    const Codec::Header &h, const Codec::Transaction &tx) {
  require(genesis.parameters.epochLengthBlocks && h.height &&
              tx.chainId == h.chainId && tx.genesisHash == h.genesisHash &&
              Codec::verifyTransactionSignature(tx), "TX_NETWORK");
  const std::vector<Digest> signers;
  const std::vector<Offense> offenses;
  V1Execution preview(initial, history, genesis, h, signers, offenses);
  preview.transaction(tx);
}

V1Execution::Result V1Execution::run(
    const State &initial, const History &history, const Codec::Genesis &genesis,
    const Codec::Header &header, const Codec::BlockBody &body,
    const std::vector<Digest> &signers, const std::vector<Offense> &offenses) {
  auto result = build(initial, history, genesis, header, body, signers, offenses);
  require(result.records == body.systemRecords, "SYSTEM_RECORDS");
  return result;
}

V1Execution::Result V1Execution::build(
    const State &initial, const History &history, const Codec::Genesis &genesis,
    const Codec::Header &header, const Codec::BlockBody &body,
    const std::vector<Digest> &signers, const std::vector<Offense> &offenses) {
  require(header.height && header.time > 0 && genesis.parameters.epochLengthBlocks &&
              initial.parameters.at(0) == genesis.parameters &&
              initial.schedule.lastFinalizedHeight == header.height - 1 &&
              body.evidence.size() == offenses.size(), "CONTEXT");
  V1Execution e(initial, history, genesis, header, signers, offenses);
  require(header.protocolVersion == 1 && header.ruleSetHash == genesis.ruleSetHash &&
              header.chainId == genesis.chainId && header.genesisHash == Codec::hashGenesis(genesis),
          "NETWORK");
  for (const auto &[height, upgrade] : initial.upgrades) {
    require(upgrade.status == 3 || (upgrade.status == 1 && height > header.height), "NETWORK");
  }
  std::uint64_t supply = 0, issued = 0;
  for (const auto &lot : genesis.initialLots) {
    supply = add(supply, lot.amount);
  }
  for (const auto &range : genesis.issuanceRanges) {
    if (e.epoch > range.firstEpoch) {
      const auto n = std::min(e.epoch - 1, range.lastEpoch) - range.firstEpoch + 1;
      std::uint64_t amount = 0;
      require(!__builtin_mul_overflow(n, range.unitsPerEpoch, &amount), "SUPPLY");
      issued = add(issued, amount);
    }
  }
  require(supply == initial.supply.genesis && issued == initial.supply.minted, "SUPPLY");
  require(history.at(e.epoch) == initial.active, "FROZEN_SET");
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
    require(Codec::hashEvidence(proof) == offenses[i].id && proof.kind == offenses[i].kind,
            "EVIDENCE");
    const auto length = static_cast<std::uint32_t>(Codec::encodeEvidence(proof).size());
    e.units = add(e.units, Meter::evidenceUnits(length).value());
  }
  e.slash();
  e.settle();
  e.advance();
  e.state.audit();
  const auto count = std::max(initial.active.entries.size(), e.state.active.entries.size());
  const Codec::BlockBody executed{body.transactions, body.evidence, e.records};
  require(Codec::validateBlockCapacity(e.params, executed, e.receipts,
              static_cast<std::uint32_t>(count), outputs) == e.units, "CAPACITY");
  return {std::move(e.state), std::move(e.receipts), std::move(e.records), e.units};
}

} // namespace nodo::consensus
