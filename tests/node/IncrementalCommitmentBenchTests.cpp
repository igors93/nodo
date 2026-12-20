#include "../common/FundedProtocolFixture.hpp"
#include "../common/DomainTreeReference.hpp"
#include "node/ProtocolDomainCodec.hpp"

#include "core/BlockCapacity.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>

namespace {
using namespace nodo;
namespace funded = test::fundedProtocol;
using test::require;
using utils::Amount;
using Transition = node::ProtocolStateTransition;
using State = node::ProtocolExecutionState;
using Replay = node::ProtocolReplayState;
using Clock = std::chrono::steady_clock;
constexpr std::uint64_t maxOperations = 4096;
constexpr std::uint64_t spent = maxOperations * 20'000;
constexpr std::uint64_t fee = 10'000;
constexpr std::uint64_t initialBalance = 100'000'000;

struct Times {
  std::vector<std::int64_t> samples;
  void add(Clock::time_point start, Clock::time_point finish) {
    samples.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(finish - start).count());
  }
  std::int64_t median() {
    std::sort(samples.begin(), samples.end());
    return samples.at(samples.size() / 2);
  }
};

struct Measurements {
  Times preview, execution, mutation, commitment, proof;
};

// Split the same debit over N transactions. The nonce in each pinned
// genesis compensates for N. Block 9 consumes the last differing change
// lot, so all three measurements start with exactly the same available
// lot, account root, nonce, price, supply, height and signed transaction.
struct Input {
  crypto::Hash256 accountRoot, lotId, transaction;
  Amount supply;
  std::uint64_t price;
  friend bool operator==(const Input &, const Input &) = default;
};

core::Block draft(const config::GenesisConfig &genesis, const core::Blockchain &chain,
                  const Replay &parent, std::size_t count, Amount amount) {
  const crypto::Ed25519SignatureProvider provider;
  const crypto::Signer sender(funded::sender(), provider);
  const auto timestamp = chain.tipTimestamp() + 1;
  auto nonce = parent.accounts.accountOrDefault(sender.address()).nonce();
  std::vector<core::LedgerRecord> records;
  for (std::size_t i = 0; i < count; ++i) {
    const auto tx = core::TransactionBuilder::buildSignedBurn(
        {"nodo_burn", amount, Amount(fee), ++nonce, timestamp}, sender,
        genesis.networkParameters().chainId());
    records.push_back(core::LedgerRecord::fromTransaction(
        tx, crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
        timestamp));
  }
  return core::Block(chain.nextHeight(), chain.tipHash(), std::move(records), timestamp);
}

Replay execute(const config::GenesisConfig &genesis, const core::Block &candidate,
               const Replay &parent, Measurements *timing = nullptr) {
  const auto begin = Clock::now();
  auto tracker = std::make_shared<State>(parent.execution);
  const auto context = Transition::contextFromReplayState(genesis, parent, 0, tracker);
  const auto result = core::StateTransitionEngine::executeBlock(candidate, context);
  const auto done = Clock::now();
  require(result.accepted(), "Authenticated preview failed. " + result.reason());
  if (timing) timing->preview.add(begin, done);
  Replay next;
  next.accounts = result.accountState();
  next.execution = *tracker;
  next.stateRoot = result.stateRoot();
  next.receiptsRoot = result.receiptsRoot();
  next.totalFee = result.totalFee();
  next.receipts = result.receipts();
  next.validatorSetHistory = parent.validatorSetHistory;
  require(node::ValidatorSetSchedule::recordNext(candidate.index(), tracker->validators,
                                                 next.validatorSetHistory, &tracker->staking),
          "Could not advance the authenticated validator set.");
  next.parentHeader = core::Block(candidate.index(), candidate.parent(), candidate.records(),
                                  candidate.timestamp(), result.stateRoot(), result.receiptsRoot(),
                                  result.resources()).header();
  return next;
}

void append(core::Blockchain &chain, const core::Block &candidate, const Replay &next) {
  const auto &header = next.parentHeader.value();
  const auto committed = core::Block(candidate.index(), candidate.parent(), candidate.records(),
                                     candidate.timestamp(), next.stateRoot.value(),
                                     next.receiptsRoot.value(), header.resources);
  chain.addBlock(committed);
  require(chain.tipHash() == header.blockId(), "Committed header differs from preview.");
}

void measureCommitment(const config::GenesisConfig &genesis, const Replay &before,
                       const Replay &after, const core::Block &candidate, Measurements &times) {
  const auto &record = candidate.records().front();
  const auto tx = core::Transaction::decode(record.payload());
  const auto height = candidate.index();
  const auto timestamp = candidate.timestamp();
  auto published = std::make_shared<State>(before.execution);
  auto context = Transition::contextFromReplayState(genesis, before, 0, published);
  auto executor = context.createDomainExecutor();
  const core::TransactionExecutionContext step(before.accounts, height, timestamp,
                                               true, false, true, "", executor.get());
  auto start = Clock::now();
  const auto receipt = core::TransactionExecutionRouter::execute(tx, step);
  const auto executed = Clock::now();
  times.execution.add(start, executed);
  core::BlockCapacity meter;
  require(receipt.success() && meter.charge(tx, receipt) &&
              receipt.receipt().metered(meter.lastUnits()).encode() == after.receipts.at(0).encode(),
          "Routed execution differs from the authenticated receipt.");
  const auto closed = executor->finalizeBlock(receipt.accounts(), tx.fee(), {}, height, timestamp);
  require(closed.applied(), "Direct execution could not settle the fee.");
  executor->publish();

  auto burns = before.execution.burns;
  const auto debit = after.execution.burns.find(tx.id()).value();
  const auto feeBurn =
      after.execution.burns.find(economics::BurnRecord::feeBurnId(height)).value();
  start = Clock::now();
  burns.add(debit);
  burns.add(feeBurn);
  const auto mutated = Clock::now();
  times.mutation.add(start, mutated);
  require(burns == after.execution.burns, "Incremental debits do not match execution.");

  // Measure updating the previous domain commitments. Reusing the already
  // computed post-state here would accidentally time only a cache hit.
  published->encoded = before.execution.encoded;
  start = Clock::now();
  const auto &domains = node::encodeChangedDomains(*published);
  const auto root = core::StateRootCalculator::calculateProtocolStateRoot(closed.accounts(), domains);
  const auto committed = Clock::now();
  times.commitment.add(start, committed);
  require(root == after.stateRoot, "Root from changed domains differs from preview.");
  const auto &summary = *domains.entries().at("burns").bytes;
  const auto key = record.sourceId().toBytes();
  start = Clock::now();
  const auto proof = published->burns.tree().prove(key);
  const auto proved = Clock::now();
  times.proof.add(start, proved);
  require(proof.steps.size() <= 256 && core::DomainTree::verifySummary(
              "burns", key, debit.encode(), summary, proof),
          "Burn proof did not authenticate against the committed domain.");
  const auto &prior = before.execution.burns.tree();
  require(!core::DomainTree::verifySummary("burns", key, debit.encode(), prior.summary("burns"), proof),
          "A burn proof authenticated against an earlier tip.");
}

void checkReplay(const config::GenesisConfig &genesis, const core::Blockchain &chain,
                 const Replay &expected) {
  auto replayed = Transition::replayToTip(genesis, chain, 0);
  require(replayed.stateRoot == expected.stateRoot && replayed.receiptsRoot == expected.receiptsRoot &&
              replayed.accounts.stateRoot() == expected.accounts.stateRoot() &&
              replayed.execution.supply == expected.execution.supply,
          "Genesis replay differs from incremental execution.");
  // Rebuild all rows from the signed event stream, with no shared
  // execution cache. Derive every descriptor by sorting and partitioning
  // raw keys in the standalone reference implementation.
  auto decoded = node::ProtocolDomainCodec::decodeState(
      node::ProtocolDomainCodec::encodeState(replayed.execution));
  auto rebuilt = node::protocolExecutionDomains(decoded);
  auto original = expected.execution;
  for (const auto &[name, tree] : node::executionTrees(decoded)) {
    test::domainReference::Rows entries;
    tree.forEach([&](const auto &key, const auto &value) { entries.emplace(key, value); });
    const auto reference = test::domainReference::replay(entries);
    require(reference.root == node::executionTrees(original).at(name).root(),
            "Independent tree differs from live domain " + name);
    if (name == "@coin_live") continue;
    using test::domainReference::integer;
    rebuilt.at(name) = "NDT018" + integer(name.size(), 4) + name + integer(reference.count) +
                       integer(reference.bytes) + reference.root.toBytes();
  }
  require(core::StateRootCalculator::calculateProtocolStateRoot(replayed.accounts, rebuilt) ==
              expected.stateRoot, "Independent descriptors disagree with the block header.");
  // Force independent key orders and a fresh domain version. This also
  // checks both extremes of the identifier order for the same burn set.
  auto rows = replayed.execution.burns.records();
  for (int order = 0; order < 2; ++order) {
    replayed.execution.burns = economics::BurnHistory(rows);
    replayed.execution.encoded.reset();
    const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
        replayed.accounts, node::encodeChangedDomains(replayed.execution));
    require(root == expected.stateRoot, "Burn insertion order changed the block root.");
    std::reverse(rows.begin(), rows.end());
  }
}

void checkSnapshot(const config::GenesisConfig &genesis, const core::Blockchain &chain,
                   const Replay &parent, const core::Block &candidate, const Replay &expected) {
  using Snapshot = node::FastSyncSnapshot;
  const auto bytes = Snapshot::fromReplayState(genesis, chain.tipHeight(), chain.tipHash(), parent,
                                                chain.tipTimestamp()).encode();
  const auto snapshot = Snapshot::decode(bytes);
  auto execution = snapshot.verifiedExecutionState(&genesis);
  require(execution && snapshot.encode() == bytes && snapshot.stateRoot() == parent.stateRoot &&
              snapshot.blockHash() == chain.tipHash() && snapshot.blockHeight() == chain.tipHeight(),
          "Segmented snapshot did not authenticate the parent block.");
  // The header and validator schedule come from the verified checkpoint.
  // Recover all execution data exclusively from the transported snapshot.
  Replay restored;
  restored.parentHeader = parent.parentHeader;
  restored.validatorSetHistory = parent.validatorSetHistory;
  restored.accounts = snapshot.accountStateView();
  restored.execution = std::move(*execution);
  restored.stateRoot = core::StateRootCalculator::calculateProtocolStateRoot(
      restored.accounts, node::encodeChangedDomains(restored.execution));
  require(restored.stateRoot == parent.stateRoot && restored.execution.burns == parent.execution.burns,
          "Snapshot restore changed the authenticated burn history.");
  const auto resumed = execute(genesis, candidate, restored);
  require(resumed.stateRoot == expected.stateRoot && resumed.receiptsRoot == expected.receiptsRoot &&
              resumed.totalFee == expected.totalFee && resumed.execution.supply == expected.execution.supply &&
              resumed.parentHeader->blockId() == expected.parentHeader->blockId(),
          "The next block differs after a segmented snapshot restart.");

  // Recompute the envelope digest to isolate fragment validation from
  // rejection due to a stale checksum.
  const auto rebuild = [&](const auto &domains) {
    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(domains.size()));
    for (const auto &[name, payload] : domains) {
      writer.writeString(name);
      writer.writeString(payload);
    }
    const auto digest = crypto::taggedHash("SNAPSHOT/DOMAINS", writer.byteString());
    return Snapshot(snapshot.genesisConfigId(), snapshot.chainId(), snapshot.networkName(),
                    snapshot.blockHeight(), snapshot.blockHash(), snapshot.stateRoot(),
                    snapshot.accountRoot(), digest, snapshot.accounts(), snapshot.createdAt(), domains);
  };
  auto domains = snapshot.protocolDomains();
  require(domains.at("@018.0").size() == 64U * 1024U && !domains.at("@018.1").empty() &&
              rebuild(domains).encode() == bytes,
          "Snapshot did not exercise multiple canonical fragments.");
  domains.at("@018.0").at(32U * 1024U) ^= 1;
  require(!rebuild(domains).verifiedExecutionState(&genesis),
          "Snapshot accepted a modified fragment.");
  domains = snapshot.protocolDomains();
  std::swap(domains.at("@018.0"), domains.at("@018.1"));
  require(!rebuild(domains).verifiedExecutionState(&genesis),
          "Snapshot accepted reordered fragments.");
  domains = snapshot.protocolDomains();
  domains.erase("@018.0");
  require(!rebuild(domains).verifiedExecutionState(&genesis),
          "Snapshot accepted a missing fragment.");
  // Preserve the original byte stream but shift one fragment boundary.
  domains = snapshot.protocolDomains();
  auto &first = domains.at("@018.0");
  auto &second = domains.at("@018.1");
  second.insert(second.begin(), first.back());
  first.pop_back();
  require(!rebuild(domains).verifiedExecutionState(&genesis),
          "Snapshot accepted noncanonical fragment sizes.");
}

Input benchmark(std::uint64_t operations) {
  const auto owner = funded::sender().address().value();
  config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), funded::timestamp,
      {config::BootstrapValidatorConfig::funded(funded::validator(), 1, 1'000'000, "fixture")},
      {config::GenesisAccountConfig(owner, Amount(initialBalance), maxOperations - operations)},
      "incremental-burn-test"};
  const auto built = config::GenesisBuilder::build(genesis);
  require(built.built(), built.reason());
  auto chain = built.blockchain();
  auto state = Transition::initialReplayState(genesis);
  for (int i = 0; i < 9; ++i) {
    const auto block = draft(genesis, chain, state, i == 8 ? 1 : operations / 8,
                             Amount(i == 8 ? 10'000 : spent / operations - fee));
    state = execute(genesis, block, state);
    append(chain, block, state);
  }
  const auto available = state.execution.lots.availableIds(owner);
  const auto account = state.accounts.accountOrDefault(owner);
  require(account.balance() == Amount(initialBalance - spent - 20'000) &&
              account.nonce() == maxOperations + 1 && available.size() == 1 &&
              state.execution.burns.size() == operations + 10,
          "Incorrect benchmark funding or operation count.");
  const auto candidate = draft(genesis, chain, state, 1, Amount(1'000));
  Measurements times;
  Replay result;
  for (int i = 0; i < 11; ++i) {
    result = execute(genesis, candidate, state, &times);
    measureCommitment(genesis, state, result, candidate, times);
  }
  if (operations == 256) checkSnapshot(genesis, chain, state, candidate, result);
  append(chain, candidate, result);
  checkReplay(genesis, chain, result);
  const auto &tree = result.execution.burns.tree();
  const auto &id = candidate.records().front().sourceId();
  const auto path = tree.prove(id.toBytes()).steps.size();
  const auto summary = tree.summary("burns");
  require(summary.size() == 63 && tree.lastHashCount() <= 259,
          "Burn commitment exceeded the fixed envelope.");
  std::cout << "operations=" << operations << " summary_bytes=" << summary.size()
            << " proof_steps=" << path << " preview_ns=" << times.preview.median()
            << " execution_ns=" << times.execution.median()
            << " two_burn_updates_ns=" << times.mutation.median()
            << " commitment_ns=" << times.commitment.median() << " proof_ns=" << times.proof.median()
            << '\n';
  return {state.accounts.stateRoot(), available.front(), id, state.execution.supply,
          chain.latestBlock().baseFeePerUnit()};
}
} // namespace

int main() {
  try {
    const auto base = benchmark(16);
    for (const auto size : {256, 4096})
      require(benchmark(size) == base, "Live state or measured operation changed with history.");
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Incremental commitment benchmark failed. " << error.what() << '\n';
    return 1;
  }
}
