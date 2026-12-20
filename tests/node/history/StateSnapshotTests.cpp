#include "../../common/AuthenticatedCheckpointFixture.hpp"
#include "../../common/HashTestSupport.hpp"
#include "../../common/HistoryChainFixture.hpp"
#include "../../common/TestFramework.hpp"

#include "archive/ArchiveSegment.hpp"
#include "config/HistoryParameters.hpp"
#include "core/StateRootCalculator.hpp"
#include "crypto/KeyPair.hpp"
#include "node/FastSyncSnapshotVerifier.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"
#include "node/history/HistoryStore.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/Amount.hpp"

#include <bit>
#include <iostream>

using nodo::test::HistoryChainFixture;
using nodo::test::require;
using namespace nodo;
using namespace nodo::node;

namespace {

const config::HistoryParameters &parameters() {
  static const config::HistoryParameters params =
      config::HistoryParameters::developmentLocal();
  return params;
}

FullProtocolStateSnapshot loadSnapshot(const HistoryChainFixture &chain,
                                       std::uint64_t height) {
  const auto snapshot = HistoryStore(chain.directory())
                            .loadSnapshot(height, parameters().maxSnapshotBytes());
  require(snapshot.has_value(), "snapshot must exist");
  return *snapshot;
}

FinalizedStateCheckpoint loadCheckpoint(const HistoryChainFixture &chain,
                                        std::uint64_t height) {
  const auto checkpoint = HistoryStore(chain.directory()).loadCheckpoint(height);
  require(checkpoint.has_value(), "checkpoint must exist");
  return *checkpoint;
}

// Rebuilds the inner state with a different account set but keeps the
// claimed (blockHash, stateRoot): a classic snapshot-poisoning attempt.
FastSyncSnapshot withAccounts(const FastSyncSnapshot &state,
                              std::vector<core::AccountState> accounts) {
  core::AccountStateView view;
  for (const auto &account : accounts) {
    require(view.putAccount(account), "poisoned account must be well formed");
  }
  return FastSyncSnapshot(state.genesisConfigId(), state.chainId(),
                          state.networkName(), state.blockHeight(),
                          state.blockHash(), state.stateRoot(),
                          core::StateRootCalculator::calculateAccountStateRoot(view).value(),
                          state.protocolDomainDigest(), view.accounts(),
                          state.createdAt(), state.protocolDomains());
}

void requireRejected(const CheckpointVerificationResult &result,
                     CheckpointVerificationStatus expected,
                     const std::string &what) {
  require(result.status() == expected,
          what + ": got " + checkpointVerificationStatusToString(result.status()) +
              " (" + result.reason() + ")");
}

void testRoundTrip(const HistoryChainFixture &chain) {
  const FullProtocolStateSnapshot snapshot = loadSnapshot(chain, 16);
  const std::vector<unsigned char> encoded = snapshot.encode();
  const FullProtocolStateSnapshot decoded =
      FullProtocolStateSnapshot::decode(encoded, parameters().maxSnapshotBytes());
  require(decoded.encode() == encoded, "snapshot must round-trip exactly");
  require(decoded.digest(parameters().snapshotChunkBytes()) ==
              loadCheckpoint(chain, 16).fields().snapshotDigest,
          "snapshot digest must match the checkpoint");
  require(decoded.state().verifiesProtocolStateRoot(),
          "an honest snapshot recomputes its state root");

  const ProtocolReplayState replay = decoded.toReplayState();
  require(replay.stateRoot == chain.artifact(16).block().stateRoot(),
          "restored state root equals the finalized header");
  require(replay.validatorSetHistory.hasSet(16) &&
              replay.validatorSetHistory.hasSet(17) &&
              replay.validatorSetHistory.firstRecordedHeight() ==
                  FullProtocolStateSnapshot::consensusWindowStart(16),
          "restored validator window covers the evidence age");
  require(core::StateRootCalculator::calculateProtocolStateRoot(
              replay.accounts, protocolExecutionDomains(replay.execution)) ==
              replay.stateRoot,
          "re-encoding the restored domains reproduces the state root");

  bool rejected = false;
  try {
    (void)FullProtocolStateSnapshot::decode(encoded, encoded.size() - 1);
  } catch (const std::exception &) {
    rejected = true;
  }
  require(rejected, "a snapshot above the size cap is refused before decoding");
}

template <typename Action>
void mustThrow(Action action, const std::string &message) {
  try {
    action();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(message);
}

void testIncrementalArchiveRoot() {
  ArchiveFrontier frontier;
  std::vector<archive::ArchiveSegmentCommitment> full;
  const auto genesis = HistoryChainFixture::genesis();
  const auto &chainId = genesis.networkParameters().chainId();
  const auto length = parameters().archiveSegmentBlocks();
  const auto piece = parameters().archivePieceBytes();
  require(frontier.root() == archive::ArchiveIndex::root(full), "empty archive root differs");
  // Exercise asymmetric subtrees and every carry through the 64th leaf.
  for (std::uint64_t i = 0; i < 69; ++i) {
    full.emplace_back(chainId, i, i * length + 1, (i + 1) * length, piece, piece, 1,
                      test::testHash("piece-" + std::to_string(i)),
                      test::testHash("last-" + std::to_string(i)));
    frontier.append(full.back());
    const auto bytes = frontier.encode();
    require(frontier.count() == full.size() && frontier.root() == archive::ArchiveIndex::root(full),
            "frontier diverged from the canonical archive tree at count " + std::to_string(i + 1));
    require(bytes.size() == 8U + 32U * static_cast<std::size_t>(std::popcount(i + 1)),
            "frontier must store exactly one root per complete subtree");
    frontier = ArchiveFrontier::decode(bytes);
    require(frontier.encode() == bytes && frontier.root() == archive::ArchiveIndex::root(full),
            "restored frontier changed the tree");
  }
  const auto bytes = frontier.encode();
  mustThrow([&] { frontier.append(full.back()); }, "duplicate archive segment accepted");
  require(frontier.encode() == bytes, "failed append changed the frontier");
  mustThrow([&] { (void)ArchiveFrontier::decode(bytes.substr(0, bytes.size() - 1)); },
            "truncated frontier accepted");
  mustThrow([&] { (void)ArchiveFrontier::decode(bytes + "x"); }, "trailing frontier bytes accepted");
}

// Rebind the chunk digest to isolate consistency checks from plain corruption.
CheckpointVerificationResult verifyRecommitted(const FullProtocolStateSnapshot &snapshot,
                                               const FinalizedStateCheckpoint &original) {
  auto fields = original.fields();
  fields.snapshotDigest = snapshot.digest(parameters().snapshotChunkBytes());
  require(fields.snapshotDigest != original.fields().snapshotDigest, "tamper fixture was unchanged");
  return FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
      snapshot, FinalizedStateCheckpoint(fields, original.quorumCertificate()),
      HistoryChainFixture::genesis(), parameters());
}

void testContinuationSnapshots(const HistoryChainFixture &chain) {
  const auto source = loadSnapshot(chain, 16);
  const auto checkpoint = loadCheckpoint(chain, 16);
  const auto bytes = source.encode();
  const auto limit = parameters().maxSnapshotBytes();
  auto reader = serialization::openObject(serialization::ObjectKind::CONTINUATION_SNAPSHOT,
                                          bytes, static_cast<std::size_t>(limit));
  auto legacy = serialization::beginObject(serialization::ObjectKind::PROTOCOL_STATE_SNAPSHOT);
  legacy.writeString(reader.readString());
  legacy.writeBytes(reader.readBytes());
  mustThrow([&] { (void)FullProtocolStateSnapshot::decode(legacy.bytes(), limit); },
            "legacy kind 313 supplied no epoch or archive state");
  legacy.writeString(reader.readString());
  legacy.writeString(reader.readString());
  reader.requireFullyConsumed();
  mustThrow([&] { (void)FullProtocolStateSnapshot::decode(legacy.bytes(), limit); },
            "legacy kind 313 accepted even with continuation fields");
  auto shortened = bytes;
  shortened.pop_back();
  mustThrow([&] { (void)FullProtocolStateSnapshot::decode(shortened, limit); },
            "truncated continuation snapshot accepted");

  auto wrong = source.archive().encode();
  wrong.back() ^= 1;
  const auto badArchive = [&](const ArchiveFrontier &frontier) {
    const FullProtocolStateSnapshot altered(source.state(), source.consensusWindow(),
                                            source.epoch(), frontier);
    requireRejected(verifyRecommitted(altered, checkpoint), CheckpointVerificationStatus::STATE_MISMATCH,
                    "archive commitment mismatch survived recomputed snapshot digest");
  };
  badArchive(ArchiveFrontier::decode(wrong));
  badArchive(loadSnapshot(chain, 8).archive());

  auto epoch = source.epoch().encode();
  epoch.back() = 0;
  const FullProtocolStateSnapshot noQuorum(source.state(), source.consensusWindow(),
                                           EpochCheckpoint::decode(epoch), source.archive());
  requireRejected(verifyRecommitted(noQuorum, checkpoint),
                  CheckpointVerificationStatus::CONSENSUS_CONTEXT_MISMATCH,
                  "checkpoint accepted an empty quorum at its own height");

  const FullProtocolStateSnapshot stale(source.state(), source.consensusWindow(),
                                        loadSnapshot(chain, 8).epoch(), source.archive());
  requireRejected(verifyRecommitted(stale, checkpoint),
                  CheckpointVerificationStatus::CONSENSUS_CONTEXT_MISMATCH,
                  "participation from an earlier height was accepted");
}

void testSettledScoreCoverage() {
  const auto genesis = HistoryChainFixture::genesis();
  const auto header = test::authenticatedHeader(2 * NODO_VALIDATOR_EPOCH_BLOCKS + 8);
  const auto base = header.replayBase();
  const auto snapshot = FullProtocolStateSnapshot::fromReplayState(
      genesis, header.height(), header.hash(), header.timestamp(), base->state(),
      base->epoch(), base->archive());
  require(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
              snapshot, base->checkpoint(), genesis, parameters()).isAccepted(),
          "valid settled scores must restore");
  const auto raw = base->epoch().encode();
  serialization::CanonicalReader reader(raw);
  const auto version = reader.readUInt8();
  const auto height = reader.readUInt64();
  require(reader.readUInt32() == 1, "expected a single historical validator");
  const auto address = serialization::readAccount(reader);
  const auto score = reader.readUInt8();
  const auto last = reader.readUInt64();
  const auto rounds = reader.readRaw(reader.remaining());
  require(last == 2, "fixture is missing the second settlement");
  const auto replace = [&](const std::string &key, std::uint8_t value, std::uint64_t epoch) {
    serialization::CanonicalWriter writer;
    writer.writeUInt8(version);
    writer.writeUInt64(height);
    writer.writeUInt32(key.empty() ? 0U : 1U);
    if (!key.empty()) {
      serialization::writeAccount(writer, key);
      writer.writeUInt8(value);
      writer.writeUInt64(epoch);
    }
    writer.writeRaw(rounds);
    return EpochCheckpoint::decode(writer.byteString());
  };
  mustThrow([&] { (void)replace("", score, last); }, "missing settlement score accepted");
  mustThrow([&] { (void)replace(address, 101, last); }, "out-of-range score accepted");
  mustThrow([&] { (void)replace(address, score, last + 1); }, "future score accepted");
  const auto foreign = crypto::KeyPair::createDeterministicEd25519KeyPair("score-owner").address().value();
  for (const auto &changed : {replace(address, score, last - 1), replace(foreign, score, last)}) {
    const FullProtocolStateSnapshot forged(snapshot.state(), snapshot.consensusWindow(),
                                           changed, snapshot.archive());
    requireRejected(verifyRecommitted(forged, base->checkpoint()),
                    CheckpointVerificationStatus::CONSENSUS_CONTEXT_MISMATCH,
                    "stale or foreign settlement score passed validation");
  }
}

void testPoisonedSnapshotsAreRejected(const HistoryChainFixture &chain) {
  const config::GenesisConfig genesis = HistoryChainFixture::genesis();
  const FinalizedStateCheckpoint checkpoint = loadCheckpoint(chain, 16);
  const FullProtocolStateSnapshot honest = loadSnapshot(chain, 16);
  require(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
              honest, checkpoint, genesis, parameters())
              .isAccepted(),
          "honest snapshot verifies");

  // 1. Fabricated balance: account root is self-consistent, state root lies.
  std::vector<core::AccountState> accounts = honest.state().accounts();
  require(!accounts.empty(), "fixture has accounts");
  accounts.front() = core::AccountState(
      accounts.front().address(),
      accounts.front().balance() + utils::Amount::fromRawUnits(1),
      accounts.front().nonce());
  const FastSyncSnapshot poisonedState = withAccounts(honest.state(), accounts);
  require(poisonedState.isValid() && !poisonedState.verifiesProtocolStateRoot(),
          "a forged balance passes structure but not the state root");
  requireRejected(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                      FullProtocolStateSnapshot(poisonedState,
                                                honest.consensusWindow(), honest.epoch(), honest.archive()),
                      checkpoint, genesis, parameters()),
                  CheckpointVerificationStatus::STATE_MISMATCH,
                  "forged balance");

  // 2. Extra account minted out of thin air.
  accounts = honest.state().accounts();
  accounts.emplace_back(
      crypto::KeyPair::createDeterministicEd25519KeyPair("minted-from-nothing")
          .address()
          .value(),
      utils::Amount::fromNodo(1000000), 0);
  bool extraRejected = true;
  try {
    extraRejected = !FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                         FullProtocolStateSnapshot(
                             withAccounts(honest.state(), accounts),
                             honest.consensusWindow(), honest.epoch(), honest.archive()),
                         checkpoint, genesis, parameters())
                         .isAccepted();
  } catch (const std::exception &) {
    extraRejected = true;
  }
  require(extraRejected, "an injected account is rejected");

  // 3. Tampered domain payload (supply inflated).
  std::map<std::string, std::string> domains = honest.state().protocolDomains();
  domains["supply"] = SupplyDomainCodec::encode(
      SupplyDomainCodec::decode(domains.at("supply")) +
      utils::Amount::fromNodo(1));
  const FastSyncSnapshot tamperedDomains(
      honest.state().genesisConfigId(), honest.state().chainId(),
      honest.state().networkName(), honest.state().blockHeight(),
      honest.state().blockHash(), honest.state().stateRoot(),
      honest.state().accountRoot(), honest.state().protocolDomainDigest(),
      honest.state().accounts(), honest.state().createdAt(), domains);
  requireRejected(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                      FullProtocolStateSnapshot(tamperedDomains,
                                                honest.consensusWindow(), honest.epoch(), honest.archive()),
                      checkpoint, genesis, parameters()),
                  CheckpointVerificationStatus::STATE_MISMATCH,
                  "inflated supply domain");

  // 4. Validator window that no longer covers the evidence age.
  const core::ValidatorSetHistory &window = honest.consensusWindow();
  const core::ValidatorSetHistory shortened =
      window.windowFrom(window.firstRecordedHeight() + 1);
  requireRejected(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                      FullProtocolStateSnapshot(honest.state(), shortened, honest.epoch(), honest.archive()),
                      checkpoint, genesis, parameters()),
                  CheckpointVerificationStatus::CONSENSUS_CONTEXT_MISMATCH,
                  "shortened validator window");

  // 5. Snapshot from another checkpoint.
  requireRejected(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                      loadSnapshot(chain, 8), checkpoint, genesis, parameters()),
                  CheckpointVerificationStatus::BLOCK_MISMATCH,
                  "snapshot of another height");
}

// Recompute every unauthenticated field a peer controls. A digest and a
// matching state root alone cannot validate an incomplete or stale ledger.
void testRecommittedLotDomains(const HistoryChainFixture &chain) {
  const auto honest = loadSnapshot(chain, 16);
  const auto &state = honest.state();
  const auto genesis = HistoryChainFixture::genesis();
  const auto reject = [&](auto change, const std::string &label) {
    auto domains = state.protocolDomains();
    change(domains);
    serialization::CanonicalWriter digest;
    digest.writeUInt32(static_cast<std::uint32_t>(domains.size()));
    for (const auto &[name, payload] : domains) {
      digest.writeString(name);
      digest.writeString(payload);
    }
    auto summaries = protocolExecutionDomains(ProtocolDomainCodec::decodeState(state.protocolDomains()));
    if (!domains.contains("coin_lots")) summaries.erase("coin_lots");
    else {
      try {
        const auto ledger = MonetaryLots::decode(domains.at("coin_lots"));
        summaries["coin_lots"] = ledger.tree().summary("coin_lots");
      } catch (const std::exception &) {
        summaries["coin_lots"].pop_back();
      }
    }
    const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
        state.accountStateView(), summaries);
    require(root && *root != state.stateRoot(), label + " must change the state root");
    const FastSyncSnapshot forged(
        state.genesisConfigId(), state.chainId(), state.networkName(), state.blockHeight(),
        state.blockHash(), *root, state.accountRoot(),
        crypto::taggedHash("SNAPSHOT/DOMAINS", digest.byteString()), state.accounts(),
        state.createdAt(), domains);
    require(forged.isValid() && !forged.verifiesProtocolStateRoot(&genesis),
            label + " passed ledger authentication");
    const PersistentSnapshotSyncManifest manifest(
        "peer", forged.blockHeight(), forged.blockHash(), *root, forged.digest(), forged.createdAt());
    require(FastSyncSnapshotVerifier::verifyAgainstManifest(forged, genesis, manifest).status() ==
                FastSyncSnapshotVerificationStatus::STATE_ROOT_MISMATCH,
            label + " passed manifest verification");
    const FullProtocolStateSnapshot full(forged, honest.consensusWindow(),
                                         honest.epoch(), honest.archive());
    mustThrow([&] { (void)full.toReplayState(); }, label + " was restored for replay");
  };
  reject([](auto &domains) { domains.erase("coin_lots"); }, "omitted lots");
  reject([](auto &domains) { domains.at("coin_lots").pop_back(); }, "truncated lots");
  reject([&](auto &domains) {
    domains.at("coin_lots") = loadSnapshot(chain, 8).state().protocolDomains().at("coin_lots");
  }, "lots from an earlier checkpoint");
}

void testLegacyFastSyncVerificationRecomputesStateRoot(
    const HistoryChainFixture &chain) {
  // Regression: verifyAgainstManifest used to accept any accounts whose own
  // account root matched, as long as a peer-supplied manifest repeated the
  // genuine block hash and state root.
  const FullProtocolStateSnapshot honest = loadSnapshot(chain, 16);
  std::vector<core::AccountState> accounts = honest.state().accounts();
  accounts.front() = core::AccountState(
      accounts.front().address(),
      accounts.front().balance() + utils::Amount::fromNodo(5),
      accounts.front().nonce());
  const FastSyncSnapshot poisoned = withAccounts(honest.state(), accounts);
  const PersistentSnapshotSyncManifest manifest(
      "malicious-peer", poisoned.blockHeight(), poisoned.blockHash(),
      poisoned.stateRoot(), poisoned.digest(), poisoned.createdAt());
  const FastSyncSnapshotVerificationResult result =
      FastSyncSnapshotVerifier::verifyAgainstManifest(
          poisoned, HistoryChainFixture::genesis(), manifest);
  require(!result.accepted() &&
              result.status() ==
                  FastSyncSnapshotVerificationStatus::STATE_ROOT_MISMATCH,
          "poisoned fast-sync snapshot must be rejected by state root");

  const PersistentSnapshotSyncManifest honestManifest(
      "honest-peer", honest.state().blockHeight(), honest.state().blockHash(),
      honest.state().stateRoot(), honest.state().digest(),
      honest.state().createdAt());
  require(FastSyncSnapshotVerifier::verifyAgainstManifest(
              honest.state(), HistoryChainFixture::genesis(), honestManifest)
              .accepted(),
          "honest fast-sync snapshot still verifies");
}

void testSnapshotsAreDeterministic(const HistoryChainFixture &chain) {
  // Two independent encodings of the same finalized state are identical, so
  // every honest node derives the same snapshot digest.
  const FullProtocolStateSnapshot first = loadSnapshot(chain, 8);
  const FullProtocolStateSnapshot rebuilt(first.state(), first.consensusWindow(), first.epoch(), first.archive());
  require(rebuilt.encode() == first.encode() &&
              rebuilt.consensusContextDigest() == first.consensusContextDigest(),
          "snapshot encoding is deterministic");
}

} // namespace

int main() {
  try {
    HistoryChainFixture chain("snapshot-tests");
    chain.produce(16);
    testRoundTrip(chain);
    testIncrementalArchiveRoot();
    testContinuationSnapshots(chain);
    testSettledScoreCoverage();
    testPoisonedSnapshotsAreRejected(chain);
    testRecommittedLotDomains(chain);
    testLegacyFastSyncVerificationRecomputesStateRoot(chain);
    testSnapshotsAreDeterministic(chain);
    std::cout << "State snapshot tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "State snapshot tests failed: " << error.what() << "\n";
    return 1;
  }
}
