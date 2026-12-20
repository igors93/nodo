#include "../common/VectorFile.hpp"
#include "consensus/V1UpgradeSchedule.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/V1ValidationContext.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"
#include "node/history/StorageMigration.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Chain = nodo::node::V1ValidationContext;
using Codec = Chain::Codec;
using Bytes = Chain::Bytes;
using Digest = Chain::Digest;
using Schedule = nodo::consensus::V1UpgradeSchedule;
using Voting = nodo::consensus::BlockVotingPhase;
using Store = nodo::node::FinalizedBlockStore;
using Migration = nodo::node::StorageMigration;
using Atomic = nodo::storage::AtomicFile;
using Pipeline = nodo::node::RuntimeBlockPipeline;
using Import = nodo::node::PersistentBlockStateSyncApplier;
using Produce = nodo::consensus::BlockProductionPhase;
namespace fs = std::filesystem;
using nodo::test::require;

constexpr std::uint64_t length = 288; // 300 seconds per block, one nominal day.
constexpr std::uint64_t votingHeight = length + 1;
constexpr std::uint64_t executionHeight = 4 * length + 1;
constexpr std::uint64_t activation = 9 * length + 1;
constexpr std::uint64_t fee = 10'000;
constexpr std::uint64_t deposit = 100;
constexpr Codec::PrivateKeyBytes payer{11};
constexpr Codec::PrivateKeyBytes quorumSigner{21};

void checkMigrationPins() {
  const nodo::test::VectorFile vectors(nodo::test::readSpecFile("v1-node-vectors.json"));
  const auto &blocks = vectors.section("blocks", 3);
  nodo::serialization::CanonicalWriter manifest;
  manifest.writeUInt32(5);
  const auto file = [&](std::string_view path, const Bytes &contents) {
    manifest.writeString(path);
    manifest.writeBytes(contents);
  };
  file("genesis", vectors.section("genesis", 1).front().bytes("genesis_hex"));
  file("invalid/forged-state", vectors.section("invalid", 12).front().bytes("artifact_hex"));
  file("valid/block-1", blocks[0].bytes("artifact_hex"));
  file("valid/block-2", blocks[1].bytes("artifact_hex"));
  file("valid/snapshot-2", blocks[1].bytes("snapshot_hex"));
  require(nodo::crypto::taggedHash("RULE-VECTORS", manifest.bytes()).bytes() ==
              Migration::v1VectorsHash() &&
              nodo::crypto::Hash256(Migration::v1SupportedRules()).toHex() ==
                  "427b8a12de7248884500c47e41cf1228c3ac21677e4b44d0db76c054c0ad375e",
          "The storage rehearsal changed an immutable artifact commitment.");
}

Digest validator(const Codec::PrivateKeyBytes &seed) {
  return Codec::deriveValidatorId(Codec::deriveEd25519PublicKey(seed));
}

// Four independently keyed positions. One position holds 70% of the backed
// weight so a single test signature is a strict quorum, including governance.
struct Fixture {
  Codec::Genesis genesis;
  std::map<Digest, Codec::PrivateKeyBytes> signingKeys;
  Codec::ProtocolUpgradeAction upgrade{2, activation, Migration::v1BundleHash(),
                                       Migration::v1VectorsHash(), Migration::v1MigrationHash()};
  Digest rules;

  explicit Fixture(bool supported) {
    if (!supported) upgrade.migrationHash.front() ^= 1;
    rules = Schedule::ruleSetHash(2, upgrade.ruleBundleHash,
                                  upgrade.vectorsHash, upgrade.migrationHash);
    const nodo::test::VectorFile vectors(nodo::test::readSpecFile("v1-node-vectors.json"));
    const auto &record = vectors.section("genesis", 1).front();
    genesis.parameters = Codec::decodeParameterSet(record.bytes("parameters_hex"));
    genesis.parameters.epochLengthBlocks = length;
    genesis.parameters.targetBlockSeconds = 300;
    genesis.parameters.treasuryTimelockEpochs = 1;
    genesis.chainId = "upgrade-test";
    genesis.genesisTime = 1'700'000'000;
    genesis.ruleSetHash = {99};
    const auto key = Codec::deriveEd25519PublicKey(payer);
    const auto owner = Codec::deriveAccountId(key);
    genesis.initialAccounts.push_back(key);
    genesis.initialLots = {{{1}, {1}, owner, fee + deposit, 1},
                           {{2}, {2}, owner, fee, 1},
                           {{3}, {3}, owner, fee, 1}};
    auto &entries = genesis.validators.entries;
    for (unsigned char i = 21; i <= 24; ++i) {
      const Codec::PrivateKeyBytes seed{i};
      const auto id = validator(seed);
      const auto weight = seed == quorumSigner ? 7000U : 1000U;
      genesis.initialLots.push_back({{i}, {i}, owner, weight, 2});
      genesis.initialStakes.push_back({{i}, owner, id, {{i}}});
      entries.push_back({id, owner, Codec::deriveEd25519PublicKey(seed), weight, 2});
      signingKeys.emplace(id, seed);
    }
    std::sort(entries.begin(), entries.end(),
              [](const auto &a, const auto &b) { return a.validatorId < b.validatorId; });
  }

  Chain start() const {
    return {genesis.chainId, Codec::hashGenesis(genesis), genesis.ruleSetHash,
            Codec::encodeGenesis(genesis)};
  }

  std::map<std::uint64_t, Codec::Transaction> transactions() const {
    const auto make = [&](unsigned char nonce, std::uint64_t height,
                          Codec::TransactionPayloadVariant payload) {
      Codec::Transaction tx;
      tx.chainId = genesis.chainId;
      tx.genesisHash = Codec::hashGenesis(genesis);
      tx.type = static_cast<std::uint8_t>(10 + nonce);
      tx.senderKey = Codec::deriveEd25519PublicKey(payer);
      tx.nonce = nonce;
      tx.expiryHeight = height;
      tx.amount = nonce == 1 ? deposit : 0;
      tx.fee = fee;
      tx.inputLots = {{nonce}};
      tx.decodedPayload = std::move(payload);
      tx.signature = Codec::signDomainPreimage(
          "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), payer);
      return tx;
    };
    const auto proposal = make(1, 1, Codec::GovernanceProposePayload{
        4, {41}, {}, {4, upgrade}, 7});
    const auto id = Codec::hashTransaction(proposal);
    const auto vote = make(2, votingHeight,
                           Codec::GovernanceVotePayload{id, 1, validator(quorumSigner)});
    const auto execute = make(3, executionHeight, Codec::GovernanceExecutePayload{id});
    return {{1, proposal}, {votingHeight, vote}, {executionHeight, execute}};
  }

  Bytes signedProposal(Codec::Proposal p) const {
    p.signature = Codec::signDomainPreimage("SIGN/PROPOSAL",
        Codec::encodeProposalUnsignedPreimage(p), signingKeys.at(p.proposer));
    return Codec::encodeProposal(p);
  }
};

Codec::QuorumCertificate certify(const Codec::Header &header) {
  Codec::QuorumCertificate qc{header.chainId, header.genesisHash, header.height,
      header.round, 2, Codec::hashHeader(header), header.validatorSetRoot,
      {{validator(quorumSigner), header.time, {}}}, 10'000, 7000, 6667};
  auto &vote = qc.votes.front();
  vote.signature = Codec::signDomainPreimage(
      "SIGN/VOTE", Codec::encodeVoteUnsignedPreimage(Codec::certificateVote(qc, vote)),
      quorumSigner);
  return qc;
}

void rejectAnnouncement(Chain &chain, const Fixture &fixture, const Codec::Proposal &p,
                        const std::vector<Codec::Receipt> &receipts) {
  // Re-sign and re-certify the changed header so only the authorized schedule
  // can distinguish it from the correct value.
  const auto root = chain.stateRoot();
  const auto qc = certify(p.header);
  const auto forged = Codec::encodeFinalizedArtifact({p.header, p.body, receipts,
                                                      p.parentQc, qc});
  require(Codec::verifyQuorumCertificate(qc, fixture.genesis.validators),
          "tampered header must still have an authentic quorum");
  require(!Voting::validateForPrevote(chain, fixture.signedProposal(p)) &&
              !chain.sync({forged}) && chain.error() == "NEXT_RULES" &&
              chain.nextHeight() == p.header.height && chain.stateRoot() == root,
          "unauthorized upgrade announcement accepted or advanced state");
}

void requireStopped(Chain &chain, const Fixture &fixture, const Bytes &last) {
  require(chain.nextHeight() == activation && !chain.validatorsAt(activation) &&
              chain.validatorsAt(activation - 1),
          "unsupported successor must halt new work and preserve V1 history");
  // A structurally valid V1 continuation signed by the previous electorate
  // must fail version dispatch before executing any of its records.
  auto fallback = Codec::decodeFinalizedArtifact(last);
  const auto parent = fallback.finalQc;
  auto &h = fallback.header;
  h.height = activation;
  h.time += 300;
  h.parentId = parent.blockId.value();
  h.parentQcHash = Codec::hashQuorumCertificate(parent);
  h.nextProtocolVersion = 1;
  h.nextRuleSetHash = h.ruleSetHash;
  fallback.parentQc = parent;
  fallback.finalQc = certify(h);
  Codec::Proposal p;
  p.header = h;
  p.body = fallback.body;
  p.parentQc = parent;
  p.proposer = h.proposer;
  const auto root = chain.stateRoot();
  const auto signedValue = fixture.signedProposal(p);
  const auto artifact = Codec::encodeFinalizedArtifact(fallback);
  const auto certificate = Codec::encodeQuorumCertificate(fallback.finalQc);
  require(!Voting::validateForPrevote(chain, signedValue) &&
              !Pipeline::commitCertifiedBlock(chain, signedValue, certificate) &&
              !Import::importFinalizedBatch(chain, {artifact}) &&
              !Store::persist(chain, artifact) &&
              !chain.sync({artifact}) &&
              chain.error() == "UNSUPPORTED_RULES" &&
              chain.nextHeight() == activation && chain.stateRoot() == root,
          "old-version proposal or sync bypassed activation");
  try {
    (void)chain.buildCandidate(0, parent, {}, {});
  } catch (const std::invalid_argument &e) {
    require(std::string(e.what()) == "UNSUPPORTED_RULES", "unexpected activation error");
    return;
  }
  throw std::runtime_error("V1 production continued through V2 activation");
}

void checkColdHistory(const Chain &chain, const Fixture &fixture,
                      const std::vector<Bytes> &history) {
  require(chain.cachedHeaderCount() == Chain::kHeaderWindow &&
              !chain.finalizedHeader(0) && !chain.finalizedHeader(activation),
          "Only the bounded verified header window should be resident.");
  const auto initial = chain.validatorsAt(1);
  require(initial && *initial == fixture.genesis.validators,
          "The initial electorate must match the pinned genesis.");
  std::size_t epochs = 0;
  for (std::uint64_t height = 1; height < activation; height += length) {
    const auto electorate = chain.validatorsAt(height);
    const auto header = chain.finalizedHeader(height);
    require(electorate && header && Codec::hashValidatorSet(*electorate) ==
                header->validatorSetRoot &&
                chain.cachedValidatorSetCount() <= Chain::kValidatorSetWindow,
            "Historical electorates must match their headers within the cache bound.");
    ++epochs;
  }
  const auto recovered = chain.validatorsAt(1);
  require(epochs > Chain::kValidatorSetWindow && recovered &&
              *recovered == fixture.genesis.validators && *initial == *recovered &&
              chain.cachedValidatorSetCount() <= Chain::kValidatorSetWindow,
          "Eviction must preserve existing handles and recover the original electorate.");
  for (const auto height : {std::uint64_t{1}, votingHeight, executionHeight,
                            activation - Chain::kHeaderWindow - 1}) {
    const auto artifact = Codec::decodeFinalizedArtifact(history.at(height - 1));
    const auto header = chain.finalizedHeader(height);
    require(header && *header == artifact.header,
            "Cold replay must preserve each canonical finalized header.");
    const bool pending = height >= executionHeight;
    Codec::StatusMessage status;
    status.height = height;
    status.blockId = Codec::hashHeader(*header);
    status.qcHash = Codec::hashQuorumCertificate(artifact.finalQc);
    status.setRoot = header->validatorSetRoot;
    status.ruleSetHash = header->ruleSetHash;
    status.nextActivationHeight = pending ? activation : 0;
    status.nextProtocolVersion = pending ? 2 : 1;
    status.nextRuleSetHash = pending ? fixture.rules : header->ruleSetHash;
    require(chain.verifyStatus(status), "Cold history lost QC or upgrade metadata.");
    status.qcHash[0] ^= 1;
    require(!chain.verifyStatus(status), "Cold history accepted a different QC.");
  }
  require(chain.cachedHeaderCount() == Chain::kHeaderWindow,
          "Cold queries must not grow the resident header window.");
}

void checkInterruptedAppend(const Fixture &fixture, const std::vector<Bytes> &history,
                            const fs::path &directory) {
  using nodo::storage::AtomicFile;
  const auto path = directory / "history.v1";
  const auto journal = directory / "history.v1.pending";
  const std::vector<Bytes> batch{history.at(0), history.at(1)};
  static std::string_view stop;
  const auto interrupt = [](std::string_view event, const fs::path &) {
    if (event == stop) throw std::runtime_error("Interrupted V1 append");
  };
  for (const auto step : {"v1.write", "v1.sync", "atomic.remove"}) {
    {
      auto writer = fixture.start();
      Store::reload(writer, directory);
      stop = step;
      AtomicFile::setFaultHookForTesting(interrupt);
      const bool committed = writer.sync(batch);
      AtomicFile::setFaultHookForTesting(nullptr);
      require(!committed && writer.finalizedHeight() == 0 && !writer.sync(batch),
              "Uncertain V1 writer must wait for a fresh replay.");
    }
    const auto complete = AtomicFile::readTextFile(path);
    require(complete.size() == 8 + batch[0].size() + batch[1].size() &&
                fs::exists(journal) == (stop != "atomic.remove"),
            "V1 failure occurred outside the intended publication boundary.");
    if (stop == "v1.write") {
      // Leave a partial frame to check that only the missing suffix is appended.
      fs::resize_file(path, complete.size() - 1);
    }
    for (int restart = 0; restart < 2; ++restart) {
      auto replay = fixture.start();
      Store::reload(replay, directory);
      require(replay.finalizedHeight() == 2 && !fs::exists(journal) &&
                  AtomicFile::readTextFile(path) == complete,
              "V1 restart did not recover the exact batch once.");
    }
    fs::remove(path);
  }
}

void checkInterruptedMigration(const Fixture &fixture, const std::string &original,
                               const fs::path &directory, const Bytes &last) {
  const auto path = directory / "history.v1";
  require(fs::create_directory(directory), "Interruption test must use a fresh directory.");
  Atomic::writeTextFile(path, original);
  static bool interrupted = false;
  {
    auto writer = fixture.start();
    Store::reload(writer, directory);
    Atomic::setFaultHookForTesting([](std::string_view step, const fs::path &file) {
      if (step == "atomic.sync-parent" && file.filename() == "pending.nodo") {
        interrupted = true;
        throw std::runtime_error("Interrupted after publication of the migration journal.");
      }
    });
    const auto result = Migration::migrate(writer);
    Atomic::setFaultHookForTesting(nullptr);
    require(interrupted && !result.success && !Migration::verify(writer).success &&
                Atomic::readTextFile(path) == original,
            "The interrupted migration was visible or changed a signed artifact.");
  }
  const auto journal = directory / "migrations" / "pending.nodo";
  const auto prepared = Atomic::readTextFile(journal);
  {
    auto audit = fixture.start();
    bool rejected = false;
    try {
      Store::reload(audit, directory, Store::V1ReloadMode::VerifyMigration);
    } catch (const std::exception &) {
      rejected = true;
    }
    require(rejected && audit.finalizedHeight() == 0 &&
                Atomic::readTextFile(journal) == prepared &&
                !fs::exists(journal.parent_path() / "current.nodo"),
            "Read-only verification exposed or completed an interrupted migration.");
  }
  auto replay = fixture.start();
  Store::reload(replay, directory);
  const auto recovered = Migration::verify(replay);
  require(recovered.success && recovered.inputRoot.bytes() == replay.stateRoot() &&
              recovered.outputRoot == recovered.inputRoot &&
              Atomic::readTextFile(path) == original,
          "Replay failed to recover the authorized migration.");
  requireStopped(replay, fixture, last);
}

void checkActivation(bool supported) {
  const Fixture fixture(supported);
  auto chain = fixture.start();
  const auto actions = fixture.transactions();
  std::optional<Codec::QuorumCertificate> parent;
  std::shared_ptr<const Codec::Header> first;
  std::vector<Bytes> history;
  for (std::uint64_t h = 1; h < activation; ++h) {
    std::vector<Codec::Transaction> txs;
    if (actions.contains(h)) {
      txs.push_back(actions.at(h));
    }
    std::vector<Codec::Receipt> receipts;
    const auto p = chain.buildCandidate(0, parent, txs, {}, &receipts);
    const bool announce = h == activation - 1;
    require(p.header.height == h && p.header.protocolVersion == 1 &&
                p.header.ruleSetHash == fixture.genesis.ruleSetHash &&
                p.header.nextProtocolVersion == (announce ? 2 : 1) &&
                p.header.nextRuleSetHash ==
                    (announce ? fixture.rules : fixture.genesis.ruleSetHash),
            "wrong upgrade height, version or rule commitment");
    if (h == activation - 2) {
      auto early = p;
      early.header.nextProtocolVersion = 2;
      early.header.nextRuleSetHash = fixture.rules;
      rejectAnnouncement(chain, fixture, early, receipts);
    }
    if (announce) {
      auto forged = p;
      forged.header.nextRuleSetHash.front() ^= 1;
      rejectAnnouncement(chain, fixture, forged, receipts);
      forged.header.nextProtocolVersion = 1;
      forged.header.nextRuleSetHash = fixture.genesis.ruleSetHash;
      rejectAnnouncement(chain, fixture, forged, receipts);
    }
    const auto qc = certify(p.header);
    history.push_back(Codec::encodeFinalizedArtifact({p.header, p.body, receipts,
                                                     p.parentQc, qc}));
    if (actions.contains(h) || announce) {
      require(Voting::validateForPrevote(chain, fixture.signedProposal(p)),
              "governance block failed prevote validation");
    }
    if (!chain.sync({history.back()})) {
      throw std::runtime_error("failed at height " + std::to_string(h) +
                               " with " + chain.error());
    }
    if (h == 1) {
      first = chain.finalizedHeader(1);
    }
    require(chain.cachedHeaderCount() <= Chain::kHeaderWindow,
            "Header window exceeded its capacity during normal sync.");
    parent = qc;
  }
  require(first && *first == Codec::decodeFinalizedArtifact(history.front()).header,
          "Header handles must survive eviction and later commits.");
  checkColdHistory(chain, fixture, history);
  requireStopped(chain, fixture, history.back());
  const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto directory = fs::temp_directory_path() /
                         ("nodo-v1-activation-" + std::to_string(nonce));
  require(fs::create_directory(directory), "fresh activation directory");
  const auto path = directory / "history.v1";
  require(!Migration::migrate(chain).success,
          "In-memory validation must not publish a storage migration.");
  if (!supported) {
    // This variant has a genuine vote, governance decision and old-rule QC.
    // Only the migration commitment differs from the compiled rehearsal.
    {
      auto imported = fixture.start();
      Store::reload(imported, directory);
      require(imported.sync(history), "Failed to import the unknown migration boundary.");
      const auto before = Atomic::readTextFile(path);
      const auto result = Migration::migrate(imported);
      require(!result.success && result.reason.find("UNSUPPORTED_MIGRATION_RULES") !=
                   std::string::npos && !Migration::verify(imported).success &&
                   Atomic::readTextFile(path) == before,
              "An unsupported migration changed finalized history or was accepted.");
      requireStopped(imported, fixture, history.back());
    }
    fs::remove_all(directory);
    return;
  }
  checkInterruptedAppend(fixture, history, directory);
  std::string original;
  {
    auto imported = fixture.start();
    Store::reload(imported, directory);
    require(Store::persist(imported, history.front()), "Initial import failed.");
    const auto priorRoot = imported.stateRoot();
    constexpr auto rollbackHeight = length * (Chain::kValidatorSetWindow + 1);
    static_assert(rollbackHeight > Chain::kHeaderWindow && rollbackHeight < activation);
    std::vector<Bytes> partial(history.begin() + 1, history.begin() + rollbackHeight);
    partial.push_back(history.front());
    require(!imported.sync(partial) && imported.finalizedHeight() == 1 &&
                imported.nextHeight() == 2 &&
                imported.stateRoot() == priorRoot && !imported.finalizedHeader(2) &&
                imported.finalizedHeader(1) && *imported.finalizedHeader(1) == *first,
            "Rollback after eviction must recover exactly the committed prefix.");
    const auto restored = imported.validatorsAt(1);
    require(restored && *restored == fixture.genesis.validators &&
                !imported.validatorsAt(rollbackHeight) &&
                imported.cachedValidatorSetCount() <= Chain::kValidatorSetWindow,
            "Rollback must discard future electorates and recover the genesis set.");
    require(Import::importFinalizedBatch(imported, {history.begin() + 1, history.end() - 1}),
            "historical import failed before upgrade");
    require(!Migration::migrate(imported).success,
            "A scheduled upgrade cannot migrate before the boundary QC.");
    const auto final = Codec::decodeFinalizedArtifact(history.back());
    Codec::Proposal p;
    p.header = final.header;
    p.round = final.header.round;
    p.proposer = final.header.proposer;
    p.body = final.body;
    p.parentQc = final.parentQc;
    auto forged = p;
    forged.header.nextRuleSetHash[0] ^= 1;
    const auto bad = certify(forged.header);
    require(Produce::produce(imported, fixture.signedProposal(forged)).empty() &&
                !Pipeline::commitCertifiedBlock(imported, fixture.signedProposal(forged),
                                                 Codec::encodeQuorumCertificate(bad)) &&
                !Store::persist(imported, Codec::encodeFinalizedArtifact(
                    {forged.header, p.body, final.receipts, p.parentQc, bad})) &&
                imported.nextHeight() == activation - 1, "stored unauthorized successor");
    const auto announcement = fixture.signedProposal(p);
    require(Produce::produce(imported, announcement) == Codec::encodeHeader(p.header) &&
                Pipeline::commitCertifiedBlock(imported, announcement,
                    Codec::encodeQuorumCertificate(final.finalQc)),
            "authorized upgrade failed durable finalization");
    checkColdHistory(imported, fixture, history);
    requireStopped(imported, fixture, history.back());
    original = Atomic::readTextFile(path);
    require(!Migration::verify(imported).success,
            "A valid upgrade announcement was mistaken for an installed migration.");
    const auto result = Migration::migrate(imported);
    require(result.success && !result.actions.empty(), "Storage migration failed: " + result.reason);
    const auto generations = directory / "migrations";
    require(result.actions.size() == 2 && fs::exists(generations / "1.state") &&
                fs::exists(generations / "2.state") && !fs::exists(generations / "pending.nodo"),
            "Both V1 storage generations must be durable.");
    require(result.height == activation - 1 && result.fromVersion == 1 && result.toVersion == 2 &&
                result.sourceRules.bytes() == fixture.genesis.ruleSetHash &&
                result.targetRules.bytes() == fixture.rules &&
                result.inputRoot.bytes() == chain.stateRoot() &&
                result.outputRoot == result.inputRoot && result.supplyRaw == 10'000 + deposit &&
                imported.stateRoot() == chain.stateRoot() && Atomic::readTextFile(path) == original,
            "Page installation changed the old state, governance evidence or live supply.");
    requireStopped(imported, fixture, history.back());
  }
  {
    auto replay = fixture.start();
    Store::reload(replay, directory, Store::V1ReloadMode::VerifyMigration);
    require(replay.stateRoot() == chain.stateRoot() &&
              replay.finalizedHeight() == activation - 1 &&
              replay.finalizedHeader(activation - 1) && chain.finalizedHeader(activation - 1) &&
              *replay.finalizedHeader(activation - 1) ==
                  *chain.finalizedHeader(activation - 1),
          "fresh replay lost the authorized upgrade or changed its state");
    checkColdHistory(replay, fixture, history);
    requireStopped(replay, fixture, history.back());
    const auto installed = Migration::verify(replay);
    const auto repeat = Migration::migrate(replay);
    require(installed.success && installed.outputRoot.bytes() == chain.stateRoot() &&
                repeat.success && repeat.actions.empty() && Atomic::readTextFile(path) == original,
            "Restart did not verify the same migration exactly once.");
    const auto pages = directory / "migrations" / "2.state";
    auto image = Atomic::readTextFile(pages);
    image.back() ^= 1;
    Atomic::writeTextFile(pages, image);
    require(!Migration::verify(replay).success && !Migration::migrate(replay).success &&
                Atomic::readTextFile(pages) == image && Atomic::readTextFile(path) == original,
            "V1 migration silently accepted or replaced a modified proof.");
    image.back() ^= 1;
    Atomic::writeTextFile(pages, image);
    auto changed = original;
    changed.back() ^= 1;
    Atomic::writeTextFile(path, changed);
    require(!Migration::verify(replay).success && !Migration::migrate(replay).success &&
                Atomic::readTextFile(path) == changed,
            "A same-size modification of finalized bytes went undetected.");
  }
  checkInterruptedMigration(fixture, original, directory / "interrupted", history.back());
  auto damaged = fixture.start();
  bool refused = false;
  try {
    Store::reload(damaged, directory);
  } catch (const std::exception &) {
    refused = true;
  }
  require(refused && damaged.finalizedHeight() == 0,
          "A migration bypassed old-rule verification after history damage.");
  fs::remove_all(directory);
}

} // namespace

int main() {
  try {
    checkMigrationPins();
    checkActivation(true);
    checkActivation(false);
    std::cout << "V1 governance activation and replay passed.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "V1 governance activation failed: " << e.what() << '\n';
    return 1;
  }
}
