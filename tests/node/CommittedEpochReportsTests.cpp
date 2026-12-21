#include "../common/HistoryChainFixture.hpp"
#include "../../src/node/FinalizationWorker.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ChainAuditor.hpp"
#include "node/CommittedEpochReports.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/FinalizedSupplyAudit.hpp"
#include "node/FinalizedTreasuryAudit.hpp"
#include "node/NodeDaemon.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/AtomicFile.hpp"

#include <asio.hpp>
#include <filesystem>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace nodo;
using namespace nodo::node;
using test::HistoryChainFixture;
using test::require;
using storage::AtomicFile;

using ReportPair = std::pair<std::string, std::string>;

ReportPair reports(const HistoryChainFixture &fixture) {
  const auto directory = fixture.directory();
  return {AtomicFile::readTextFile(directory.epochMonetaryReportPath()),
          AtomicFile::readTextFile(directory.epochTreasuryReportPath())};
}

void audit(const HistoryChainFixture &fixture) {
  fixture.run({"chain", "audit", "--data-dir", fixture.path().string()}, "strict CLI audit");
}

p2p::PeerInfo peer() {
  asio::io_context io;
  asio::ip::tcp::acceptor probe(io, {asio::ip::address_v4::loopback(), 0});
  return {HistoryChainFixture::peerId(),
          "127.0.0.1:" + std::to_string(probe.local_endpoint().port()),
          HistoryChainFixture::genesis().networkParameters().protocolVersion(),
          0, HistoryChainFixture::kBaseTimestamp};
}

void finalizeThroughDaemon(const HistoryChainFixture &fixture) {
  const auto genesis = fixture.genesis();
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  NodeDaemonConfig settings;
  settings.orchestratorConfig = NodeOrchestratorConfig(
      genesis, fixture.directory(), peer(), validator.address().value(), 0, "127.0.0.1",
      1000, genesis.networkParameters().maxTransactionsPerBlock(), false);
  NodeDaemon daemon(settings, policy, provider);
  daemon.setLocalSigner(crypto::Signer(validator, provider));
  daemon.setLocalNodeIdentity(
      crypto::KeyPair::createDeterministicEd25519KeyPair("epoch-report-daemon"));
  const auto start = daemon.start();
  require(start.running(), start.reason);
  const auto &chain = daemon.orchestrator().runtime().blockchain();
  const auto height = chain.nextHeight();
  const auto now = HistoryChainFixture::timestampFor(height) + 30;
  fixture.run({"tx", "submit", "--data-dir", fixture.path().string(),
               "--timestamp", std::to_string(now)}, "daemon transfer");
  for (int tick = 0; tick < 8 && chain.tipHeight() < height; ++tick) {
    daemon.tick(now + tick);
  }
  require(chain.tipHeight() == height, "Daemon did not finalize the transfer.");
  daemon.stop();
}

void syncToTip(const HistoryChainFixture &source, const HistoryChainFixture &target) {
  const auto local = peer();
  const auto load = RuntimeStateLoader::loadFromDataDirectory(
      target.directory(), target.genesis(), local);
  require(load.loaded(), load.reason());
  auto runtime = load.runtime();
  const auto now = HistoryChainFixture::timestampFor(source.height()) + 120;
  const auto &manifest = load.manifest();
  PersistentSyncCheckpoint cursor(
      PersistentSyncCheckpoint::SCHEMA_VERSION, manifest.latestBlockHeight(),
      manifest.latestBlockHash(), manifest.latestStateRoot(),
      PersistentSyncStatus::COMPLETE, local.peerId(), now);
  const auto first = runtime.blockchain().nextHeight();
  const auto last = source.height();
  finalization::Worker worker;
  for (auto h = first; h <= last; ++h) {
    std::optional<finalization::Worker::Tick> work(std::in_place, worker);
    require(work->ready(), "Previous maintenance failed.");
    const auto artifact = source.artifact(h);
    const auto &block = artifact.block();
    PersistentBlockSyncItem item(h, block.hash(), block.previousHash(), block.encode(),
                                 *block.stateRoot(), now, artifact.finalizedRecord().encode());
    const PersistentBlockSyncBatch batch("epoch-report-source", h, h, {item}, now);
    const auto applied = PersistentBlockStateSyncApplier::importFinalizedBatch(
        cursor, batch, runtime, target.directory(), nullptr, now);
    require(applied.applied() && applied.checkpoint() && runtime.blockchain().tipHeight() == h,
            applied.reason());
    cursor = *applied.checkpoint();
    const auto dir = target.directory();
    require(finalization::Worker::pending(dir) &&
                !std::filesystem::exists(FinalizedBlockStore::commitJournalPath(dir)),
            "Daemon handoff failed to separate maintenance from the commit.");
    if (h == first) {
      const auto path = dir.rootPath() / "finalization.maintenance.pending";
      auto bytes = AtomicFile::readTextFile(path);
      bytes.back() ^= 1;
      AtomicFile::writeTextFile(path, bytes);
      work.reset(); // Let the consumer observe the damaged handoff.
      for (unsigned attempt = 0; attempt < 2; ++attempt) {
        finalization::Worker::Tick blocked(worker);
        require(!blocked.ready(), "Failed maintenance allowed a later signing tick.");
      }
      worker.stop();
      require(!RuntimeStateLoader::loadFromDataDirectory(dir, target.genesis(), local).loaded() &&
                  finalization::Worker::pending(dir),
              "Invalid maintenance marker was ignored or removed.");
      bytes.back() ^= 1;
      AtomicFile::writeTextFile(path, bytes);
      const auto restarted = RuntimeStateLoader::loadFromDataDirectory(dir, target.genesis(), local);
      require(restarted.loaded() && !finalization::Worker::pending(dir) &&
                  restarted.manifest().latestBlockHash() == block.hash(),
              "Recovery lost the pending batch or changed finality. " + restarted.reason());
    }
  }
  worker.stop();
  require(!finalization::Worker::pending(target.directory()), "Shutdown lost queued maintenance.");
  require(reports(target) == reports(source), "Sync changed report bytes for the same history.");
  audit(target);
}

void testPublicationParity() {
  HistoryChainFixture source("reports-source");
  HistoryChainFixture target("reports-sync");
  source.produce(2);
  audit(source);
  syncToTip(source, target);
  const auto old = reports(source);
  finalizeThroughDaemon(source);
  require(reports(source).first != old.first,
          "Daemon left the previous monetary report in place.");
  audit(source);
  syncToTip(source, target);

  const auto dir = target.directory();
  const auto expected = reports(target);
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(dir, target.genesis(), peer());
  require(loaded.loaded(), loaded.reason());
  const auto refresh = [&] {
    CommittedEpochReports::refresh(dir, loaded.runtime(), loaded.manifest());
    require(reports(target) == expected, "Cold and incremental projections diverged.");
  };
  // With no pending commit, audit must expose a stale report before any repair.
  AtomicFile::writeTextFile(dir.epochMonetaryReportPath(), old.first);
  const auto auditResult = target.cli({"chain", "audit", "--data-dir", target.path().string()});
  require(!auditResult.success() && reports(target).first == old.first,
          "Audit silently replaced stale monetary evidence.");
  refresh();
  AtomicFile::writeTextFile(dir.epochTreasuryReportPath(), "invalid");
  require(!target.cli({"chain", "audit", "--data-dir", target.path().string()}).success(),
          "Audit accepted invalid treasury evidence.");
  refresh();
  const auto cursor = dir.epochMonetaryReportPath().parent_path() / "epoch_reports.cursor";
  const auto money = dir.epochMonetaryReportPath().filename();
  const auto treasury = dir.epochTreasuryReportPath().filename();
  using Writes = std::vector<std::filesystem::path>;
  const auto observe = [&](bool interrupt) {
    static Writes writes;
    static bool stop;
    stop = interrupt;
    writes.clear();
    AtomicFile::setFaultHookForTesting([](std::string_view step, const std::filesystem::path &path) {
      if (step != "atomic.rename") return;
      writes.push_back(path.filename());
      if (stop) throw std::runtime_error("Interrupted epoch projection.");
    });
    bool failed = false;
    try { refresh(); }
    catch (...) { failed = true; }
    AtomicFile::setFaultHookForTesting(nullptr);
    require(failed == interrupt, "Unexpected epoch projection result.");
    return writes;
  };
  AtomicFile::removeDurable(cursor);
  require(observe(false) == Writes{cursor.filename()} && observe(false).empty(),
          "Verified report files were unnecessarily rewritten.");
  AtomicFile::removeDurable(cursor);
  AtomicFile::writeTextFile(dir.epochMonetaryReportPath(), old.first);
  AtomicFile::writeTextFile(dir.epochTreasuryReportPath(), "invalid");
  require(observe(true) == Writes{money} && !std::filesystem::exists(cursor) &&
              observe(false) == Writes{treasury, cursor.filename()} && observe(false).empty(),
          "Interrupted projection lost a durability barrier or published the cursor early.");
  audit(target);
}

void testCheckpointSuffix() {
  HistoryChainFixture source("reports-anchor");
  HistoryChainFixture target("reports-suffix");
  constexpr std::uint64_t height = 8;
  source.produce(height);
  const HistoryStore history(source.directory());
  const auto checkpoint = history.loadCheckpoint(height).value();
  const auto snapshot = history.loadSnapshotBytes(
      height, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
  const auto local = peer();
  const auto genesis = source.genesis();
  const NodeRuntimeConfig config(genesis, local, 16);
  const auto dir = target.directory();
  AuthenticatedReplayBase::install(
      dir, config, {height, checkpoint.checkpointId()}, checkpoint, snapshot,
      checkpoint.fields().blockTimestamp + 1, source.artifact(height).block().header());
  target.produce(2);
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, local);
  require(loaded.loaded(), loaded.reason());
  const auto suffix = ChainAuditor::auditCheckpointSuffix(loaded);
  require(suffix.passed(), suffix.reason());
  const auto policy = economics::MonetaryPolicy::localnetDefault(
      genesis.networkParameters().chainId(), genesis.initialSupply());
  economics::EpochMonetaryReport money;
  const auto supply = FinalizedSupplyAudit::auditAndRebuildReport(
      policy, loaded.runtime().supplyState(), loaded.runtime().burnRecords(), money);
  const auto treasury = FinalizedTreasuryAudit::auditArtifacts(
      0, {target.artifact(height + 1), target.artifact(height + 2)});
  require(supply.passed() && treasury.passed() && money.startBlock() == height + 1 &&
              money.endBlock() == height + 2 && money.deltaCount() == 2 &&
              reports(target) == ReportPair{EpochMonetaryReportStore::encode(money),
                  EpochTreasuryReportStore::encode(treasury.rebuiltReport())},
          "Reports must cover the available suffix from the authenticated opening supply.");
}

void testInterruptedMaintenance() {
  HistoryChainFixture fixture("reports-maintenance");
  const auto dir = fixture.directory();
  const auto now = HistoryChainFixture::timestampFor(1);
  fixture.run({"tx", "submit", "--data-dir", fixture.path().string(),
               "--timestamp", std::to_string(now - 5)}, "transfer");
  AtomicFile::setFaultHookForTesting([](std::string_view step, const std::filesystem::path &path) {
    if (step == "atomic.write" && path.filename() == "epoch_treasury_report.nodo") {
      throw std::runtime_error("Injected treasury projection failure");
    }
  });
  const auto result = fixture.cli({"block", "produce", "--data-dir", fixture.path().string(),
                                   "--peer-id", fixture.peerId(), "--timestamp",
                                   std::to_string(now)});
  AtomicFile::setFaultHookForTesting(nullptr);
  require(result.success() && result.message().find("Maintenance pending") != std::string::npos &&
              fixture.height() == 1 && std::filesystem::exists(FinalizedBlockStore::commitJournalPath(dir)),
          "CLI must distinguish pending maintenance from failed finalization. " + result.message());
  const auto proof = fixture.artifact(1).quorumCertificate().encode();
  audit(fixture);
  require(!std::filesystem::exists(FinalizedBlockStore::commitJournalPath(dir)) &&
              fixture.height() == 1 && fixture.artifact(1).quorumCertificate().encode() == proof,
          "Retrying a projection changed finality or left the journal pending.");
  const auto recovered = reports(fixture);
  audit(fixture);
  require(reports(fixture) == recovered, "A second restart changed the recovered projections.");
}

} // namespace

int main() {
  try {
    testPublicationParity();
    testCheckpointSuffix();
    testInterruptedMaintenance();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
