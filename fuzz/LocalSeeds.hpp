#ifndef NODO_FUZZ_LOCAL_SEEDS_HPP
#define NODO_FUZZ_LOCAL_SEEDS_HPP

#include "HandshakeFixture.hpp"
#include "LocalFixtures.hpp"
#include "../tests/common/GovernanceLifecycleFixtures.hpp"
#include "../tests/common/HistoryChainFixture.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ConsensusRoundManager.hpp"
#include "core/CoinLot.hpp"
#include "core/EventLog.hpp"
#include "core/State.hpp"
#include "core/TransactionReceipt.hpp"
#include "crypto/KeyStore.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/FinalizedTreasurySectionCodec.hpp"
#include "node/GovernanceLifecycleCodec.hpp"
#include "node/NodePruningManifest.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/ProtocolExecutionStateParser.hpp"
#include "node/RuntimeSafetyStateStore.hpp"
#include "node/StateSnapshotStore.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/StorageStatus.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "serialization/ObjectCodec.hpp"
#include "storage/AccountStateSnapshotStore.hpp"
#include "storage/AtomicFile.hpp"

namespace nodo::fuzz {

template <class Corpus>
void addLocalSeeds(Corpus &corpus, const test::HistoryChainFixture &chain) {
  const auto now = test::HistoryChainFixture::timestampFor(chain.height());
  const auto artifact = chain.artifact(1);
  const auto &block = artifact.block();
  const auto tx = core::Transaction::decode(block.records().front().payload());
  const node::HistoryStore history(chain.directory());
  const auto checkpoint = history.latestCheckpoint().value();
  const auto snapshot = history.loadSnapshot(checkpoint.height(), 1U << 24U).value();
  const auto domains = node::ProtocolExecutionStateParser::parse(
      snapshot.state().protocolDomains());
  const auto proposer = domains.validators.validatorAddresses().at(0);
  const auto &entry = *domains.validators.entryForAddress(proposer);
  const auto manifest =
      node::NodeDataDirectory::loadManifest(chain.directory()).manifest();

  corpus.add("record", 0, "lot",
             core::CoinLot(tx.id(), block.hash(), tx.fromAddress(), tx.amount(),
                           core::CoinLotStatus::AVAILABLE, 1, 0, now).encode());
  corpus.add("record", 1, "event",
             core::EventLog::transfer(tx.id(), tx.fromAddress(), tx.toAddress(),
                                      tx.amount(), 1, now).encode());
  corpus.add("record", 2, "receipt",
             core::TransactionReceipt::applied(
                 tx.id(), core::TransactionType::TRANSFER, tx.fromAddress(),
                 tx.toAddress(), tx.amount(), tx.fee(), 0, 1,
                 artifact.postStateRoot(), {"accounts"}).encode());
  corpus.add("record", 3, "burn",
             economics::BurnRecord(tx.id(), 1, 0, tx.fromAddress(), tx.amount(),
                                   economics::BurnType::FEE_BURN)
                 .encode());
  corpus.add("record", 4, "staking", domains.staking.encode());
  corpus.add("record", 5, "governance", domains.governance.encode());
  auto historicalStake = node::StakingRegistry::historical();
  historicalStake.deposit(tx.fromAddress(), proposer, tx.amount(), 1, false, tx.id());
  corpus.add("record", 14, "historical-staking", historicalStake.encode());
  historicalStake.activateTypedEncoding();
  corpus.add("record", 4, "typed-staking", historicalStake.encode());

  // Retain the complete v0.13 layout, including text absent from new payloads.
  auto old = serialization::beginObject(serialization::ObjectKind::GOVERNANCE_PROPOSE_DATA);
  old.writeUInt8(static_cast<std::uint8_t>(core::GovernanceProposalType::PARAMETER_CHANGE));
  old.writeString("Fee change");
  old.writeString("Historical parameter change");
  for (auto field : {1U, 3U, 1U, 2U, 2U, 3U}) {
    old.writeUInt64(field);
  }
  old.writeString("MINIMUM_FEE_RAW");
  old.writeString("100");
  old.writeUInt64(50);
  serialization::writeAccount(old, "");
  old.writeInt64(0);
  corpus.add("transaction", 8, "historical-proposal", old.byteString());
  auto historicalGov = node::GovernanceExecutor::historical();
  std::string reason;
  if (!historicalGov.submitProposal(tx.id(), tx.fromAddress(), old.byteString(), 1, now, 1, reason)) {
    throw std::runtime_error("Cannot build historical governance corpus: " + reason);
  }
  historicalGov.advanceToHeight(10, now + 10);
  corpus.add("record", 15, "historical-governance", historicalGov.encode());
  historicalGov.activateTypedEncoding();
  corpus.add("record", 5, "typed-governance", historicalGov.encode());
  corpus.add("record", 6, "validators", domains.validators.encode());
  corpus.add("record", 7, "entry", entry.encode());
  corpus.add("record", 8, "registration", entry.registrationRecord().encode());
  corpus.add("record", 9, "penalty",
             consensus::ValidatorPenaltyDecision(
                 crypto::sha256("penalty"), crypto::sha256("evidence"),
                 proposer, consensus::SlashingEvidenceType::DOUBLE_VOTE,
                 consensus::SlashingEvidenceSeverity::SLASHABLE,
                 consensus::ValidatorPenaltyAction::JAIL, 0, 1, now).encode());
  corpus.add("record", 10, "ledger", domains.penaltyLedger.encode());
  corpus.add("record", 11, "challenge", genuineChallenge());
  corpus.add("record", 12, "hello", genuineHello());
  corpus.add("record", 13, "item",
             node::PersistentBlockStateSyncCodec::encodeBlockSyncItem(
                 node::PersistentBlockSyncItem(
                     1, block.hash(), block.previousHash(), block.encode(),
                     artifact.postStateRoot(), now,
                     artifact.finalizedRecord().encode())));

  corpus.add("local", 0, "manifest", manifest.toFileContents());
  corpus.add("local", 1, "schema",
             storage::StorageSchemaVersion::currentNodeDataDirectorySchema()
                 .toFileContents());
  corpus.add("local", 2, "pruning",
             node::NodePruningConfig::fullMode(2).serialize());
  corpus.add("local", 3, "archive",
             node::NodePruningManifest::archive(manifest, now).toFileContents());
  node::PruningManifestV2 retention;
  retention.chainId = manifest.chainId();
  retention.genesisConfigId = manifest.genesisConfigId();
  retention.lastFinalizedHeight = manifest.latestBlockHeight();
  retention.updatedAt = now;
  retention.tipHash = manifest.latestBlockHash();
  retention.retentionBlocks = 16;
  retention.retainedCheckpointSnapshots = 2;
  retention.checkpointInterval = 8;
  retention.lastPlanId = node::PruningJournal::planIdFor({}, retention);
  corpus.add("local", 4, "retention", retention.toFileContents());
  corpus.add("local", 5, "counters",
             node::ArchivalSelfAuditCounters{1, 1, 0, 0, now}.toFileContents());
  corpus.add("local", 6, "checkpoint",
             node::PersistentSyncCheckpoint::genesis(
                 block.previousHash(), artifact.postStateRoot(), now).serialize());
  corpus.add("local", 7, "peer",
             "fuzz-peer 127.0.0.1 9911 " + crypto::sha256("peer").toHex());
  const consensus::ConsensusRoundState round(2, 1, proposer, now);
  corpus.add("local", 8, "round", round.serialize());
  core::State state;
  state.advanceBlock();
  corpus.add("local", 9, "state", state.serialize());
  corpus.add("local", 10, "block", storage::AtomicFile::readTextFile(
                                    node::FinalizedBlockStore::blockFilePath(
                                        chain.directory(), 1)));
  corpus.add("local", 11, "treasury",
             node::FinalizedTreasurySectionCodec::encode(
                 node::FinalizedTreasurySection{}));
  corpus.add("local", 12, "lifecycle",
             node::GovernanceLifecycleCodec::encode(
                 tests::fixtures::validLifecycle()));
  corpus.add("local", 13, "monetary",
             node::EpochMonetaryReportStore::encode(
                 economics::EpochMonetaryReport::fromDeltas(
                     reportPolicy(), 0, 1, 1, {})));
  corpus.add("local", 14, "spending",
             node::EpochTreasuryReportStore::encode(
                 economics::EpochTreasuryReport::fromSpendRecords(0, {})));
  corpus.add("local", 15, "cli",
             std::string("node\nstatus\n--data-dir\nlocalnet\n"));
  corpus.add("local", 16, "address", tx.fromAddress());
  corpus.add("local", 17, "hash", tx.id().toHex());
  corpus.add("local", 18, "filename",
             history.snapshotPath(checkpoint.height()).filename().string());

  // The key-file listing path authenticates no ciphertext. Only public test
  // fields and a syntactically valid dummy envelope go into this corpus.
  const auto publicKey = tx.signatureBundle().signatures().front().publicKey();
  const std::string envelope =
      "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:" + std::string(140, 'a');
  corpus.add("local", 19, "key", serialization::KeyValueFileCodec::serialize(
      "NODO_KEY_FILE_V4",
      {{"keyId", "fuzz"},
       {"algorithm", crypto::cryptoAlgorithmToString(publicKey.algorithm())},
       {"suite", crypto::cryptoSuiteIdToString(
                     crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1)},
       {"keyType", crypto::keyStoreKeyTypeToString(
                       crypto::KeyStoreKeyType::USER)},
       {"provider", crypto::KeyStore::USER_PROVIDER},
       {"networkProfile", crypto::KeyStore::LOCAL_NETWORK_PROFILE},
       {"publicKeyMaterial", publicKey.keyMaterial()},
       {"privateKeyMaterial", envelope},
       {"address", tx.fromAddress()},
       {"createdAt", std::to_string(now)}}));

  const LocalFiles files;
  const auto &root = files.directory.rootPath();
  const auto safety = root / "safety.nodo";
  const auto recovery = root / "recovery.nodo";
  node::StateSnapshotStore states(root / "state.nodo");
  core::AccountStateView view;
  if (!view.putAccount(core::AccountState(tx.toAddress(), tx.amount(), 0)) ||
      !node::RuntimeSafetyStateStore::write(
           safety, node::RuntimeSafetyState::newNodeDefault()).isWritten() ||
      !states.save(state, 1) ||
      !consensus::ConsensusRecoveryStore::save(recovery, round)) {
    throw std::runtime_error("could not prepare local file seeds");
  }
  const storage::AccountStateSnapshotStore accounts(root);
  accounts.save(storage::AccountStateSnapshot(
      manifest.genesisConfigId(), 1, block.hash(), view));
  const node::TransactionAdmissionContext admission(
      files.runtime.cachedAccountStateAtTip(0), files.runtime);
  const auto persisted = node::PersistentMempoolStore::persistTransaction(
      files.directory, files.pending,
      files.pending.signatureBundle().signatures().front().publicKey(), now, admission);
  if (!persisted.stored()) {
    throw std::runtime_error("mempool seed: " + persisted.reason());
  }
  corpus.add("local", 20, "safety", storage::AtomicFile::readTextFile(safety));
  corpus.add("local", 21, "accounts",
             storage::AtomicFile::readTextFile(accounts.snapshotPath()));
  corpus.add("local", 22, "snapshot",
             storage::AtomicFile::readTextFile(states.path()));
  corpus.add("local", 23, "recovery", storage::AtomicFile::readTextFile(recovery));
  corpus.add("local", 24, "mempool",
             storage::AtomicFile::readTextFile(persisted.path()));
  const node::FastSyncSnapshotStore fast(root);
  if (snapshot.state().blockHeight() != kFastSnapshotHeight ||
      !fast.save(snapshot.state())) {
    throw std::runtime_error("could not prepare fast snapshot seeds");
  }
  corpus.add("local", 25, "fast", storage::AtomicFile::readTextFile(
                                      fast.snapshotPath(kFastSnapshotHeight)));
  corpus.add("local", 26, "latest",
             storage::AtomicFile::readTextFile(fast.latestPointerPath()));
  corpus.add("local", 27, "envelope", envelope);
  corpus.add("local", 27, "legacy-envelope",
             "NODO_ENC_V1:" + std::string(140, 'a'));
  corpus.add("local", 28, "line", std::string("first\nsecond\n"));
  corpus.add("local", 29, "submit", serialization::KeyValueFileCodec::serialize(
      "NODO_RPC_TRANSACTION_SUBMISSION_V2",
      {{"transaction", serialization::KeyValueFileCodec::bytesText(tx.encode())}}));
}

} // namespace nodo::fuzz

#endif
