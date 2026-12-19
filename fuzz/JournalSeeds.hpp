#ifndef NODO_FUZZ_JOURNAL_SEEDS_HPP
#define NODO_FUZZ_JOURNAL_SEEDS_HPP

#include "crypto/OutofProcessSigner.hpp"
#include "node/FinalizationJournal.hpp"
#include "node/history/HistoryPruningEngine.hpp"

namespace nodo::fuzz {

template <typename Corpus> void addJournalSeeds(Corpus &corpus) {
  const auto block = crypto::sha256("journal-block");
  const auto state = crypto::sha256("journal-state");
  const auto first = crypto::sha256("journal-first");
  const auto second = crypto::sha256("journal-second");
  corpus.add("journal", 0, "finalization-transactions",
             node::FinalizationJournal::serialize(20, block, state, {first, second}));
  corpus.add("journal", 0, "finalization-empty",
             node::FinalizationJournal::serialize(20, block, state, {}));

  node::PruningJournal plan;
  plan.targets = {"blocks/block_2_" + block.toHex() + ".nodo",
                  "history/snapshots/2.snapshot",
                  "runtime/fast_sync_snapshots/2.fastsnap"};
  auto &manifest = plan.manifest;
  manifest.mode = node::NodeStorageMode::NORMAL;
  manifest.chainId = "nodo-localnet-1";
  manifest.genesisConfigId = crypto::sha256("journal-genesis");
  manifest.lastFinalizedHeight = 20;
  manifest.lastCheckpointHeight = 15;
  manifest.lastCheckpointId = crypto::sha256("journal-checkpoint");
  manifest.lastPrunedHeight = 3;
  manifest.retentionBlocks = 17;
  manifest.retainedCheckpointSnapshots = 2;
  manifest.prunedBlockBodies = 1;
  manifest.prunedCheckpointSnapshots = 1;
  manifest.prunedLegacySnapshots = 1;
  manifest.updatedAt = 1900000000;
  plan.planId = node::PruningJournal::planIdFor(plan.targets, manifest);
  manifest.lastPlanId = plan.planId;
  corpus.add("journal", 1, "pruning-plan", plan.toFileContents());

  corpus.add("journal", 2, "signer-empty",
             crypto::SignerWatermarks{}.toFileContents());
  const crypto::SignerWatermarks voted{20, 3, block.toHex(), 20, 3, block.toHex()};
  corpus.add("journal", 2, "signer-voted", voted.toFileContents());
}

} // namespace nodo::fuzz

#endif
