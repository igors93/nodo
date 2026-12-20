#include "MigrationJournal.hpp"

#include "consensus/V1UpgradeSchedule.hpp"
#include "node/V1ValidationContext.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/V1SnapshotReader.hpp"

#include <cstdint>
#include <string_view>
#include <utility>

namespace nodo::node {
namespace {
using Chain = V1ValidationContext;
using Codec = Chain::Codec;
using Execution = Chain::Execution;
using Encoding = serialization::V1EncodingPrimitives;
using Snapshot = serialization::V1SnapshotReader;
using Writer = serialization::CanonicalWriter;

constexpr std::size_t maxImageBytes = 64U * 1024U * 1024U;
// A change to any of these limits requires a new migration manifest.
static_assert(Encoding::kMaxListElements == 1'048'576U &&
              Codec::MAX_SNAPSHOT_PAGE_LEAF_BYTES == 262'144U &&
              maxImageBytes == 67'108'864U);

// ADR 0010 manifests use big-endian u32 counts and lengths. Both artifacts
// below have a single fixed path. No executable is selected from disk.
Chain::Digest manifest(std::string_view domain, std::string_view path,
                       std::string_view contents) {
  Writer files;
  files.writeUInt32(1);
  files.writeString(path);
  files.writeString(contents);
  return Encoding::hash(domain, files.bytes());
}

std::uint64_t liveSupply(const Execution::State &state) {
  // audit reconciles every live lot, deposit, stake, account and slash.
  state.audit();
  const auto &supply = state.supply;
  const auto issued = Execution::add(supply.genesis, supply.minted);
  const auto removed = Execution::add(supply.burned, supply.slashedBurned);
  Execution::require(issued >= removed, "MIGRATION_SUPPLY");
  return issued - removed;
}

void append(Writer &out, const Chain::Bytes &frame) {
  Execution::require(frame.size() <= maxImageBytes - 4 &&
                         out.size() <= maxImageBytes - 4 - frame.size(),
                     "MIGRATION_IMAGE_SIZE");
  out.writeBytes(frame);
}

void prepareImage(StorageMigrationPlan &plan, const Execution::State &state,
                  const Codec::Header &boundary) {
  // Three singleton leaves (supply, schedule and liveness) plus ten tables.
  std::uint64_t count = 3;
  for (const auto size : {state.accounts.size(), state.lots.size(), state.stakes.size(),
                          state.validators.size(), state.proposals.size(), state.votes.size(),
                          state.spends.size(), state.parameters.size(), state.evidence.size(),
                          state.upgrades.size()}) {
    count = Execution::add(count, size);
  }
  Execution::require(count <= Encoding::kMaxListElements, "MIGRATION_LEAF_COUNT");
  plan.supplyRaw = liveSupply(state);
  auto leaves = state.leaves();
  Execution::require(leaves.size() == count, "MIGRATION_LEAF_COUNT");
  {
    Writer input;
    input.writeUInt32(static_cast<std::uint32_t>(count));
    for (const auto &leaf : leaves) append(input, Codec::encodeStateLeaf(leaf));
    plan.inputState = input.byteString();
  }
  Execution::require(Execution::root(leaves) == boundary.stateRoot,
                     "MIGRATION_INPUT_ROOT");
  plan.inputRoot = crypto::Hash256(boundary.stateRoot);

  // The old header proves these V1 state pages. Re-read the encoded pages
  // and restore the execution state from their leaves before publication.
  Snapshot verifier(boundary);
  Writer output;
  std::size_t at = 0;
  for (const auto &page : Snapshot::paginate(boundary, leaves)) {
    const auto bytes = Codec::encodeStateSnapshot(page);
    append(output, bytes);
    auto restored = Codec::decodeStateSnapshot(bytes);
    Execution::require(verifier.add(restored), "MIGRATION_SNAPSHOT_PAGE");
    // Reuse the input buffer after comparing each leaf. Only decoded
    // output reaches restore, without a third copy of all state leaves.
    for (auto &leaf : restored.leaves) {
      Execution::require(at < leaves.size() && leaves[at] == leaf,
                         "MIGRATION_SNAPSHOT_LEAVES");
      leaves[at++] = std::move(leaf);
    }
  }
  Execution::require(verifier.complete() && at == leaves.size(), "MIGRATION_SNAPSHOT_LEAVES");
  const auto target = Execution::State::restore(leaves);
  plan.outputRoot = crypto::Hash256(target.root());
  Execution::require(plan.outputRoot == plan.inputRoot && target.active == state.active &&
                         target.supply == state.supply && liveSupply(target) == plan.supplyRaw,
                     "MIGRATION_OUTPUT_STATE");
  plan.outputState = output.byteString();
}
} // namespace

StorageMigration::Digest StorageMigration::v1BundleHash() {
  // A fixed storage rehearsal at A-1. Execution and signing at A remain
  // unavailable until the complete successor is implemented under 7.1.
  return manifest("RULE-BUNDLE", "boundary.rules",
                  "profile=nodo-storage-rehearsal-1\n"
                  "boundary=finalized-v1-epoch-end\n"
                  "parent-qc=v1\n"
                  "state=preserve-all-v1-leaves\n"
                  "successor-execution=disabled\n");
}

StorageMigration::Digest StorageMigration::v1VectorsHash() {
  // Pinned RULE-VECTORS manifest of the canonical binary genesis, blocks,
  // snapshot and forged-state case from v1-node-vectors.json. The activation
  // test reconstructs this hash independently of filenames and JSON layout.
  return crypto::Hash256::parseHex(
      "0c78b676d1cf055949ebe3541bb4ee77d3f83f67f12412bc8657caa50e24549d").bytes();
}

StorageMigration::Digest StorageMigration::v1MigrationHash() {
  return manifest("RULE-MIGRATION", "state.pages",
                  "input=u32-count,bytes(v1-state-leaf)*\n"
                  "output=bytes(v1-kind-13-page)*\n"
                  "pagination=adr-0008\n"
                  "max-leaves=1048576\n"
                  "max-image-bytes=67108864\n"
                  "reject=invalid-proof,changed-leaves,invalid-state,changed-supply,changed-root\n");
}

StorageMigration::Digest StorageMigration::v1SupportedRules() {
  return consensus::V1UpgradeSchedule::ruleSetHash(
      2, v1BundleHash(), v1VectorsHash(), v1MigrationHash());
}

StorageMigrationPlan StorageMigration::v1Plan(const V1ValidationContext &chain) {
  const auto height = chain.finalizedHeight();
  const auto activation = chain.nextHeight();
  const auto finalized = chain.finalizedAt(height);
  Execution::require(chain.m_lock && !chain.m_storageFailed && !chain.m_directory.empty() &&
                         chain.m_historyBytes && finalized && finalized->certificate != Digest{} &&
                         finalized->pendingHeight == activation &&
                         chain.epoch(activation) != chain.epoch(height),
                     "MIGRATION_REQUIRES_FINALIZED_BOUNDARY");

  // Only checkArtifact + apply create this entry, after old-rule QC checks
  // and execution of the complete governance history from pinned genesis.
  const auto &header = finalized->header;
  const auto next = chain.m_state.upgrades.find(activation);
  Execution::require(next != chain.m_state.upgrades.end() && next->second.status == 1 &&
                         header.height == height && header.chainId == chain.chainId() &&
                         header.genesisHash == chain.genesisHash() &&
                         header.protocolVersion == Encoding::kVersion &&
                         header.ruleSetHash == chain.m_genesis.ruleSetHash &&
                         header.stateRoot == chain.stateRoot() &&
                         header.nextValidatorSetRoot == Codec::hashValidatorSet(chain.m_state.active),
                     "MIGRATION_BOUNDARY_STATE");
  const auto &upgrade = next->second;
  Execution::require(upgrade.fromVersion == header.protocolVersion &&
                         upgrade.previousRulesHash == header.ruleSetHash &&
                         upgrade.toVersion == 2 && upgrade.toVersion == header.nextProtocolVersion &&
                         upgrade.nextRulesHash == header.nextRuleSetHash &&
                         upgrade.nextRulesHash == finalized->pendingRules &&
                         upgrade.ruleBundleHash == v1BundleHash() &&
                         upgrade.vectorsHash == v1VectorsHash() &&
                         upgrade.migrationHash == v1MigrationHash() &&
                         upgrade.nextRulesHash == v1SupportedRules(),
                     "UNSUPPORTED_MIGRATION_RULES");

  StorageMigrationPlan plan;
  plan.chainId = chain.chainId();
  plan.fromVersion = header.protocolVersion;
  plan.toVersion = header.nextProtocolVersion;
  plan.height = height;
  plan.genesis = crypto::Hash256(header.genesisHash);
  plan.tip = crypto::Hash256(Codec::hashHeader(header));
  plan.certificate = crypto::Hash256(finalized->certificate);
  plan.sourceRules = crypto::Hash256(header.ruleSetHash);
  plan.targetRules = crypto::Hash256(header.nextRuleSetHash);
  plan.migrationHash = crypto::Hash256(upgrade.migrationHash);
  plan.sourceCodec = "v1-state-leaves";
  plan.targetCodec = "v1-snapshot-pages";
  prepareImage(plan, chain.m_state, header);
  return plan;
}
} // namespace nodo::node
