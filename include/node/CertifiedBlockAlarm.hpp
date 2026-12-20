#pragma once

#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeBlockPipeline.hpp"

#include <optional>
#include <string>

namespace nodo::node {

// Only metadata goes to operator output. The canonical block and QC remain
// local evidence and are never taken from an RPC reconciliation request.
struct CertifiedAlarmReport {
  bool success = false;
  bool pending = false;
  bool verified = false;
  bool executable = false;
  bool reconciled = false;
  std::string reason, category, source, stage, detail;
  std::uint64_t height = 0, baseHeight = 0;
  crypto::Hash256 alarmId, blockHash, parentHash, certificateHash;
  crypto::Hash256 genesisConfigId, baseHash, baseStateRoot, checkpointProofHash;
  crypto::Hash256 parentStateRoot, stateRoot, receiptsRoot, validatorSetRoot;
  std::optional<crypto::Hash256> localStateRoot, localReceiptsRoot;
  std::string blockBytes, certificateBytes;
};

class CertifiedBlockAlarm {
public:
  static std::filesystem::path path(const NodeDataDirectoryConfig &dir);
  static std::optional<NodeDataDirectoryConfig> directoryFor(const NodeRuntime &runtime);
  static bool pending(const NodeDataDirectoryConfig &dir) noexcept;
  // Call while holding the same history lock as the signature or publication.
  static void requireClear(const NodeDataDirectoryConfig &dir);
  static CertifiedAlarmReport inspect(const NodeDataDirectoryConfig &dir);
  static CertifiedAlarmReport verify(const NodeDataDirectoryConfig &dir,
                                     const config::GenesisConfig &genesis);
  static CertifiedAlarmReport reconcile(const NodeDataDirectoryConfig &dir,
                                        const config::GenesisConfig &genesis,
                                        const crypto::Hash256 &alarmId);

private:
  friend class RuntimeBlockPipeline;
  static void requireStagedParent(const NodeDataDirectoryConfig &dir, const NodeRuntime &runtime);
  static RuntimeBlockPipelineResult evaluate(
      NodeRuntime &staged, const core::Block &block,
      const consensus::FinalizedBlockRecord &record, const NodeDataDirectoryConfig *dir,
      const std::vector<RuntimeBlockPipelineResult> &prefix, const std::string &source,
      bool underLock);
  static CertifiedAlarmReport investigate(const NodeDataDirectoryConfig &dir,
      const config::GenesisConfig &genesis, std::optional<crypto::Hash256> approval);
};
} // namespace nodo::node
