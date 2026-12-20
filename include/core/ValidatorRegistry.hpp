#ifndef NODO_CORE_VALIDATOR_REGISTRY_HPP
#define NODO_CORE_VALIDATOR_REGISTRY_HPP

#include "crypto/Address.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/SignatureProvider.hpp"
#include "core/SparseMerkleTree.hpp"
#include "core/ValidatorSetBackingStore.hpp"
#include "utils/BoundedLruCache.hpp"
#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core { class DomainTree; }

namespace nodo::core {

enum class ValidatorRegistrationStatus {
  UNKNOWN,
  PENDING_ACTIVATION,
  ACTIVE,
  JAILED,
  EXIT_REQUESTED,
  EXITED,
  DEACTIVATED
};

ValidatorRegistrationStatus
validatorRegistrationStatusFromString(const std::string &value);

std::string
validatorRegistrationStatusToString(ValidatorRegistrationStatus status);

/*
 * ValidatorRegistrationRecord binds a Nodo address to a validator public key.
 *
 * Security principle:
 * A validator address must be derived from the public key it claims to use.
 * This prevents a validator from registering someone else's address with its
 * own key.
 */
class ValidatorRegistrationRecord {
public:
  ValidatorRegistrationRecord();

  ValidatorRegistrationRecord(std::string validatorAddress,
                              crypto::PublicKey validatorPublicKey,
                              std::uint64_t activationEpoch,
                              std::string metadataId,
                              std::int64_t registeredAt,
                              std::string proofOfPossession);

  ValidatorRegistrationRecord(std::string validatorAddress,
                              const crypto::KeyPair &validatorKeyPair,
                              std::uint64_t activationEpoch,
                              std::string metadataId,
                              std::int64_t registeredAt);

  const std::string &validatorAddress() const;
  const crypto::PublicKey &validatorPublicKey() const;
  std::uint64_t activationEpoch() const;
  const std::string &metadataId() const;
  std::int64_t registeredAt() const;
  const std::string &proofOfPossession() const;
  const std::optional<crypto::VerifiedBlsPublicKey> &verifiedBlsKey() const;

  crypto::Hash256 publicKeyFingerprint() const;

  bool isValid() const;

  // H("VALIDATOR-REGISTRATION", encode()).
  crypto::Hash256 deterministicId() const;

  std::string encode() const;
  // Throws for anything but the canonical bytes of one valid registration.
  static ValidatorRegistrationRecord decode(std::string_view bytes);

private:
  std::string m_validatorAddress;
  crypto::PublicKey m_validatorPublicKey;
  std::uint64_t m_activationEpoch;
  std::string m_metadataId;
  std::int64_t m_registeredAt;
  std::string m_proofOfPossession;
  // Fields have no mutators; copies carry the PoP witness verified at construction.
  std::optional<crypto::VerifiedBlsPublicKey> m_verifiedBlsKey;
};

class ValidatorRegistryEntry {
public:
  ValidatorRegistryEntry();

  ValidatorRegistryEntry(ValidatorRegistrationRecord registrationRecord,
                         ValidatorRegistrationStatus status,
                         std::int64_t lastUpdatedAt);

  ValidatorRegistryEntry(ValidatorRegistrationRecord registrationRecord,
                         ValidatorRegistrationStatus status,
                         std::int64_t lastUpdatedAt, std::uint64_t stakeAmount,
                         std::uint64_t jailUntilEpoch,
                         std::uint64_t exitRequestHeight,
                         std::string ownerAddress);

  const ValidatorRegistrationRecord &registrationRecord() const;
  ValidatorRegistrationStatus status() const;
  std::int64_t lastUpdatedAt() const;
  std::uint64_t stakeAmount() const;
  std::uint64_t consensusWeight() const;
  std::uint64_t jailUntilEpoch() const;
  std::uint64_t exitRequestHeight() const;
  const std::string &ownerAddress() const;

  bool active() const;
  bool eligibleForConsensus() const;
  bool jailed() const;
  bool exited() const;

  bool isValid() const;

  std::string encode() const;
  static ValidatorRegistryEntry decode(std::string_view bytes);

private:
  ValidatorRegistrationRecord m_registrationRecord;
  ValidatorRegistrationStatus m_status;
  std::int64_t m_lastUpdatedAt;
  std::uint64_t m_stakeAmount;
  std::uint64_t m_jailUntilEpoch;
  std::uint64_t m_exitRequestHeight;
  std::string m_ownerAddress;
};

enum class ValidatorRegistryUpdateStatus {
  ACCEPTED,
  DUPLICATE,
  DEACTIVATED,
  JAILED,
  UNJAILED,
  EXIT_REQUESTED,
  ACTIVATED,
  KEY_ROTATED,
  CONFLICTING_PUBLIC_KEY,
  INVALID_RECORD,
  INVALID_REGISTRY,
  ALREADY_ACTIVE,
  ALREADY_JAILED,
  INVALID_STATUS_TRANSITION,
  INSUFFICIENT_STAKE
};

std::string
validatorRegistryUpdateStatusToString(ValidatorRegistryUpdateStatus status);

class ValidatorRegistryUpdateResult {
public:
  ValidatorRegistryUpdateResult();

  static ValidatorRegistryUpdateResult accepted(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult duplicate(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult
  deactivated(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult jailed(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult unjailed(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult
  exitRequested(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult activated(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult keyRotated(ValidatorRegistryEntry entry);

  static ValidatorRegistryUpdateResult
  rejected(ValidatorRegistryUpdateStatus status, std::string reason);

  ValidatorRegistryUpdateStatus status() const;
  const std::string &reason() const;
  const ValidatorRegistryEntry &entry() const;

  bool accepted() const;
  bool duplicate() const;
  bool deactivated() const;
  bool success() const;

  std::string serialize() const;

private:
  ValidatorRegistryUpdateStatus m_status;
  std::string m_reason;
  ValidatorRegistryEntry m_entry;
};

/*
 * ValidatorRegistry is the local validator identity registry.
 *
 * Important:
 * This registry does not replace consensus. It is the identity foundation that
 * future proposal, vote and slashing rules should use before accepting a
 * validator action.
 */
class ValidatorRegistry {
public:
  static constexpr std::uint64_t MIN_VALIDATOR_STAKE_RAW_UNITS = 1'000'000;

  ValidatorRegistry();

  /*
   * Inserts a fully-formed entry directly into the registry, bypassing the
   * normal transaction-driven lifecycle methods. Used exclusively by
   * ValidatorsDomainCodec to rebuild a registry from a decoded canonical
   * payload (e.g. fast-sync snapshot import), where every field is already
   * known and does not need to be re-derived through registration/
   * activation/jailing calls. Returns false (and leaves the registry
   * unchanged) if the entry is invalid or its address is already present.
   */
  bool restoreEntry(const ValidatorRegistryEntry &entry);

  ValidatorRegistryUpdateResult
  registerValidator(const ValidatorRegistrationRecord &registrationRecord);

  ValidatorRegistryUpdateResult
  registerValidator(const ValidatorRegistrationRecord &registrationRecord,
                    std::uint64_t stakeAmount, const std::string &ownerAddress);

  ValidatorRegistryUpdateResult registerPendingValidator(
      const ValidatorRegistrationRecord &registrationRecord,
      std::uint64_t stakeAmount, const std::string &ownerAddress);

  ValidatorRegistryUpdateResult
  deactivateValidator(const std::string &validatorAddress,
                      std::int64_t timestamp);

  ValidatorRegistryUpdateResult
  activateValidator(const std::string &validatorAddress,
                    std::uint64_t currentEpoch, std::int64_t timestamp);

  ValidatorRegistryUpdateResult
  jailValidator(const std::string &validatorAddress,
                std::uint64_t jailUntilEpoch, std::int64_t timestamp);

  ValidatorRegistryUpdateResult
  unjailValidator(const std::string &validatorAddress,
                  std::uint64_t currentEpoch, std::int64_t timestamp);

  ValidatorRegistryUpdateResult requestExit(const std::string &validatorAddress,
                                            std::uint64_t requestHeight,
                                            std::int64_t timestamp);

  ValidatorRegistryUpdateResult
  completeExit(const std::string &validatorAddress, std::int64_t timestamp);

  ValidatorRegistryUpdateResult updateStake(const std::string &validatorAddress,
                                            std::uint64_t newStakeAmount,
                                            std::int64_t timestamp);

  ValidatorRegistryUpdateResult
  rotateValidatorKey(const std::string &oldValidatorAddress,
                     const ValidatorRegistrationRecord &newRegistrationRecord,
                     std::int64_t timestamp);

  bool hasValidator(const std::string &validatorAddress) const;

  bool isActiveValidator(const std::string &validatorAddress) const;

  bool isEligibleForConsensus(const std::string &validatorAddress) const;

  bool
  verifyValidatorIdentity(const std::string &validatorAddress,
                          const crypto::PublicKey &validatorPublicKey) const;

  const ValidatorRegistryEntry *
  entryForAddress(const std::string &validatorAddress) const;

  static std::uint64_t consensusWeightFromStake(std::uint64_t stakeAmount);

  std::uint64_t consensusWeightFor(const std::string &validatorAddress) const;

  std::uint64_t totalConsensusWeight() const;
  // Commitment to the exact registry contents (SHA-256 of its canonical
  // text serialization).
  // H("VALSET", encode()).
  crypto::Hash256 validatorSetRoot() const;

  std::vector<std::string> validatorAddresses() const;
  std::vector<std::string> activeValidatorAddresses() const;
  std::vector<std::string> eligibleValidatorAddresses() const;
  std::vector<std::string> jailedValidatorAddresses() const;
  std::vector<std::string> pendingValidatorAddresses() const;
  std::vector<std::string> exitRequestedValidatorAddresses() const;

  std::size_t size() const;
  std::size_t activeCount() const;
  // Incremental commitment to address and consensus weight only. Lifecycle
  // status remains in validatorSetRoot(), not this stake-domain commitment.
  crypto::Hash256 stateRoot() const;
  MerkleProof inclusionProof(const std::string &validatorAddress) const;

  bool isValid() const;

  // True only if both hold the same immutable entries, hence equal bytes.
  bool sharesWith(const ValidatorRegistry &other) const {
    return m_entries.sharesWith(other.m_entries);
  }

  // One complete registration and lifecycle record per validator address.
  void updateTree(core::DomainTree &tree, const ValidatorRegistry *previous) const;
  static ValidatorRegistry fromTree(const core::DomainTree &tree);

  std::string encode() const;
  // Throws for anything but the canonical bytes of one valid registry.
  static ValidatorRegistry decode(std::string_view bytes);

private:
  utils::PersistentMap<std::string, ValidatorRegistryEntry> m_entries;
  SparseMerkleTree m_stateTree;
};

/*
 * Immutable-by-height validator-set snapshots used to verify historical QCs.
 * A QC must be checked against the set that was active for its own height,
 * never against the node's current registry.
 */
class ValidatorSetHistory {
public:
  using Changes = utils::PersistentMap<std::uint64_t, ValidatorRegistry>;
  static constexpr std::size_t DEFAULT_CACHE_CAPACITY = 64;

  void attachBackingStore(
      std::shared_ptr<ValidatorSetBackingStore> backingStore,
      std::size_t maxCachedSets = DEFAULT_CACHE_CAPACITY);
  static std::optional<ValidatorSetHistory> openFromBackingStore(
      std::shared_ptr<ValidatorSetBackingStore> backingStore,
      std::uint64_t highestHeight,
      std::size_t maxCachedSets = DEFAULT_CACHE_CAPACITY,
      std::uint64_t firstSetHeight = 1);
  void flushToBackingStore();

  bool isDiskBacked() const;
  std::size_t cachedSetCount() const;
  std::size_t maxCachedSets() const;
  std::size_t uncommittedChangeCount() const;
  std::size_t inMemorySetCount() const;
  std::uint64_t totalChangeCount() const;

  bool recordSet(std::uint64_t height, const ValidatorRegistry &registry);
  bool hasSet(std::uint64_t height) const;
  // A registry shares immutable roots. The returned version survives eviction
  // and later commits even when the cache capacity is zero.
  ValidatorRegistry setAt(std::uint64_t height) const;
  std::shared_ptr<const ValidatorRegistry>
  setAtShared(std::uint64_t height) const;
  std::uint64_t highestRecordedHeight() const;
  // Full audit of every recorded set, including the durable prefix.
  bool isValid() const;
  bool changesOnlyAtBoundaries(std::uint64_t epochLength) const;
  // Check the opened tip and changes since then, including older offsets
  // whenever the backing store supplied a summary for this exact version.
  bool isLatestChangeValid(std::uint64_t epochLength) const;
  std::string summary() const;
  std::string serialize() const;

  // Stream every recorded validator-set change in ascending height order
  // without materializing all historical sets in memory.
  bool forEachChange(
      const std::function<bool(std::uint64_t, const ValidatorRegistry &)>
          &visitor) const;

  // Exact stored representation: the first height plus one registry for
  // every height at which the set changed.
  std::uint64_t firstRecordedHeight() const;
  Changes recordedChanges() const;

  // The same history restricted to heights >= fromHeight. Lookups for every
  // retained height return exactly the registry the full history returns.
  // Throws std::out_of_range when fromHeight is not recorded.
  ValidatorSetHistory windowFrom(std::uint64_t fromHeight) const;

  // Rebuilds a history from its stored representation (for example, a
  // checkpoint snapshot window). Returns nullopt unless the result isValid().
  static std::optional<ValidatorSetHistory>
  restore(std::uint64_t firstHeight, std::uint64_t highestHeight,
          std::map<std::uint64_t, ValidatorRegistry> changes);

private:
  bool auditChanges(std::uint64_t epochLength) const;
  void appendChange(std::uint64_t height, const ValidatorRegistry &registry);
  bool visitChangesAfter(
      std::uint64_t after,
      const std::function<bool(std::uint64_t, const ValidatorRegistry &)> &visitor) const;
  std::shared_ptr<const ValidatorRegistry>
  loadDiskChange(std::uint64_t changeHeight) const;

  std::uint64_t m_firstHeight = 0;
  std::uint64_t m_highestHeight = 0;
  // An epoch length divides every change offset (height - 1) iff it divides
  // their GCD. The first snapshot is a baseline, even in a mid-epoch window.
  std::uint64_t m_changeOffsetGcd = 0;
  bool m_completeOffsetGcd = true;
  std::uint64_t m_changeCount = 0;
  std::uint64_t m_latestChangeHeight = 0;
  std::uint64_t m_persistedChangeHeight = 0;
  std::optional<ValidatorRegistry> m_latestSet;
  // In standalone mode holds every change; in disk-backed mode holds only
  // uncommitted transactional overlay changes until flushToBackingStore().
  Changes m_setsByHeight;
  std::shared_ptr<ValidatorSetBackingStore> m_backingStore;
  std::shared_ptr<utils::BoundedLruCache<
      std::uint64_t, std::shared_ptr<const ValidatorRegistry>>>
      m_cache;
};

} // namespace nodo::core

#endif
