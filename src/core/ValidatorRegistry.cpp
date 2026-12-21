#include "core/DomainTree.hpp"
#include "utils/SafeScalar.hpp"
#include "utils/Amount.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "core/StateRootCalculator.hpp"

#include "consensus/ConsensusWeight.hpp"
#include "crypto/AddressDerivation.hpp"
#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <iterator>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::core {

namespace {

bool isSafeScalar(const std::string &value) {
  return utils::isSafeDelimitedText(value, std::string::npos, ";{}[]\n\r\t");
}

} // namespace

std::string
validatorRegistrationStatusToString(ValidatorRegistrationStatus status) {
  switch (status) {
  case ValidatorRegistrationStatus::PENDING_ACTIVATION:
    return "PENDING_ACTIVATION";
  case ValidatorRegistrationStatus::ACTIVE:
    return "ACTIVE";
  case ValidatorRegistrationStatus::JAILED:
    return "JAILED";
  case ValidatorRegistrationStatus::EXIT_REQUESTED:
    return "EXIT_REQUESTED";
  case ValidatorRegistrationStatus::EXITED:
    return "EXITED";
  case ValidatorRegistrationStatus::DEACTIVATED:
    return "DEACTIVATED";
  case ValidatorRegistrationStatus::UNKNOWN:
  default:
    return "UNKNOWN";
  }
}

ValidatorRegistrationStatus
validatorRegistrationStatusFromString(const std::string &value) {
  if (value == "PENDING_ACTIVATION")
    return ValidatorRegistrationStatus::PENDING_ACTIVATION;
  if (value == "ACTIVE")
    return ValidatorRegistrationStatus::ACTIVE;
  if (value == "JAILED")
    return ValidatorRegistrationStatus::JAILED;
  if (value == "EXIT_REQUESTED")
    return ValidatorRegistrationStatus::EXIT_REQUESTED;
  if (value == "EXITED")
    return ValidatorRegistrationStatus::EXITED;
  if (value == "DEACTIVATED")
    return ValidatorRegistrationStatus::DEACTIVATED;
  return ValidatorRegistrationStatus::UNKNOWN;
}

ValidatorRegistrationRecord::ValidatorRegistrationRecord()
    : m_validatorAddress(""), m_validatorPublicKey(), m_activationEpoch(0),
      m_metadataId(""), m_registeredAt(0), m_proofOfPossession(""),
      m_verifiedBlsKey(std::nullopt) {}

ValidatorRegistrationRecord::ValidatorRegistrationRecord(
    std::string validatorAddress, crypto::PublicKey validatorPublicKey,
    std::uint64_t activationEpoch, std::string metadataId,
    std::int64_t registeredAt, std::string proofOfPossession)
    : m_validatorAddress(std::move(validatorAddress)),
      m_validatorPublicKey(std::move(validatorPublicKey)),
      m_activationEpoch(activationEpoch),
      m_metadataId(std::move(metadataId)), m_registeredAt(registeredAt),
      m_proofOfPossession(std::move(proofOfPossession)),
      m_verifiedBlsKey(
          crypto::VerifiedBlsPublicKey::tryVerify(
              m_validatorPublicKey, m_proofOfPossession)) {}

ValidatorRegistrationRecord::ValidatorRegistrationRecord(
    std::string validatorAddress, const crypto::KeyPair &validatorKeyPair,
    std::uint64_t activationEpoch, std::string metadataId,
    std::int64_t registeredAt)
    : ValidatorRegistrationRecord(
          std::move(validatorAddress), validatorKeyPair.publicKey(),
          activationEpoch, std::move(metadataId), registeredAt,
          crypto::Bls12381SignatureProvider::createProofOfPossession(
              validatorKeyPair.publicKey(), validatorKeyPair.privateKeyForSigningOnly())) {}

const std::string &ValidatorRegistrationRecord::validatorAddress() const {
  return m_validatorAddress;
}

const crypto::PublicKey &
ValidatorRegistrationRecord::validatorPublicKey() const {
  return m_validatorPublicKey;
}

std::uint64_t ValidatorRegistrationRecord::activationEpoch() const {
  return m_activationEpoch;
}

const std::string &ValidatorRegistrationRecord::metadataId() const {
  return m_metadataId;
}

std::int64_t ValidatorRegistrationRecord::registeredAt() const {
  return m_registeredAt;
}

const std::string &ValidatorRegistrationRecord::proofOfPossession() const {
  return m_proofOfPossession;
}

const std::optional<crypto::VerifiedBlsPublicKey> &
ValidatorRegistrationRecord::verifiedBlsKey() const {
  return m_verifiedBlsKey;
}

crypto::Hash256 ValidatorRegistrationRecord::publicKeyFingerprint() const {
  return m_validatorPublicKey.fingerprint();
}

bool ValidatorRegistrationRecord::isValid() const {
  if (!isSafeScalar(m_validatorAddress) || !isSafeScalar(m_metadataId)) {
    return false;
  }

  if (!m_validatorPublicKey.isValid()) {
    return false;
  }
  if (!m_verifiedBlsKey.has_value()) {
    return false;
  }

  if (!isSafeScalar(m_validatorPublicKey.keyMaterial())) {
    return false;
  }

  if (m_activationEpoch == 0 || m_registeredAt <= 0) {
    return false;
  }

  const crypto::Address address =
      crypto::Address::fromString(m_validatorAddress);

  if (!address.isValid()) {
    return false;
  }

  /*
   * Binding rule:
   * A validator address must be derived from the validator public key.
   */
  if (!crypto::AddressDerivation::verifyAddressForPublicKey(
          address, m_validatorPublicKey)) {
    return false;
  }

  return true;
}

crypto::Hash256 ValidatorRegistrationRecord::deterministicId() const {
  return crypto::taggedHash("VALIDATOR-REGISTRATION", encode());
}

std::string ValidatorRegistrationRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::VALIDATOR_REGISTRATION);
  serialization::writeAccount(writer, m_validatorAddress);
  serialization::writePublicKey(writer, m_validatorPublicKey);
  writer.writeUInt64(m_activationEpoch);
  writer.writeString(m_metadataId);
  writer.writeInt64(m_registeredAt);
  serialization::writeHexBytes(writer, m_proofOfPossession);
  return writer.byteString();
}

ValidatorRegistrationRecord
ValidatorRegistrationRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATOR_REGISTRATION, bytes, 65536);
  std::string address = serialization::readAccount(reader);
  crypto::PublicKey key = serialization::readPublicKey(reader);
  const std::uint64_t activationEpoch = reader.readUInt64();
  std::string metadataId = reader.readString();
  const std::int64_t registeredAt = reader.readInt64();
  std::string proof = serialization::readHexBytes(reader, 4096);
  reader.requireFullyConsumed();
  ValidatorRegistrationRecord record(std::move(address), std::move(key),
                                     activationEpoch, std::move(metadataId),
                                     registeredAt, std::move(proof));
  if (!record.isValid()) {
    throw std::invalid_argument("Encoded validator registration is invalid.");
  }
  return record;
}

ValidatorRegistryEntry::ValidatorRegistryEntry()
    : m_registrationRecord(), m_status(ValidatorRegistrationStatus::UNKNOWN),
      m_lastUpdatedAt(0), m_stakeAmount(0), m_jailUntilEpoch(0),
      m_exitRequestHeight(0), m_ownerAddress("") {}

ValidatorRegistryEntry::ValidatorRegistryEntry(
    ValidatorRegistrationRecord registrationRecord,
    ValidatorRegistrationStatus status, std::int64_t lastUpdatedAt)
    : m_registrationRecord(std::move(registrationRecord)), m_status(status),
      m_lastUpdatedAt(lastUpdatedAt), m_stakeAmount(0), m_jailUntilEpoch(0),
      m_exitRequestHeight(0), m_ownerAddress("") {}

ValidatorRegistryEntry::ValidatorRegistryEntry(
    ValidatorRegistrationRecord registrationRecord,
    ValidatorRegistrationStatus status, std::int64_t lastUpdatedAt,
    std::uint64_t stakeAmount, std::uint64_t jailUntilEpoch,
    std::uint64_t exitRequestHeight, std::string ownerAddress)
    : m_registrationRecord(std::move(registrationRecord)), m_status(status),
      m_lastUpdatedAt(lastUpdatedAt), m_stakeAmount(stakeAmount),
      m_jailUntilEpoch(jailUntilEpoch), m_exitRequestHeight(exitRequestHeight),
      m_ownerAddress(std::move(ownerAddress)) {}

const ValidatorRegistrationRecord &
ValidatorRegistryEntry::registrationRecord() const {
  return m_registrationRecord;
}

ValidatorRegistrationStatus ValidatorRegistryEntry::status() const {
  return m_status;
}

std::int64_t ValidatorRegistryEntry::lastUpdatedAt() const {
  return m_lastUpdatedAt;
}

std::uint64_t ValidatorRegistryEntry::stakeAmount() const {
  return m_stakeAmount;
}

std::uint64_t ValidatorRegistryEntry::consensusWeight() const {
  return nodo::consensus::ConsensusWeight::weightFromStake(m_stakeAmount);
}

std::uint64_t ValidatorRegistryEntry::jailUntilEpoch() const {
  return m_jailUntilEpoch;
}

std::uint64_t ValidatorRegistryEntry::exitRequestHeight() const {
  return m_exitRequestHeight;
}

const std::string &ValidatorRegistryEntry::ownerAddress() const {
  return m_ownerAddress;
}

bool ValidatorRegistryEntry::eligibleForConsensus() const {
  return m_status == ValidatorRegistrationStatus::ACTIVE &&
         m_stakeAmount >= ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS &&
         consensusWeight() > 0;
}

bool ValidatorRegistryEntry::jailed() const {
  return m_status == ValidatorRegistrationStatus::JAILED;
}

bool ValidatorRegistryEntry::exited() const {
  return m_status == ValidatorRegistrationStatus::EXITED ||
         m_status == ValidatorRegistrationStatus::DEACTIVATED;
}

bool ValidatorRegistryEntry::active() const {
  return m_status == ValidatorRegistrationStatus::ACTIVE;
}

bool ValidatorRegistryEntry::isValid() const {
  if (!m_registrationRecord.isValid()) {
    return false;
  }

  if (m_status == ValidatorRegistrationStatus::UNKNOWN) {
    return false;
  }

  if (m_lastUpdatedAt <= 0) {
    return false;
  }

  if (m_lastUpdatedAt < m_registrationRecord.registeredAt()) {
    return false;
  }

  // Stake is represented by utils::Amount in the state machine. A wider value
  // cannot be backed by a valid stake account even if it fits in the registry.
  if (m_stakeAmount > utils::Amount::MAX_RAW_UNITS) {
    return false;
  }

  // ACTIVE is a lifecycle state, not proof of current consensus eligibility.
  // A validator may remain auditable as ACTIVE after its epoch stake falls
  // below the minimum; eligibleForConsensus() still assigns it zero weight.
  return true;
}

std::string ValidatorRegistryEntry::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt8(static_cast<std::uint8_t>(m_status));
  writer.writeInt64(m_lastUpdatedAt);
  writer.writeUInt64(m_stakeAmount);
  writer.writeUInt64(m_jailUntilEpoch);
  writer.writeUInt64(m_exitRequestHeight);
  writer.writeString(m_ownerAddress);
  writer.writeString(m_registrationRecord.encode());
  return writer.byteString();
}

ValidatorRegistryEntry ValidatorRegistryEntry::decode(std::string_view bytes) {
  serialization::CanonicalReader reader{std::string(bytes), 65536};
  const ValidatorRegistrationStatus status = serialization::readEnum(
      reader, ValidatorRegistrationStatus::DEACTIVATED);
  const std::int64_t lastUpdatedAt = reader.readInt64();
  const std::uint64_t stakeAmount = reader.readAmount().rawUnits();
  const std::uint64_t jailUntilEpoch = reader.readUInt64();
  const std::uint64_t exitRequestHeight = reader.readUInt64();
  std::string ownerAddress = reader.readString();
  ValidatorRegistrationRecord registration =
      ValidatorRegistrationRecord::decode(reader.readString());
  reader.requireFullyConsumed();
  ValidatorRegistryEntry entry(std::move(registration), status, lastUpdatedAt,
                               stakeAmount, jailUntilEpoch, exitRequestHeight,
                               std::move(ownerAddress));
  if (!entry.isValid()) {
    throw std::invalid_argument("Encoded validator entry is invalid.");
  }
  return entry;
}

std::string
validatorRegistryUpdateStatusToString(ValidatorRegistryUpdateStatus status) {
  switch (status) {
  case ValidatorRegistryUpdateStatus::ACCEPTED:
    return "ACCEPTED";
  case ValidatorRegistryUpdateStatus::DUPLICATE:
    return "DUPLICATE";
  case ValidatorRegistryUpdateStatus::DEACTIVATED:
    return "DEACTIVATED";
  case ValidatorRegistryUpdateStatus::JAILED:
    return "JAILED";
  case ValidatorRegistryUpdateStatus::UNJAILED:
    return "UNJAILED";
  case ValidatorRegistryUpdateStatus::EXIT_REQUESTED:
    return "EXIT_REQUESTED";
  case ValidatorRegistryUpdateStatus::ACTIVATED:
    return "ACTIVATED";
  case ValidatorRegistryUpdateStatus::KEY_ROTATED:
    return "KEY_ROTATED";
  case ValidatorRegistryUpdateStatus::CONFLICTING_PUBLIC_KEY:
    return "CONFLICTING_PUBLIC_KEY";
  case ValidatorRegistryUpdateStatus::INVALID_RECORD:
    return "INVALID_RECORD";
  case ValidatorRegistryUpdateStatus::INVALID_REGISTRY:
    return "INVALID_REGISTRY";
  case ValidatorRegistryUpdateStatus::ALREADY_ACTIVE:
    return "ALREADY_ACTIVE";
  case ValidatorRegistryUpdateStatus::ALREADY_JAILED:
    return "ALREADY_JAILED";
  case ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION:
    return "INVALID_STATUS_TRANSITION";
  case ValidatorRegistryUpdateStatus::INSUFFICIENT_STAKE:
    return "INSUFFICIENT_STAKE";
  default:
    return "INVALID_REGISTRY";
  }
}

ValidatorRegistryUpdateResult::ValidatorRegistryUpdateResult()
    : m_status(ValidatorRegistryUpdateStatus::INVALID_REGISTRY),
      m_reason("Uninitialized registry update result."), m_entry() {}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::accepted(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::ACCEPTED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::duplicate(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::DUPLICATE;
  result.m_reason = "Validator registration already exists.";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::deactivated(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::DEACTIVATED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::jailed(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::JAILED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::unjailed(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::UNJAILED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::exitRequested(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::EXIT_REQUESTED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::activated(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::ACTIVATED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::keyRotated(ValidatorRegistryEntry entry) {
  ValidatorRegistryUpdateResult result;
  result.m_status = ValidatorRegistryUpdateStatus::KEY_ROTATED;
  result.m_reason = "";
  result.m_entry = std::move(entry);
  return result;
}

ValidatorRegistryUpdateResult
ValidatorRegistryUpdateResult::rejected(ValidatorRegistryUpdateStatus status,
                                        std::string reason) {
  ValidatorRegistryUpdateResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

ValidatorRegistryUpdateStatus ValidatorRegistryUpdateResult::status() const {
  return m_status;
}

const std::string &ValidatorRegistryUpdateResult::reason() const {
  return m_reason;
}

const ValidatorRegistryEntry &ValidatorRegistryUpdateResult::entry() const {
  return m_entry;
}

bool ValidatorRegistryUpdateResult::accepted() const {
  return m_status == ValidatorRegistryUpdateStatus::ACCEPTED;
}

bool ValidatorRegistryUpdateResult::duplicate() const {
  return m_status == ValidatorRegistryUpdateStatus::DUPLICATE;
}

bool ValidatorRegistryUpdateResult::deactivated() const {
  return m_status == ValidatorRegistryUpdateStatus::DEACTIVATED;
}

bool ValidatorRegistryUpdateResult::success() const {
  return m_status == ValidatorRegistryUpdateStatus::ACCEPTED ||
         m_status == ValidatorRegistryUpdateStatus::DUPLICATE ||
         m_status == ValidatorRegistryUpdateStatus::DEACTIVATED ||
         m_status == ValidatorRegistryUpdateStatus::JAILED ||
         m_status == ValidatorRegistryUpdateStatus::UNJAILED ||
         m_status == ValidatorRegistryUpdateStatus::EXIT_REQUESTED ||
         m_status == ValidatorRegistryUpdateStatus::ACTIVATED ||
         m_status == ValidatorRegistryUpdateStatus::KEY_ROTATED;
}

std::string ValidatorRegistryUpdateResult::serialize() const {
  std::ostringstream oss;

  oss << "ValidatorRegistryUpdateResult{"
      << "status=" << validatorRegistryUpdateStatusToString(m_status)
      << ";reason=" << m_reason
      << ";entry=" << (m_entry.isValid()
                          ? m_entry.registrationRecord().validatorAddress()
                          : "INVALID")
      << "}";

  return oss.str();
}

ValidatorRegistry::ValidatorRegistry() : m_entries(), m_stateTree() {}

bool ValidatorRegistry::restoreEntry(const ValidatorRegistryEntry &entry) {
  if (!entry.isValid()) {
    return false;
  }

  const std::string &address = entry.registrationRecord().validatorAddress();
  if (!isSafeScalar(address) || m_entries.find(address) != m_entries.end()) {
    return false;
  }

  SparseMerkleTree updated = m_stateTree;
  updated.update(StateRootCalculator::addressKey(address),
                 StateRootCalculator::validatorLeafHash(entry));
  m_entries.emplace(address, entry);

  if (!isValid()) {
    m_entries.erase(address);
    return false;
  }

  m_stateTree = std::move(updated);
  return true;
}

ValidatorRegistryUpdateResult ValidatorRegistry::registerValidator(
    const ValidatorRegistrationRecord &registrationRecord) {
  return registerValidator(registrationRecord, MIN_VALIDATOR_STAKE_RAW_UNITS,
                           registrationRecord.validatorAddress());
}

ValidatorRegistryUpdateResult ValidatorRegistry::registerValidator(
    const ValidatorRegistrationRecord &registrationRecord,
    std::uint64_t stakeAmount, const std::string &ownerAddress) {
  if (!registrationRecord.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Invalid validator registration record.");
  }

  if (stakeAmount < MIN_VALIDATOR_STAKE_RAW_UNITS ||
      consensusWeightFromStake(stakeAmount) == 0) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INSUFFICIENT_STAKE,
        "Validator registration is below the minimum stake.");
  }

  if (!isSafeScalar(ownerAddress)) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator owner address is invalid.");
  }

  const std::string &address = registrationRecord.validatorAddress();

  const auto existing = m_entries.find(address);

  if (existing != m_entries.end()) {
    if (!existing->second.isValid()) {
      return ValidatorRegistryUpdateResult::rejected(
          ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
          "Existing validator registry entry is invalid.");
    }

    if (existing->second.registrationRecord().publicKeyFingerprint() ==
        registrationRecord.publicKeyFingerprint()) {
      return ValidatorRegistryUpdateResult::duplicate(existing->second);
    }

    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::CONFLICTING_PUBLIC_KEY,
        "Validator address is already bound to a different public key.");
  }

  ValidatorRegistryEntry entry(
      registrationRecord, ValidatorRegistrationStatus::ACTIVE,
      registrationRecord.registeredAt(), stakeAmount, 0, 0, ownerAddress);

  if (!entry.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator registry entry would be invalid.");
  }

  SparseMerkleTree updated = m_stateTree;
  updated.update(StateRootCalculator::addressKey(address),
                 StateRootCalculator::validatorLeafHash(entry));
  m_entries.emplace(address, entry);

  if (!isValid()) {
    m_entries.erase(address);

    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Validator registry failed post-registration audit.");
  }

  m_stateTree = std::move(updated);
  return ValidatorRegistryUpdateResult::accepted(entry);
}

ValidatorRegistryUpdateResult ValidatorRegistry::registerPendingValidator(
    const ValidatorRegistrationRecord &registrationRecord,
    std::uint64_t stakeAmount, const std::string &ownerAddress) {
  if (!registrationRecord.isValid() ||
      stakeAmount < MIN_VALIDATOR_STAKE_RAW_UNITS ||
      !isSafeScalar(ownerAddress)) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Pending validator registration is invalid or below minimum stake.");
  }
  const std::string &address = registrationRecord.validatorAddress();
  if (m_entries.find(address) != m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::DUPLICATE,
        "Validator is already registered.");
  }
  ValidatorRegistryEntry entry(
      registrationRecord, ValidatorRegistrationStatus::PENDING_ACTIVATION,
      registrationRecord.registeredAt(), stakeAmount, 0, 0, ownerAddress);
  if (!entry.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Pending validator entry is invalid.");
  }
  SparseMerkleTree updated = m_stateTree;
  updated.update(StateRootCalculator::addressKey(address),
                 StateRootCalculator::validatorLeafHash(entry));
  m_entries.emplace(address, entry);
  if (!isValid()) {
    m_entries.erase(address);
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Validator registry failed pending-registration audit.");
  }
  m_stateTree = std::move(updated);
  return ValidatorRegistryUpdateResult::accepted(entry);
}

ValidatorRegistryUpdateResult
ValidatorRegistry::deactivateValidator(const std::string &validatorAddress,
                                       std::int64_t timestamp) {
  if (!isSafeScalar(validatorAddress)) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator address is invalid.");
  }

  if (timestamp <= 0) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Deactivation timestamp must be positive.");
  }

  auto existing = m_entries.find(validatorAddress);

  if (existing == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  ValidatorRegistryEntry updatedEntry(
      existing->second.registrationRecord(),
      ValidatorRegistrationStatus::DEACTIVATED, timestamp,
      existing->second.stakeAmount(), existing->second.jailUntilEpoch(),
      existing->second.exitRequestHeight(), existing->second.ownerAddress());

  if (!updatedEntry.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Deactivated validator entry would be invalid.");
  }

  m_entries.insert_or_assign(validatorAddress, updatedEntry);

  if (!isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Validator registry failed post-deactivation audit.");
  }

  return ValidatorRegistryUpdateResult::deactivated(updatedEntry);
}

bool ValidatorRegistry::hasValidator(
    const std::string &validatorAddress) const {
  return m_entries.find(validatorAddress) != m_entries.end();
}

bool ValidatorRegistry::isActiveValidator(
    const std::string &validatorAddress) const {
  const auto entry = m_entries.find(validatorAddress);

  if (entry == m_entries.end()) {
    return false;
  }

  return entry->second.active();
}

bool ValidatorRegistry::verifyValidatorIdentity(
    const std::string &validatorAddress,
    const crypto::PublicKey &validatorPublicKey) const {
  const auto entry = m_entries.find(validatorAddress);

  if (entry == m_entries.end()) {
    return false;
  }

  if (!entry->second.active()) {
    return false;
  }

  if (!validatorPublicKey.isValid()) {
    return false;
  }

  if (entry->second.registrationRecord().publicKeyFingerprint() !=
      validatorPublicKey.fingerprint()) {
    return false;
  }

  const crypto::Address address = crypto::Address::fromString(validatorAddress);

  return crypto::AddressDerivation::verifyAddressForPublicKey(
      address, validatorPublicKey);
}

const ValidatorRegistryEntry *
ValidatorRegistry::entryForAddress(const std::string &validatorAddress) const {
  const auto entry = m_entries.find(validatorAddress);

  if (entry == m_entries.end()) {
    return nullptr;
  }

  return &entry->second;
}

std::vector<std::string> ValidatorRegistry::validatorAddresses() const {
  std::vector<std::string> addresses;
  addresses.reserve(m_entries.size());

  for (const auto &[address, entry] : m_entries) {
    (void)entry;
    addresses.push_back(address);
  }

  return addresses;
}

std::vector<std::string> ValidatorRegistry::activeValidatorAddresses() const {
  std::vector<std::string> addresses;

  for (const auto &[address, entry] : m_entries) {
    if (entry.active()) {
      addresses.push_back(address);
    }
  }

  return addresses;
}

std::vector<std::string> ValidatorRegistry::eligibleValidatorAddresses() const {
  std::vector<std::string> addresses;

  for (const auto &[address, entry] : m_entries) {
    if (entry.eligibleForConsensus()) {
      addresses.push_back(address);
    }
  }

  return addresses;
}

std::vector<std::string> ValidatorRegistry::jailedValidatorAddresses() const {
  std::vector<std::string> addresses;

  for (const auto &[address, entry] : m_entries) {
    if (entry.jailed()) {
      addresses.push_back(address);
    }
  }

  return addresses;
}

std::vector<std::string> ValidatorRegistry::pendingValidatorAddresses() const {
  std::vector<std::string> addresses;

  for (const auto &[address, entry] : m_entries) {
    if (entry.status() == ValidatorRegistrationStatus::PENDING_ACTIVATION) {
      addresses.push_back(address);
    }
  }

  return addresses;
}

std::vector<std::string>
ValidatorRegistry::exitRequestedValidatorAddresses() const {
  std::vector<std::string> addresses;

  for (const auto &[address, entry] : m_entries) {
    if (entry.status() == ValidatorRegistrationStatus::EXIT_REQUESTED) {
      addresses.push_back(address);
    }
  }

  return addresses;
}

bool ValidatorRegistry::isEligibleForConsensus(
    const std::string &validatorAddress) const {
  const auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return false;
  }
  return it->second.eligibleForConsensus();
}

ValidatorRegistryUpdateResult
ValidatorRegistry::activateValidator(const std::string &validatorAddress,
                                     std::uint64_t currentEpoch,
                                     std::int64_t timestamp) {
  auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  const ValidatorRegistryEntry existing = it->second;

  if (existing.status() == ValidatorRegistrationStatus::ACTIVE) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::ALREADY_ACTIVE,
        "Validator is already active.");
  }

  if (existing.status() != ValidatorRegistrationStatus::PENDING_ACTIVATION) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Only PENDING_ACTIVATION validators can be activated.");
  }

  if (existing.registrationRecord().activationEpoch() > currentEpoch) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Activation epoch has not been reached.");
  }

  if (existing.stakeAmount() < MIN_VALIDATOR_STAKE_RAW_UNITS ||
      existing.consensusWeight() == 0) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INSUFFICIENT_STAKE,
        "Validator stake is below the minimum required for activation.");
  }

  ValidatorRegistryEntry updated(
      existing.registrationRecord(), ValidatorRegistrationStatus::ACTIVE,
      timestamp, existing.stakeAmount(), existing.jailUntilEpoch(),
      existing.exitRequestHeight(), existing.ownerAddress());

  m_entries.insert_or_assign(validatorAddress, updated);
  if (!isValid()) {
    m_entries.insert_or_assign(validatorAddress, existing);
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Activation would overflow the total consensus voting weight.");
  }
  return ValidatorRegistryUpdateResult::activated(updated);
}

ValidatorRegistryUpdateResult
ValidatorRegistry::jailValidator(const std::string &validatorAddress,
                                 std::uint64_t jailUntilEpoch,
                                 std::int64_t timestamp) {
  auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  const ValidatorRegistryEntry &existing = it->second;

  if (existing.status() == ValidatorRegistrationStatus::JAILED) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::ALREADY_JAILED,
        "Validator is already jailed.");
  }

  if (existing.status() != ValidatorRegistrationStatus::ACTIVE) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Only ACTIVE validators can be jailed.");
  }

  ValidatorRegistryEntry updated(
      existing.registrationRecord(), ValidatorRegistrationStatus::JAILED,
      timestamp, existing.stakeAmount(), jailUntilEpoch,
      existing.exitRequestHeight(), existing.ownerAddress());

  m_entries.insert_or_assign(validatorAddress, updated);
  return ValidatorRegistryUpdateResult::jailed(updated);
}

ValidatorRegistryUpdateResult
ValidatorRegistry::unjailValidator(const std::string &validatorAddress,
                                   std::uint64_t currentEpoch,
                                   std::int64_t timestamp) {
  auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  const ValidatorRegistryEntry existing = it->second;

  if (existing.status() != ValidatorRegistrationStatus::JAILED) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Only JAILED validators can be unjailed.");
  }

  if (existing.jailUntilEpoch() > currentEpoch) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Jail period has not elapsed (until epoch " +
            std::to_string(existing.jailUntilEpoch()) + ").");
  }

  if (existing.stakeAmount() < MIN_VALIDATOR_STAKE_RAW_UNITS ||
      existing.consensusWeight() == 0) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INSUFFICIENT_STAKE,
        "Validator stake is below the minimum required for unjail.");
  }

  ValidatorRegistryEntry updated(
      existing.registrationRecord(), ValidatorRegistrationStatus::ACTIVE,
      timestamp, existing.stakeAmount(), 0, existing.exitRequestHeight(),
      existing.ownerAddress());

  m_entries.insert_or_assign(validatorAddress, updated);
  if (!isValid()) {
    m_entries.insert_or_assign(validatorAddress, existing);
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Unjailing would overflow the total consensus voting weight.");
  }
  return ValidatorRegistryUpdateResult::unjailed(updated);
}

ValidatorRegistryUpdateResult
ValidatorRegistry::requestExit(const std::string &validatorAddress,
                               std::uint64_t requestHeight,
                               std::int64_t timestamp) {
  auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  const ValidatorRegistryEntry &existing = it->second;

  const bool canExit =
      existing.status() == ValidatorRegistrationStatus::ACTIVE ||
      existing.status() == ValidatorRegistrationStatus::JAILED;

  if (!canExit) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Only ACTIVE or JAILED validators can request exit.");
  }

  ValidatorRegistryEntry updated(existing.registrationRecord(),
                                 ValidatorRegistrationStatus::EXIT_REQUESTED,
                                 timestamp, existing.stakeAmount(),
                                 existing.jailUntilEpoch(), requestHeight,
                                 existing.ownerAddress());

  m_entries.insert_or_assign(validatorAddress, updated);
  return ValidatorRegistryUpdateResult::exitRequested(updated);
}

ValidatorRegistryUpdateResult
ValidatorRegistry::completeExit(const std::string &validatorAddress,
                                std::int64_t timestamp) {
  auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  const ValidatorRegistryEntry &existing = it->second;

  if (existing.status() != ValidatorRegistrationStatus::EXIT_REQUESTED) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Only EXIT_REQUESTED validators can complete exit.");
  }

  ValidatorRegistryEntry updated(
      existing.registrationRecord(), ValidatorRegistrationStatus::EXITED,
      timestamp, existing.stakeAmount(), existing.jailUntilEpoch(),
      existing.exitRequestHeight(), existing.ownerAddress());

  m_entries.insert_or_assign(validatorAddress, updated);
  return ValidatorRegistryUpdateResult::deactivated(updated);
}

ValidatorRegistryUpdateResult
ValidatorRegistry::updateStake(const std::string &validatorAddress,
                               std::uint64_t newStakeAmount,
                               std::int64_t timestamp) {
  auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator is not registered.");
  }

  const ValidatorRegistryEntry existing = it->second;

  ValidatorRegistryEntry updated(
      existing.registrationRecord(), existing.status(), timestamp,
      newStakeAmount, existing.jailUntilEpoch(), existing.exitRequestHeight(),
      existing.ownerAddress());

  if (!updated.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Stake update would produce an invalid validator registry entry.");
  }

  SparseMerkleTree updatedTree = m_stateTree;
  updatedTree.update(StateRootCalculator::addressKey(validatorAddress),
                     StateRootCalculator::validatorLeafHash(updated));
  m_entries.insert_or_assign(validatorAddress, updated);
  if (!isValid()) {
    m_entries.insert_or_assign(validatorAddress, existing);
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Stake update would overflow the total consensus voting weight.");
  }
  m_stateTree = std::move(updatedTree);
  return ValidatorRegistryUpdateResult::accepted(updated);
}

ValidatorRegistryUpdateResult ValidatorRegistry::rotateValidatorKey(
    const std::string &oldValidatorAddress,
    const ValidatorRegistrationRecord &newRegistrationRecord,
    std::int64_t timestamp) {
  if (!isSafeScalar(oldValidatorAddress) || timestamp <= 0 ||
      !newRegistrationRecord.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator key rotation request is invalid.");
  }

  const std::string &newValidatorAddress =
      newRegistrationRecord.validatorAddress();
  if (oldValidatorAddress == newValidatorAddress) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::CONFLICTING_PUBLIC_KEY,
        "Validator key rotation must bind to a new validator address.");
  }

  auto existing = m_entries.find(oldValidatorAddress);
  if (existing == m_entries.end() || !existing->second.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Existing validator is not registered or is invalid.");
  }

  if (m_entries.find(newValidatorAddress) != m_entries.end()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::DUPLICATE,
        "New validator address is already registered.");
  }

  const ValidatorRegistryEntry previous = existing->second;
  if (previous.status() == ValidatorRegistrationStatus::EXITED ||
      previous.status() == ValidatorRegistrationStatus::DEACTIVATED ||
      previous.status() == ValidatorRegistrationStatus::EXIT_REQUESTED) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_STATUS_TRANSITION,
        "Exited, deactivated, or exiting validators cannot rotate keys.");
  }

  if (previous.ownerAddress().empty() ||
      !isSafeScalar(previous.ownerAddress())) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Validator has no valid owner address for key rotation.");
  }

  ValidatorRegistryEntry rotated(
      newRegistrationRecord, previous.status(), timestamp,
      previous.stakeAmount(), previous.jailUntilEpoch(),
      previous.exitRequestHeight(), previous.ownerAddress());

  if (!rotated.isValid()) {
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_RECORD,
        "Rotated validator registry entry would be invalid.");
  }

  SparseMerkleTree updatedTree = m_stateTree;
  if (!updatedTree.erase(StateRootCalculator::addressKey(oldValidatorAddress)))
    throw std::logic_error("Validator state commitment is inconsistent.");
  updatedTree.update(StateRootCalculator::addressKey(newValidatorAddress),
                     StateRootCalculator::validatorLeafHash(rotated));
  m_entries.erase(oldValidatorAddress);
  m_entries.emplace(newValidatorAddress, rotated);

  if (!isValid()) {
    m_entries.erase(newValidatorAddress);
    m_entries.emplace(oldValidatorAddress, previous);
    return ValidatorRegistryUpdateResult::rejected(
        ValidatorRegistryUpdateStatus::INVALID_REGISTRY,
        "Validator registry failed post-rotation audit.");
  }

  m_stateTree = std::move(updatedTree);
  return ValidatorRegistryUpdateResult::keyRotated(rotated);
}

std::uint64_t
ValidatorRegistry::consensusWeightFromStake(std::uint64_t stakeAmount) {
  return nodo::consensus::ConsensusWeight::weightFromStake(stakeAmount);
}

std::uint64_t ValidatorRegistry::consensusWeightFor(
    const std::string &validatorAddress) const {
  const auto it = m_entries.find(validatorAddress);
  if (it == m_entries.end() || !it->second.eligibleForConsensus()) {
    return 0;
  }
  return it->second.consensusWeight();
}

std::uint64_t ValidatorRegistry::totalConsensusWeight() const {
  std::uint64_t total = 0;
  for (const auto &[address, entry] : m_entries) {
    (void)address;
    if (!entry.eligibleForConsensus()) {
      continue;
    }
    const std::uint64_t weight = entry.consensusWeight();
    if (std::numeric_limits<std::uint64_t>::max() - total < weight) {
      throw std::overflow_error("Validator consensus weight overflow.");
    }
    total += weight;
  }
  return total;
}

crypto::Hash256 ValidatorRegistry::validatorSetRoot() const {
  return crypto::taggedHash("VALSET", encode());
}

std::size_t ValidatorRegistry::size() const { return m_entries.size(); }

crypto::Hash256 ValidatorRegistry::stateRoot() const {
  if (m_stateTree.size() != m_entries.size())
    throw std::logic_error("Validator state commitment is inconsistent.");
  return m_stateTree.root();
}

MerkleProof ValidatorRegistry::inclusionProof(
    const std::string &validatorAddress) const {
  (void)stateRoot();
  if (!hasValidator(validatorAddress)) return {};
  return m_stateTree.generateProof(
      StateRootCalculator::addressKey(validatorAddress));
}

std::size_t ValidatorRegistry::activeCount() const {
  std::size_t count = 0;

  for (const auto &[address, entry] : m_entries) {
    (void)address;

    if (entry.active()) {
      ++count;
    }
  }

  return count;
}

bool ValidatorRegistry::isValid() const {
  std::uint64_t totalVotingWeight = 0;
  for (const auto &[address, entry] : m_entries) {
    if (!isSafeScalar(address)) {
      return false;
    }

    if (!entry.isValid()) {
      return false;
    }

    if (entry.registrationRecord().validatorAddress() != address) {
      return false;
    }

    if (entry.eligibleForConsensus()) {
      const std::uint64_t weight = entry.consensusWeight();
      if (totalVotingWeight >
          std::numeric_limits<std::uint64_t>::max() - weight) {
        return false;
      }
      totalVotingWeight += weight;
    }
  }

  return true;
}

void ValidatorRegistry::updateTree(DomainTree &tree, const ValidatorRegistry *previous) const {
  if (!previous) tree = {};
  const decltype(m_entries) empty;
  decltype(m_entries)::difference(previous ? previous->m_entries : empty, m_entries,
      [&](const auto *old, const auto *now) {
        if (now) tree.set(now->first, now->second.encode());
        else if (old) tree.erase(old->first);
        else throw std::logic_error("Missing validator tree change.");
      });
}

ValidatorRegistry ValidatorRegistry::fromTree(const DomainTree &tree) {
  ValidatorRegistry result;
  tree.forEach([&](const std::string &address, const std::string &value) {
    const auto entry = ValidatorRegistryEntry::decode(value);
    if (entry.registrationRecord().validatorAddress() != address ||
        entry.encode() != value || !result.m_entries.emplace(address, entry))
      throw std::invalid_argument("Invalid validator tree entry.");
    result.m_stateTree.update(StateRootCalculator::addressKey(address),
                              StateRootCalculator::validatorLeafHash(entry));
  });
  // Check totals once. restoreEntry would rescan the partial set on every row.
  if (!result.isValid()) throw std::invalid_argument("Invalid validator tree.");
  return result;
}

std::string ValidatorRegistry::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::VALIDATOR_SET);
  writer.writeUInt32(static_cast<std::uint32_t>(m_entries.size()));
  for (const auto &[address, entry] : m_entries) {
    (void)address;
    writer.writeString(entry.encode());
  }
  if (writer.size() > serialization::kMaxObjectBytes)
    throw std::length_error("ValidatorRegistry exceeds the single-object archive limit.");
  return writer.byteString();
}

ValidatorRegistry ValidatorRegistry::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATOR_SET, bytes);
  // An entry holds at least its length and the fixed-width fields.
  const std::uint32_t count = reader.readCount(64);
  ValidatorRegistry registry;
  std::string previous;
  for (std::uint32_t index = 0; index < count; ++index) {
    const ValidatorRegistryEntry entry =
        ValidatorRegistryEntry::decode(reader.readString());
    const std::string &address = entry.registrationRecord().validatorAddress();
    if (address <= previous || !registry.restoreEntry(entry)) {
      throw std::invalid_argument(
          "Encoded validator set is unordered or holds an invalid entry.");
    }
    previous = address;
  }
  reader.requireFullyConsumed();
  if (!registry.isValid()) {
    throw std::invalid_argument("Encoded validator set is invalid.");
  }
  return registry;
}

void ValidatorSetHistory::attachBackingStore(
    std::shared_ptr<ValidatorSetBackingStore> backingStore,
    std::size_t maxCachedSets) {
  if (!backingStore) {
    return;
  }
  if (m_backingStore && m_backingStore != backingStore) {
    throw std::invalid_argument("Rebuild validator history before changing stores.");
  }
  m_cache = std::make_shared<utils::BoundedLruCache<
      std::uint64_t, std::shared_ptr<const ValidatorRegistry>>>(maxCachedSets);
  m_backingStore = std::move(backingStore);
}

std::optional<ValidatorSetHistory> ValidatorSetHistory::openFromBackingStore(
    std::shared_ptr<ValidatorSetBackingStore> backingStore,
    std::uint64_t highestHeight, std::size_t maxCachedSets,
    std::uint64_t firstSetHeight) {
  if (!backingStore || !firstSetHeight || highestHeight < firstSetHeight) {
    return std::nullopt;
  }
  const std::uint64_t storedChanges = backingStore->storedValidatorSetChangeCount();
  if (storedChanges == 0) {
    return std::nullopt;
  }
  const std::optional<std::uint64_t> firstChange =
      backingStore->findNextValidatorSetChangeHeight(0);
  if (firstChange != firstSetHeight) {
    return std::nullopt;
  }
  // A newer activation can already be durable when an older tip state is
  // restored. Its registry and activation count belong to the later version.
  const auto latestChange =
      backingStore->findFloorValidatorSetChangeHeight(highestHeight);
  const auto count = backingStore->storedValidatorSetChangeCountThrough(highestHeight);
  if (!latestChange || *latestChange < firstSetHeight || *latestChange > highestHeight ||
      !count || count > storedChanges || count > *latestChange - firstSetHeight + 1 ||
      (count == 1) != (*latestChange == firstSetHeight)) {
    return std::nullopt;
  }

  const auto latestRegistry = backingStore->loadValidatorSetChange(*latestChange);
  if (!latestRegistry.has_value() || !latestRegistry->isValid()) {
    return std::nullopt;
  }

  // A whole-table GCD cannot describe a shorter prefix. In that case, check
  // the latest offset here and validate all earlier changes on a full audit.
  const auto offsetGcd = count == storedChanges
      ? backingStore->storedValidatorSetChangeOffsetGcd()
      : std::nullopt;
  if (offsetGcd && ((*offsetGcd == 0) != (count == 1) ||
                    (*offsetGcd && ((*latestChange - 1) % *offsetGcd != 0 ||
                                    (*latestChange - 1) / *offsetGcd < count - 1)))) {
    return std::nullopt;
  }

  ValidatorSetHistory history;
  history.m_firstHeight = firstSetHeight;
  history.m_highestHeight = highestHeight;
  // The retained first set can be a mid-epoch seed. Only subsequent
  // activations are constrained to absolute epoch boundaries.
  history.m_changeOffsetGcd = offsetGcd.value_or(count == 1 ? 0 : *latestChange - 1);
  history.m_completeOffsetGcd = offsetGcd.has_value() || count <= 2;
  history.m_changeCount = count;
  history.m_latestChangeHeight = *latestChange;
  history.m_persistedChangeHeight = *latestChange;
  history.m_latestSet = *latestRegistry;
  history.attachBackingStore(backingStore, maxCachedSets);
  if (maxCachedSets > 0) {
    history.m_cache->put(
        *latestChange, std::make_shared<const ValidatorRegistry>(*latestRegistry));
  }
  return history;
}

void ValidatorSetHistory::flushToBackingStore() {
  if (!m_backingStore || !m_firstHeight) {
    return;
  }
  // A replayed height with no set change issues no put. Reject any extra
  // persisted activation in that interval before advancing the prefix.
  if (m_backingStore->storedValidatorSetChangeCount() >
      m_changeCount - m_setsByHeight.size()) {
    auto cursor = std::max(m_firstHeight - 1, m_persistedChangeHeight);
    while (const auto next = m_backingStore->findNextValidatorSetChangeHeight(cursor)) {
      if (*next > m_highestHeight) {
        break;
      }
      if (*next <= cursor || !m_setsByHeight.contains(*next)) {
        throw std::runtime_error("Unexpected persisted validator set activation.");
      }
      cursor = *next;
    }
  }
  for (const auto &[height, registry] : m_setsByHeight) {
    m_backingStore->putValidatorSetChange(height, registry);
  }
  m_persistedChangeHeight = m_latestChangeHeight;
  m_setsByHeight.clear();
}

bool ValidatorSetHistory::isDiskBacked() const {
  return m_backingStore != nullptr;
}

std::size_t ValidatorSetHistory::cachedSetCount() const {
  return m_cache ? m_cache->size() : 0;
}

std::size_t ValidatorSetHistory::maxCachedSets() const {
  return m_cache ? m_cache->capacity() : 0;
}

std::size_t ValidatorSetHistory::uncommittedChangeCount() const {
  return m_setsByHeight.size();
}

std::size_t ValidatorSetHistory::inMemorySetCount() const {
  if (!m_backingStore) {
    return m_setsByHeight.size();
  }
  return cachedSetCount() + m_setsByHeight.size();
}

std::uint64_t ValidatorSetHistory::totalChangeCount() const {
  return m_changeCount;
}

std::shared_ptr<const ValidatorRegistry>
ValidatorSetHistory::loadDiskChange(std::uint64_t changeHeight) const {
  if (!m_backingStore) {
    return nullptr;
  }
  if (m_cache) {
    if (const auto cached = m_cache->get(changeHeight);
        cached && cached->get() != nullptr) {
      return *cached;
    }
  }
  const auto loaded = m_backingStore->loadValidatorSetChange(changeHeight);
  if (!loaded.has_value()) {
    return nullptr;
  }
  auto shared = std::make_shared<const ValidatorRegistry>(*loaded);
  if (m_cache && m_cache->capacity() > 0) {
    m_cache->put(changeHeight, shared);
  }
  return shared;
}

void ValidatorSetHistory::appendChange(std::uint64_t height,
                                       const ValidatorRegistry &registry) {
  if (!m_setsByHeight.emplace(height, registry)) {
    throw std::logic_error("Duplicate validator set activation height.");
  }
  ++m_changeCount;
  if (m_changeCount == 1)
    m_firstHeight = height;
  else
    m_changeOffsetGcd = std::gcd(m_changeOffsetGcd, height - 1);
  m_latestChangeHeight = height;
  m_latestSet = registry;
}

bool ValidatorSetHistory::recordSet(std::uint64_t height,
                                    const ValidatorRegistry &registry) {
  if (height == 0) {
    return false;
  }
  const bool alreadyStored =
      m_latestSet.has_value() && m_latestSet->sharesWith(registry);
  if (!alreadyStored && !registry.isValid())
    return false;
  if (hasSet(height)) {
    const ValidatorRegistry &existing = setAt(height);
    return existing.sharesWith(registry) ||
           existing.encode() == registry.encode();
  }
  if (m_firstHeight != 0 &&
      (m_highestHeight == std::numeric_limits<std::uint64_t>::max() ||
       height != m_highestHeight + 1)) {
    return false;
  }
  if (m_firstHeight == 0 ||
      (!alreadyStored && m_latestSet->encode() != registry.encode())) {
    appendChange(height, registry);
  }
  m_highestHeight = height;
  return true;
}

bool ValidatorSetHistory::hasSet(std::uint64_t height) const {
  return m_firstHeight != 0 && height >= m_firstHeight &&
         height <= m_highestHeight;
}

std::shared_ptr<const ValidatorRegistry>
ValidatorSetHistory::setAtShared(std::uint64_t height) const {
  return std::make_shared<const ValidatorRegistry>(setAt(height));
}

ValidatorRegistry ValidatorSetHistory::setAt(std::uint64_t height) const {
  if (!hasSet(height)) {
    throw std::out_of_range("No validator set recorded for block height.");
  }
  if (m_latestSet && height >= m_latestChangeHeight) {
    return *m_latestSet;
  }
  // New changes are a strictly increasing suffix. Never consult records
  // written by another version beyond our last successfully flushed change.
  auto it = m_setsByHeight.upper_bound(height);
  if (it != m_setsByHeight.begin()) {
    return std::prev(it)->second;
  }
  if (m_backingStore && m_persistedChangeHeight) {
    const auto limit = std::min(height, m_persistedChangeHeight);
    const auto floor = m_backingStore->findFloorValidatorSetChangeHeight(limit);
    if (floor && *floor >= m_firstHeight && *floor <= limit) {
      if (auto loaded = loadDiskChange(*floor)) {
        return *loaded;
      }
    }
  }
  throw std::runtime_error("Missing persisted validator set at height " +
                           std::to_string(height));
}

std::uint64_t ValidatorSetHistory::highestRecordedHeight() const {
  return m_highestHeight;
}

bool ValidatorSetHistory::forEachChange(
    const std::function<bool(std::uint64_t, const ValidatorRegistry &)>
        &visitor) const {
  return visitChangesAfter(0, visitor);
}

bool ValidatorSetHistory::visitChangesAfter(
    std::uint64_t after,
    const std::function<bool(std::uint64_t, const ValidatorRegistry &)>
        &visitor) const {
  if (!m_changeCount || after >= m_latestChangeHeight) {
    return true;
  }
  std::uint64_t cursor = std::max(after, m_firstHeight - 1);
  std::uint64_t count = 0;
  // Stream audits from durable records, without warming the LRU or masking
  // a missing index entry behind a cached set.
  while (cursor < m_persistedChangeHeight) {
    const auto next = m_backingStore->findNextValidatorSetChangeHeight(cursor);
    if (!next || *next <= cursor || *next > m_persistedChangeHeight) {
      throw std::runtime_error("Missing or unordered validator history index.");
    }
    const auto loaded = m_backingStore->loadValidatorSetChange(*next);
    if (!loaded) {
      throw std::runtime_error("Missing persisted validator set at height " +
                               std::to_string(*next));
    }
    if (!visitor(*next, *loaded)) {
      return false;
    }
    cursor = *next;
    ++count;
  }
  for (auto it = m_setsByHeight.upper_bound(after); it != m_setsByHeight.end(); ++it) {
    if (!visitor(it->first, it->second)) {
      return false;
    }
    ++count;
  }
  if (after < m_firstHeight && count != m_changeCount) {
    throw std::runtime_error("Incomplete validator set history.");
  }
  return true;
}

bool ValidatorSetHistory::isValid() const {
  return auditChanges(1);
}

bool ValidatorSetHistory::auditChanges(std::uint64_t epochLength) const {
  if (m_firstHeight == 0)
    return m_highestHeight == 0 && m_changeCount == 0 &&
           m_setsByHeight.empty() && m_changeOffsetGcd == 0;
  if (m_changeCount == 0 || m_highestHeight < m_firstHeight)
    return false;
  try {
    std::optional<std::string> previousEncoded;
    std::uint64_t firstSeen = 0;
    std::uint64_t lastSeen = 0;
    std::uint64_t seenCount = 0;
    std::uint64_t changeOffsetGcd = 0;
    bool ok = true;
    forEachChange([&](std::uint64_t height, const ValidatorRegistry &registry) {
      if (seenCount == 0) {
        firstSeen = height;
      }
      if (height > m_highestHeight || !registry.isValid()) {
        ok = false;
        return false;
      }
      const std::string encoded = registry.encode();
      if (previousEncoded.has_value() && *previousEncoded == encoded) {
        ok = false;
        return false;
      }
      if (seenCount > 0) {
        changeOffsetGcd = std::gcd(changeOffsetGcd, height - 1);
      }
      previousEncoded = encoded;
      lastSeen = height;
      ++seenCount;
      return true;
    });
    return ok && seenCount == m_changeCount && firstSeen == m_firstHeight &&
           lastSeen == m_latestChangeHeight && m_latestSet &&
           previousEncoded == m_latestSet->encode() &&
           changeOffsetGcd % epochLength == 0 &&
           (!m_completeOffsetGcd || changeOffsetGcd == m_changeOffsetGcd);
  } catch (...) {
    return false;
  }
}

bool ValidatorSetHistory::changesOnlyAtBoundaries(
    std::uint64_t epochLength) const {
  return epochLength != 0 && auditChanges(epochLength);
}

bool ValidatorSetHistory::isLatestChangeValid(std::uint64_t epochLength) const {
  if (epochLength == 0 || m_changeOffsetGcd % epochLength != 0)
    return false;
  if (m_firstHeight == 0)
    return isValid();
  return m_changeCount > 0 && m_latestSet.has_value() &&
         m_latestChangeHeight >= m_firstHeight &&
         m_latestChangeHeight <= m_highestHeight;
}

std::uint64_t ValidatorSetHistory::firstRecordedHeight() const {
  return m_firstHeight;
}

ValidatorSetHistory::Changes ValidatorSetHistory::recordedChanges() const {
  if (!m_backingStore) {
    return m_setsByHeight;
  }
  Changes materialized;
  forEachChange([&](std::uint64_t height, const ValidatorRegistry &registry) {
    materialized.emplace(height, registry);
    return true;
  });
  return materialized;
}

ValidatorSetHistory
ValidatorSetHistory::windowFrom(std::uint64_t fromHeight) const {
  if (!hasSet(fromHeight)) {
    throw std::out_of_range("Validator-set window start is not recorded.");
  }
  ValidatorSetHistory window;
  window.m_highestHeight = m_highestHeight;
  window.appendChange(fromHeight, setAt(fromHeight));
  visitChangesAfter(fromHeight, [&](std::uint64_t height, const ValidatorRegistry &registry) {
    window.appendChange(height, registry);
    return true;
  });
  return window;
}

std::optional<ValidatorSetHistory>
ValidatorSetHistory::restore(std::uint64_t firstHeight,
                             std::uint64_t highestHeight,
                             std::map<std::uint64_t, ValidatorRegistry> changes) {
  ValidatorSetHistory history;
  history.m_highestHeight = highestHeight;
  for (const auto &[height, registry] : changes)
    history.appendChange(height, registry);
  if (firstHeight == 0 || history.m_firstHeight != firstHeight || !history.isValid()) {
    return std::nullopt;
  }
  return history;
}

std::string ValidatorSetHistory::summary() const {
  std::ostringstream output;
  output << "ValidatorSetHistory{firstHeight=" << m_firstHeight
         << ";highestHeight=" << m_highestHeight
         << ";snapshotCount=" << m_changeCount << "}";
  return output.str();
}

std::string ValidatorSetHistory::serialize() const {
  std::ostringstream output;
  output << "ValidatorSetHistory{firstHeight=" << m_firstHeight
         << ";highestHeight=" << m_highestHeight
         << ";snapshotCount=" << m_changeCount << ";sets=[";
  bool first = true;
  forEachChange([&](std::uint64_t height, const ValidatorRegistry &registry) {
    if (!first)
      output << ",";
    output << "ValidatorSet{height=" << height
           << ";validatorSetRoot=" << registry.validatorSetRoot().toHex()
           << ";totalConsensusWeight=" << registry.totalConsensusWeight()
           << ";validatorCount=" << registry.size() << "}";
    first = false;
    return true;
  });
  output << "]}";
  return output.str();
}

} // namespace nodo::core
