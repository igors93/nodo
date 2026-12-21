#include "core/DomainTree.hpp"
#include "utils/SafeScalar.hpp"
#include "consensus/ValidatorPenaltyApplication.hpp"

#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::consensus {

namespace {

bool isSafeScalar(const std::string& value, std::size_t maxSize = 240) {
  return utils::isSafeIdentifier(value, maxSize, "_-.:/");
}

crypto::Hash256 computePenaltyId(
    const crypto::Hash256& evidenceId,
    const std::string& validatorAddress,
    SlashingEvidenceType evidenceType,
    SlashingEvidenceSeverity evidenceSeverity,
    ValidatorPenaltyAction action,
    std::uint64_t slashAmountRawUnits,
    std::uint64_t jailEpochs
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(evidenceId);
    serialization::writeAccount(writer, validatorAddress);
    writer.writeUInt8(static_cast<std::uint8_t>(evidenceType));
    writer.writeUInt8(static_cast<std::uint8_t>(evidenceSeverity));
    writer.writeUInt8(static_cast<std::uint8_t>(action));
    writer.writeAmount(utils::Amount::fromRawUnits(slashAmountRawUnits));
    writer.writeUInt64(jailEpochs);
    return crypto::taggedHash("PENALTY-DECISION", writer.bytes());
}

crypto::Hash256 computePenaltyId(
    const SlashingEvidenceRecord& evidence,
    ValidatorPenaltyAction action,
    std::uint64_t slashAmountRawUnits,
    std::uint64_t jailEpochs
) {
    return computePenaltyId(
        evidence.evidenceId(),
        evidence.validatorAddress(),
        evidence.type(),
        evidence.severity(),
        action,
        slashAmountRawUnits,
        jailEpochs
    );
}

} // namespace

std::string validatorPenaltyActionToString(ValidatorPenaltyAction action) {
    switch (action) {
        case ValidatorPenaltyAction::NONE: return "NONE";
        case ValidatorPenaltyAction::WARNING: return "WARNING";
        case ValidatorPenaltyAction::JAIL: return "JAIL";
        case ValidatorPenaltyAction::SLASH: return "SLASH";
        case ValidatorPenaltyAction::TOMBSTONE: return "TOMBSTONE";
        default: return "NONE";
    }
}

ValidatorPenaltyAction validatorPenaltyActionFromString(const std::string& value) {
    if (value == "NONE") return ValidatorPenaltyAction::NONE;
    if (value == "WARNING") return ValidatorPenaltyAction::WARNING;
    if (value == "JAIL") return ValidatorPenaltyAction::JAIL;
    if (value == "SLASH") return ValidatorPenaltyAction::SLASH;
    if (value == "TOMBSTONE") return ValidatorPenaltyAction::TOMBSTONE;
    return ValidatorPenaltyAction::NONE;
}

ValidatorPenaltyPolicy::ValidatorPenaltyPolicy()
    : m_doubleVoteSlash(0),
      m_equivocationSlash(0),
      m_defaultJailEpochs(0),
      m_tombstoneEquivocation(false) {}

ValidatorPenaltyPolicy::ValidatorPenaltyPolicy(
    std::uint64_t doubleVoteSlashRawUnits,
    std::uint64_t equivocationSlashRawUnits,
    std::uint64_t defaultJailEpochs,
    bool tombstoneEquivocation
) : m_doubleVoteSlash(doubleVoteSlashRawUnits),
    m_equivocationSlash(equivocationSlashRawUnits),
    m_defaultJailEpochs(defaultJailEpochs),
    m_tombstoneEquivocation(tombstoneEquivocation) {}

ValidatorPenaltyPolicy ValidatorPenaltyPolicy::conservativeTestnetPolicy() {
    return ValidatorPenaltyPolicy(
        100000000,
        500000000,
        64,
        true
    );
}

std::uint64_t ValidatorPenaltyPolicy::doubleVoteSlashRawUnits() const {
    return m_doubleVoteSlash.rawUnits();
}

std::uint64_t ValidatorPenaltyPolicy::equivocationSlashRawUnits() const {
    return m_equivocationSlash.rawUnits();
}

std::uint64_t ValidatorPenaltyPolicy::defaultJailEpochs() const {
    return m_defaultJailEpochs;
}

bool ValidatorPenaltyPolicy::tombstoneEquivocation() const {
    return m_tombstoneEquivocation;
}

bool ValidatorPenaltyPolicy::isValid() const {
    return m_equivocationSlash >= m_doubleVoteSlash &&
           m_defaultJailEpochs > 0;
}

ValidatorPenaltyAction ValidatorPenaltyPolicy::actionForEvidence(
    const SlashingEvidenceRecord& evidence
) const {
    if (!isValid() || !evidence.isValid()) {
        return ValidatorPenaltyAction::NONE;
    }

    if (evidence.severity() == SlashingEvidenceSeverity::WARNING) {
        return ValidatorPenaltyAction::WARNING;
    }

    if (evidence.severity() != SlashingEvidenceSeverity::SLASHABLE) {
        return ValidatorPenaltyAction::NONE;
    }

    if (evidence.type() == SlashingEvidenceType::DOUBLE_VOTE) {
        return ValidatorPenaltyAction::SLASH;
    }

    if (evidence.type() == SlashingEvidenceType::EQUIVOCATION) {
        return m_tombstoneEquivocation
            ? ValidatorPenaltyAction::TOMBSTONE
            : ValidatorPenaltyAction::SLASH;
    }

    if (evidence.type() == SlashingEvidenceType::INVALID_SIGNATURE) {
        return ValidatorPenaltyAction::JAIL;
    }

    return ValidatorPenaltyAction::NONE;
}

std::uint64_t ValidatorPenaltyPolicy::slashAmountForEvidence(
    const SlashingEvidenceRecord& evidence
) const {
    const ValidatorPenaltyAction action = actionForEvidence(evidence);
    if (action != ValidatorPenaltyAction::SLASH &&
        action != ValidatorPenaltyAction::TOMBSTONE) {
        return 0;
    }

    if (evidence.type() == SlashingEvidenceType::EQUIVOCATION) {
        return m_equivocationSlash.rawUnits();
    }

    return m_doubleVoteSlash.rawUnits();
}

std::uint64_t ValidatorPenaltyPolicy::jailEpochsForEvidence(
    const SlashingEvidenceRecord& evidence
) const {
    const ValidatorPenaltyAction action = actionForEvidence(evidence);
    if (action == ValidatorPenaltyAction::JAIL ||
        action == ValidatorPenaltyAction::SLASH) {
        return m_defaultJailEpochs;
    }

    if (action == ValidatorPenaltyAction::TOMBSTONE) {
        return 0;
    }

    return 0;
}

std::string ValidatorPenaltyPolicy::serialize() const {
    std::ostringstream output;
    output << "ValidatorPenaltyPolicy{"
           << "doubleVoteSlashRawUnits=" << m_doubleVoteSlash.rawUnits()
           << ";equivocationSlashRawUnits=" << m_equivocationSlash.rawUnits()
           << ";defaultJailEpochs=" << m_defaultJailEpochs
           << ";tombstoneEquivocation=" << (m_tombstoneEquivocation ? "true" : "false")
           << "}";
    return output.str();
}

ValidatorPenaltyDecision::ValidatorPenaltyDecision()
    : m_penaltyId(),
      m_evidenceId(),
      m_validatorAddress(""),
      m_evidenceType(SlashingEvidenceType::UNKNOWN),
      m_evidenceSeverity(SlashingEvidenceSeverity::UNKNOWN),
      m_action(ValidatorPenaltyAction::NONE),
      m_slashAmount(0),
      m_jailEpochs(0),
      m_createdAt(0) {}

ValidatorPenaltyDecision::ValidatorPenaltyDecision(
    crypto::Hash256 penaltyId,
    crypto::Hash256 evidenceId,
    std::string validatorAddress,
    SlashingEvidenceType evidenceType,
    SlashingEvidenceSeverity evidenceSeverity,
    ValidatorPenaltyAction action,
    std::uint64_t slashAmountRawUnits,
    std::uint64_t jailEpochs,
    std::int64_t createdAt
) : m_penaltyId(std::move(penaltyId)),
    m_evidenceId(std::move(evidenceId)),
    m_validatorAddress(std::move(validatorAddress)),
    m_evidenceType(evidenceType),
    m_evidenceSeverity(evidenceSeverity),
    m_action(action),
    m_slashAmount(slashAmountRawUnits),
    m_jailEpochs(jailEpochs),
    m_createdAt(createdAt) {}

const crypto::Hash256& ValidatorPenaltyDecision::penaltyId() const { return m_penaltyId; }
const crypto::Hash256& ValidatorPenaltyDecision::evidenceId() const { return m_evidenceId; }
const std::string& ValidatorPenaltyDecision::validatorAddress() const { return m_validatorAddress; }
SlashingEvidenceType ValidatorPenaltyDecision::evidenceType() const { return m_evidenceType; }
SlashingEvidenceSeverity ValidatorPenaltyDecision::evidenceSeverity() const { return m_evidenceSeverity; }
ValidatorPenaltyAction ValidatorPenaltyDecision::action() const { return m_action; }
std::uint64_t ValidatorPenaltyDecision::slashAmountRawUnits() const { return m_slashAmount.rawUnits(); }
std::uint64_t ValidatorPenaltyDecision::jailEpochs() const { return m_jailEpochs; }
std::int64_t ValidatorPenaltyDecision::createdAt() const { return m_createdAt; }

bool ValidatorPenaltyDecision::isValid() const {
    if (m_penaltyId.isZero() ||
        m_evidenceId.isZero() ||
        !isSafeScalar(m_validatorAddress)) {
        return false;
    }

    if (m_evidenceType == SlashingEvidenceType::UNKNOWN ||
        m_evidenceSeverity == SlashingEvidenceSeverity::UNKNOWN) {
        return false;
    }

    if (m_action == ValidatorPenaltyAction::NONE) {
        return false;
    }

    if (m_createdAt <= 0) {
        return false;
    }

    if ((m_action == ValidatorPenaltyAction::WARNING ||
         m_action == ValidatorPenaltyAction::JAIL) &&
        m_slashAmount.isPositive()) {
        return false;
    }

    if (m_action == ValidatorPenaltyAction::WARNING && m_jailEpochs != 0) {
        return false;
    }

    if (m_action == ValidatorPenaltyAction::JAIL && m_jailEpochs == 0) {
        return false;
    }

    if (m_action == ValidatorPenaltyAction::SLASH &&
        (m_slashAmount.isZero() || m_jailEpochs == 0)) {
        return false;
    }

    if (m_action == ValidatorPenaltyAction::TOMBSTONE && m_slashAmount.isZero()) {
        return false;
    }

    return m_penaltyId == computePenaltyId(
        m_evidenceId,
        m_validatorAddress,
        m_evidenceType,
        m_evidenceSeverity,
        m_action,
        m_slashAmount.rawUnits(),
        m_jailEpochs
    );
}

bool ValidatorPenaltyDecision::slashable() const {
    return m_action == ValidatorPenaltyAction::SLASH ||
           m_action == ValidatorPenaltyAction::TOMBSTONE;
}

bool ValidatorPenaltyDecision::jailsValidator() const {
    return m_action == ValidatorPenaltyAction::JAIL ||
           m_action == ValidatorPenaltyAction::SLASH;
}

bool ValidatorPenaltyDecision::tombstonesValidator() const {
    return m_action == ValidatorPenaltyAction::TOMBSTONE;
}

std::string ValidatorPenaltyDecision::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::PENALTY_DECISION);
  writer.writeHash(m_evidenceId);
  serialization::writeAccount(writer, m_validatorAddress);
  writer.writeUInt8(static_cast<std::uint8_t>(m_evidenceType));
  writer.writeUInt8(static_cast<std::uint8_t>(m_evidenceSeverity));
  writer.writeUInt8(static_cast<std::uint8_t>(m_action));
  writer.writeAmount(m_slashAmount);
  writer.writeUInt64(m_jailEpochs);
  writer.writeInt64(m_createdAt);
  return writer.byteString();
}

ValidatorPenaltyDecision ValidatorPenaltyDecision::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::PENALTY_DECISION, bytes);
  const crypto::Hash256 evidenceId = reader.readHash();
  std::string validatorAddress = serialization::readAccount(reader);
  const SlashingEvidenceType evidenceType =
      serialization::readEnum(reader, SlashingEvidenceType::EQUIVOCATION);
  const SlashingEvidenceSeverity evidenceSeverity =
      serialization::readEnum(reader, SlashingEvidenceSeverity::SLASHABLE);
  const ValidatorPenaltyAction action =
      serialization::readEnum(reader, ValidatorPenaltyAction::TOMBSTONE);
  const auto slashAmountRawUnits = reader.readAmount().rawUnits();
  const std::uint64_t jailEpochs = reader.readUInt64();
  const std::int64_t createdAt = reader.readInt64();
  reader.requireFullyConsumed();
  const crypto::Hash256 penaltyId = computePenaltyId(
      evidenceId, validatorAddress, evidenceType, evidenceSeverity, action,
      slashAmountRawUnits, jailEpochs);
  ValidatorPenaltyDecision value(penaltyId, evidenceId, std::move(validatorAddress), evidenceType, evidenceSeverity, action, slashAmountRawUnits, jailEpochs, createdAt);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded ValidatorPenaltyDecision is invalid.");
  }
  return value;
}

ValidatorPenaltyDecision ValidatorPenaltyDecision::create(
    const SlashingEvidenceRecord& evidence,
    const ValidatorPenaltyPolicy& policy,
    std::int64_t createdAt
) {
    if (!evidence.isValid()) {
        throw std::invalid_argument("Cannot create penalty decision from invalid evidence.");
    }

    if (!policy.isValid()) {
        throw std::invalid_argument("Cannot create penalty decision from invalid policy.");
    }

    const ValidatorPenaltyAction action = policy.actionForEvidence(evidence);
    const std::uint64_t slashAmount = policy.slashAmountForEvidence(evidence);
    const std::uint64_t jailEpochs = policy.jailEpochsForEvidence(evidence);
    const crypto::Hash256 penaltyId = computePenaltyId(evidence, action, slashAmount, jailEpochs);

    return ValidatorPenaltyDecision(
        penaltyId,
        evidence.evidenceId(),
        evidence.validatorAddress(),
        evidence.type(),
        evidence.severity(),
        action,
        slashAmount,
        jailEpochs,
        createdAt
    );
}

std::string validatorPenaltyApplicationStatusToString(
    ValidatorPenaltyApplicationStatus status
) {
    switch (status) {
        case ValidatorPenaltyApplicationStatus::APPLIED: return "APPLIED";
        case ValidatorPenaltyApplicationStatus::DUPLICATE: return "DUPLICATE";
        case ValidatorPenaltyApplicationStatus::REJECTED: return "REJECTED";
        default: return "REJECTED";
    }
}

ValidatorPenaltyApplicationResult::ValidatorPenaltyApplicationResult()
    : m_status(ValidatorPenaltyApplicationStatus::REJECTED),
      m_reason("Uninitialized validator penalty application result."),
      m_decision(std::nullopt) {}

ValidatorPenaltyApplicationResult::ValidatorPenaltyApplicationResult(
    ValidatorPenaltyApplicationStatus status,
    std::string reason,
    std::optional<ValidatorPenaltyDecision> decision
) : m_status(status),
    m_reason(std::move(reason)),
    m_decision(std::move(decision)) {}

ValidatorPenaltyApplicationStatus ValidatorPenaltyApplicationResult::status() const {
    return m_status;
}

const std::string& ValidatorPenaltyApplicationResult::reason() const {
    return m_reason;
}

const std::optional<ValidatorPenaltyDecision>& ValidatorPenaltyApplicationResult::decision() const {
    return m_decision;
}

bool ValidatorPenaltyApplicationResult::applied() const {
    return m_status == ValidatorPenaltyApplicationStatus::APPLIED;
}

bool ValidatorPenaltyApplicationResult::duplicate() const {
    return m_status == ValidatorPenaltyApplicationStatus::DUPLICATE;
}

bool ValidatorPenaltyApplicationResult::rejected() const {
    return m_status == ValidatorPenaltyApplicationStatus::REJECTED;
}

std::string ValidatorPenaltyApplicationResult::serialize() const {
    std::ostringstream output;
    output << "ValidatorPenaltyApplicationResult{"
           << "status=" << validatorPenaltyApplicationStatusToString(m_status)
           << ";reason=" << m_reason
           << ";decision=" << (m_decision.has_value() ? m_decision->penaltyId().toHex() : "none")
           << "}";
    return output.str();
}

ValidatorPenaltyLedger::ValidatorPenaltyLedger() = default;

bool ValidatorPenaltyLedger::PenaltyTotals::include(
    const ValidatorPenaltyDecision& decision
) {
    const auto next = slash.tryAdd(utils::Amount(decision.slashAmountRawUnits()));
    if (!next) return false;
    slash = *next;
    jailed |= decision.jailsValidator();
    tombstoned |= decision.tombstonesValidator();
    return true;
}

ValidatorPenaltyApplicationResult ValidatorPenaltyLedger::applyEvidence(
    const SlashingEvidenceRecord& evidence,
    const ValidatorPenaltyPolicy& policy,
    std::int64_t now
) {
    if (!evidence.isValid()) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            "Cannot apply penalty for invalid evidence.",
            std::nullopt
        );
    }

    if (!policy.isValid()) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            "Cannot apply penalty with invalid policy.",
            std::nullopt
        );
    }

    if (now <= 0) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            "Penalty application timestamp must be positive.",
            std::nullopt
        );
    }

    if (containsEvidence(evidence.evidenceId())) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::DUPLICATE,
            "Evidence already has an applied penalty decision.",
            *decisionByEvidenceId(evidence.evidenceId())
        );
    }

    ValidatorPenaltyDecision decision;
    try {
        decision = ValidatorPenaltyDecision::create(evidence, policy, now);
    } catch (const std::exception& error) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            error.what(),
            std::nullopt
        );
    }

    return applyDecision(decision);
}

ValidatorPenaltyApplicationResult ValidatorPenaltyLedger::applyEvidenceWithRegistryEffect(
    const SlashingEvidenceRecord& evidence,
    const ValidatorPenaltyPolicy& policy,
    std::int64_t now,
    std::uint64_t currentEpoch,
    core::ValidatorRegistry& registry
) {
    const ValidatorPenaltyApplicationResult result =
        applyEvidence(evidence, policy, now);

    if (!result.applied() || !result.decision().has_value()) {
        return result;
    }

    const ValidatorPenaltyDecision& decision = result.decision().value();

    // TOMBSTONE permanently removes the validator from consensus.
    // JAIL/SLASH suspends the validator until a future epoch.
    // WARNING decisions have no registry effect.
    if (decision.tombstonesValidator()) {
        registry.deactivateValidator(decision.validatorAddress(), now);
    } else if (decision.jailsValidator()) {
        const std::uint64_t jailUntilEpoch = currentEpoch + decision.jailEpochs();
        registry.jailValidator(decision.validatorAddress(), jailUntilEpoch, now);
    }

    return result;
}

ValidatorPenaltyApplicationResult ValidatorPenaltyLedger::applyDecision(
    const ValidatorPenaltyDecision& decision
) {
    if (!decision.isValid()) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            "Validator penalty decision is invalid.",
            std::nullopt
        );
    }

    if (containsEvidence(decision.evidenceId())) {
        const ValidatorPenaltyDecision* existing =
            decisionByEvidenceId(decision.evidenceId());
        const std::optional<ValidatorPenaltyDecision> existingDecision =
            existing == nullptr
                ? std::nullopt
                : std::optional<ValidatorPenaltyDecision>(*existing);

        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::DUPLICATE,
            "Penalty decision is already applied.",
            existingDecision
        );
    }

    if (containsPenalty(decision.penaltyId())) {
        const ValidatorPenaltyDecision* existing =
            decisionByPenaltyId(decision.penaltyId());
        const std::optional<ValidatorPenaltyDecision> existingDecision =
            existing == nullptr
                ? std::nullopt
                : std::optional<ValidatorPenaltyDecision>(*existing);

        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::DUPLICATE,
            "Penalty decision is already applied.",
            existingDecision
        );
    }

    ValidatorPenaltyLedger next = *this;
    const auto* previous = m_byValidator.get(decision.validatorAddress());
    ValidatorPenalties updated = previous ? *previous : ValidatorPenalties{};
    const auto total = m_totalSlash.tryAdd(utils::Amount(decision.slashAmountRawUnits()));
    if (!total || !updated.totals.include(decision)) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            "Cumulative penalties exceed the monetary limit.", std::nullopt);
    }
    next.m_totalSlash = *total;
    updated.ids.push_back(decision.penaltyId());
    next.m_byValidator.insert_or_assign(decision.validatorAddress(), std::move(updated));

    if (!next.m_decisionsByPenaltyId.emplace(decision.penaltyId(), decision) ||
        !next.m_penaltyIdByEvidenceId.emplace(decision.evidenceId(), decision.penaltyId()) ||
        !next.isConsistent()) {
        return ValidatorPenaltyApplicationResult(
            ValidatorPenaltyApplicationStatus::REJECTED,
            "Penalty ledger failed post-apply audit.",
            std::nullopt
        );
    }

    *this = std::move(next);
    return ValidatorPenaltyApplicationResult(
        ValidatorPenaltyApplicationStatus::APPLIED,
        "Penalty decision applied.",
        decision
    );
}

bool ValidatorPenaltyLedger::containsEvidence(const crypto::Hash256& evidenceId) const {
    return m_penaltyIdByEvidenceId.find(evidenceId) != m_penaltyIdByEvidenceId.end();
}

bool ValidatorPenaltyLedger::containsPenalty(const crypto::Hash256& penaltyId) const {
    return m_decisionsByPenaltyId.find(penaltyId) != m_decisionsByPenaltyId.end();
}

const ValidatorPenaltyDecision* ValidatorPenaltyLedger::decisionByEvidenceId(
    const crypto::Hash256& evidenceId
) const {
    const auto penalty = m_penaltyIdByEvidenceId.find(evidenceId);
    if (penalty == m_penaltyIdByEvidenceId.end()) {
        return nullptr;
    }
    return decisionByPenaltyId(penalty->second);
}

const ValidatorPenaltyDecision* ValidatorPenaltyLedger::decisionByPenaltyId(
    const crypto::Hash256& penaltyId
) const {
    const auto decision = m_decisionsByPenaltyId.find(penaltyId);
    return decision == m_decisionsByPenaltyId.end() ? nullptr : &decision->second;
}

std::vector<ValidatorPenaltyDecision> ValidatorPenaltyLedger::allDecisions() const {
    std::vector<ValidatorPenaltyDecision> decisions;
    decisions.reserve(m_decisionsByPenaltyId.size());
    for (const auto& [penaltyId, decision] : m_decisionsByPenaltyId) {
        (void)penaltyId;
        decisions.push_back(decision);
    }
    return decisions;
}

std::vector<ValidatorPenaltyDecision> ValidatorPenaltyLedger::decisionsForValidator(
    const std::string& validatorAddress
) const {
    std::vector<ValidatorPenaltyDecision> decisions;
    const auto* found = m_byValidator.get(validatorAddress);
    if (!found) {
        return decisions;
    }

    decisions.reserve(found->ids.size());
    for (const auto& penaltyId : found->ids) {
        const ValidatorPenaltyDecision* decision = decisionByPenaltyId(penaltyId);
        if (decision != nullptr) {
            decisions.push_back(*decision);
        }
    }
    return decisions;
}

std::uint64_t ValidatorPenaltyLedger::totalSlashAmountForValidator(
    const std::string& validatorAddress
) const {
    const auto* found = m_byValidator.get(validatorAddress);
    return found ? found->totals.slash.rawUnits() : 0;
}

bool ValidatorPenaltyLedger::validatorIsJailed(const std::string& validatorAddress) const {
    const auto* found = m_byValidator.get(validatorAddress);
    return found && found->totals.jailed;
}

bool ValidatorPenaltyLedger::validatorIsTombstoned(const std::string& validatorAddress) const {
    const auto* found = m_byValidator.get(validatorAddress);
    return found && found->totals.tombstoned;
}

std::size_t ValidatorPenaltyLedger::size() const {
    return m_decisionsByPenaltyId.size();
}

bool ValidatorPenaltyLedger::isConsistent() const {
    return m_penaltyIdByEvidenceId.size() == size() &&
           m_byValidator.size() <= size() &&
           m_byValidator.empty() == m_decisionsByPenaltyId.empty();
}

bool ValidatorPenaltyLedger::isValid() const {
    if (!isConsistent()) {
        return false;
    }
    for (const auto& [penaltyId, decision] : m_decisionsByPenaltyId) {
        if (penaltyId != decision.penaltyId() || !decision.isValid()) {
            return false;
        }

        const auto evidence = m_penaltyIdByEvidenceId.find(decision.evidenceId());
        if (evidence == m_penaltyIdByEvidenceId.end() || evidence->second != penaltyId) {
            return false;
        }
    }

    std::set<crypto::Hash256> seen;
    utils::Amount total;
    for (const auto& [validatorAddress, penalties] : m_byValidator) {
        if (!isSafeScalar(validatorAddress) || penalties.ids.empty()) {
            return false;
        }

        PenaltyTotals totals;
        for (const auto& penaltyId : penalties.ids) {
            const ValidatorPenaltyDecision* decision = decisionByPenaltyId(penaltyId);
            if (decision == nullptr || decision->validatorAddress() != validatorAddress ||
                !seen.insert(penaltyId).second) {
                return false;
            }
            if (!totals.include(*decision)) return false;
        }
        const auto next = total.tryAdd(totals.slash);
        if (!next) return false;
        total = *next;
        if (totals != penalties.totals) {
            return false;
        }
    }

    return seen.size() == size() && total == m_totalSlash;
}

void ValidatorPenaltyLedger::updateTree(core::DomainTree &tree,
                                         const ValidatorPenaltyLedger *previous) const {
    if (!previous) tree = {};
    const decltype(m_decisionsByPenaltyId) empty;
    decltype(m_decisionsByPenaltyId)::difference(
        previous ? previous->m_decisionsByPenaltyId : empty, m_decisionsByPenaltyId,
        [&](const auto *old, const auto *now) {
            if (now) tree.set(now->first.toBytes(), now->second.encode());
            else if (old) tree.erase(old->first.toBytes());
            else throw std::logic_error("Missing penalty tree change.");
        });
}

ValidatorPenaltyLedger ValidatorPenaltyLedger::fromTree(const core::DomainTree &tree) {
    // Match the existing decoder's penalty-ID order for the secondary
    // per-validator lists, independent of physical tree traversal order.
    // Cold pages can be released as soon as the visitor returns.
    std::map<crypto::Hash256, ValidatorPenaltyDecision> rows;
    tree.forEach([&](const std::string &key, const std::string &value) {
        auto decision = ValidatorPenaltyDecision::decode(value);
        const auto id = decision.penaltyId();
        if (key != id.toBytes() || decision.encode() != value ||
            !rows.emplace(id, std::move(decision)).second)
            throw std::invalid_argument("Invalid penalty tree entry.");
    });
    ValidatorPenaltyLedger ledger;
    for (const auto &row : rows) {
        if (!ledger.applyDecision(row.second).applied())
            throw std::invalid_argument("Rejected penalty tree decision.");
    }
    if (!ledger.isValid()) throw std::invalid_argument("Invalid penalty tree.");
    return ledger;
}

std::string ValidatorPenaltyLedger::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::PENALTY_LEDGER);
    writer.writeUInt32(
        static_cast<std::uint32_t>(m_decisionsByPenaltyId.size()));
    for (const auto& [penaltyId, decision] : m_decisionsByPenaltyId) {
        (void)penaltyId;
        writer.writeString(decision.encode());
    }
    if (writer.size() > serialization::kMaxObjectBytes)
      throw std::length_error("ValidatorPenaltyLedger exceeds the single-object archive limit.");
    return writer.byteString();
}

ValidatorPenaltyLedger ValidatorPenaltyLedger::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::PENALTY_LEDGER, bytes);
    const std::uint32_t count = reader.readCount(4);
    ValidatorPenaltyLedger ledger;
    for (std::uint32_t index = 0; index < count; ++index) {
        const ValidatorPenaltyApplicationResult result = ledger.applyDecision(
            ValidatorPenaltyDecision::decode(reader.readString()));
        if (!result.applied()) {
            throw std::invalid_argument(
                "Encoded penalty ledger holds a refused decision: " +
                result.reason());
        }
    }
    reader.requireFullyConsumed();
    if (!ledger.isValid() || ledger.encode() != bytes) {
        throw std::invalid_argument("Encoded penalty ledger is not canonical.");
    }
    return ledger;
}

} // namespace nodo::consensus
