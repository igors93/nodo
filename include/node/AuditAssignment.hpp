#ifndef NODO_NODE_AUDIT_ASSIGNMENT_HPP
#define NODO_NODE_AUDIT_ASSIGNMENT_HPP

#include <cstdint>
#include "crypto/Hash256.hpp"
#include <string>
#include <vector>

namespace nodo::node {

/*
 * AuditAssignmentTargetType identifies what kind of entity is being assigned
 * for audit.
 */
enum class AuditAssignmentTargetType {
  BLOCK_ARTIFACT,
  TREASURY_SECTION,
  GOVERNANCE_LIFECYCLE,
  VALIDATOR_STATE
};

std::string auditAssignmentTargetTypeToString(AuditAssignmentTargetType type);

/*
 * AuditAssignment is a deterministic, verifiable record of which validator
 * is assigned to audit a specific target at a given block height.
 *
 * Security principle:
 * Assignments must be reproducible from public data (seed = previous block
 * hash). No randomness from the current block, clock, or local state is used.
 * The assignmentProof binds all fields so that any node can verify the
 * assignment without trusting the assigning party.
 */
class AuditAssignment {
public:
  AuditAssignment();

  AuditAssignment(std::uint64_t blockHeight, std::uint64_t epoch,
                  AuditAssignmentTargetType targetType,
                  crypto::Hash256 targetId, std::string validatorAddress,
                  crypto::Hash256 sourceSeedDigest, crypto::Hash256 assignmentProof);

  std::uint64_t blockHeight() const;
  std::uint64_t epoch() const;
  AuditAssignmentTargetType targetType() const;
  const crypto::Hash256 &targetId() const;
  const std::string &validatorAddress() const;
  const crypto::Hash256 &sourceSeedDigest() const;
  const crypto::Hash256 &assignmentProof() const;

  bool isValid() const;
  const std::string &rejectionReason() const;

  std::string serialize() const;

private:
  std::uint64_t m_blockHeight;
  std::uint64_t m_epoch;
  AuditAssignmentTargetType m_targetType;
  crypto::Hash256 m_targetId;
  std::string m_validatorAddress;
  crypto::Hash256 m_sourceSeedDigest;
  crypto::Hash256 m_assignmentProof;
  bool m_valid;
  std::string m_rejectionReason;
};

/*
 * AuditAssignmentCalculator derives deterministic audit assignments from
 * a seed (typically the previous finalized block hash).
 *
 * Security principle:
 * The seed must come from already-finalized data. Using the current block's
 * hash or local state would allow manipulation. The proof is
 * H("AUDIT-ASSIGNMENT", seed || height || epoch || target type || target ||
 * validator) and also identifies the assignment.
 */
class AuditAssignmentCalculator {
public:
  static crypto::Hash256 buildAssignmentProof(const crypto::Hash256 &sourceSeedDigest,
                                          std::uint64_t blockHeight,
                                          std::uint64_t epoch,
                                          AuditAssignmentTargetType targetType,
                                          const crypto::Hash256 &targetId,
                                          const std::string &validatorAddress);

  // Select one validator from the list deterministically based on the seed.
  // Returns empty string if validatorAddresses is empty.
  static std::string
  selectValidator(const crypto::Hash256 &sourceSeedDigest,
                  const crypto::Hash256 &targetId,
                  const std::vector<std::string> &validatorAddresses);

  static AuditAssignment
  buildAssignment(std::uint64_t blockHeight, std::uint64_t epoch,
                  AuditAssignmentTargetType targetType,
                  const crypto::Hash256 &targetId,
                  const crypto::Hash256 &sourceSeedDigest,
                  const std::vector<std::string> &validatorAddresses);
};

} // namespace nodo::node

#endif
