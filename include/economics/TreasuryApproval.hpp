#ifndef NODO_ECONOMICS_TREASURY_APPROVAL_HPP
#define NODO_ECONOMICS_TREASURY_APPROVAL_HPP

#include "crypto/Hash256.hpp"
#include <cstdint>
#include <string>

namespace nodo::economics {

class TreasuryApproval {
public:
    TreasuryApproval();

    TreasuryApproval(
        crypto::Hash256 approvalId,
        crypto::Hash256 proposalId,
        std::uint64_t approvedAtBlock,
        std::string approver,
        crypto::Hash256 approvalProof
    );

    const crypto::Hash256& approvalId() const;
    const crypto::Hash256& proposalId() const;
    std::uint64_t approvedAtBlock() const;
    const std::string& approver() const;
    const crypto::Hash256& approvalProof() const;

    bool isValid() const;
    const std::string& rejectionReason() const;

    // Canonical bytes of every field, in declaration order.
    std::string encode() const;
    // H("ECONOMICS/TreasuryApproval", encode()).
    crypto::Hash256 digest() const;

private:
    crypto::Hash256 m_approvalId;
    crypto::Hash256 m_proposalId;
    std::uint64_t m_approvedAtBlock;
    std::string m_approver;
    crypto::Hash256 m_approvalProof;
    bool m_valid;
    std::string m_rejectionReason;
};

} // namespace nodo::economics

#endif
