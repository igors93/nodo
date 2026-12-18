#ifndef NODO_ECONOMICS_TREASURY_SPEND_RECORD_HPP
#define NODO_ECONOMICS_TREASURY_SPEND_RECORD_HPP

#include "crypto/Hash256.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <string>

namespace nodo::economics {

class TreasurySpendRecord {
public:
    TreasurySpendRecord();

    TreasurySpendRecord(
        crypto::Hash256 spendId,
        crypto::Hash256 proposalId,
        std::string recipientAddress,
        utils::Amount amount,
        std::string purpose,
        std::uint64_t executedAtBlock,
        std::uint64_t epoch,
        utils::Amount treasuryBalanceBefore,
        utils::Amount treasuryBalanceAfter
    );

    const crypto::Hash256& spendId() const;
    const crypto::Hash256& proposalId() const;
    const std::string& recipientAddress() const;
    utils::Amount amount() const;
    const std::string& purpose() const;
    std::uint64_t executedAtBlock() const;
    std::uint64_t epoch() const;
    utils::Amount treasuryBalanceBefore() const;
    utils::Amount treasuryBalanceAfter() const;

    bool isValid() const;
    const std::string& rejectionReason() const;

    // Canonical bytes of every field, in declaration order.
    std::string encode() const;
    // H("ECONOMICS/TreasurySpendRecord", encode()).
    crypto::Hash256 digest() const;

private:
    crypto::Hash256 m_spendId;
    crypto::Hash256 m_proposalId;
    std::string m_recipientAddress;
    utils::Amount m_amount;
    std::string m_purpose;
    std::uint64_t m_executedAtBlock;
    std::uint64_t m_epoch;
    utils::Amount m_treasuryBalanceBefore;
    utils::Amount m_treasuryBalanceAfter;
    bool m_valid;
    std::string m_rejectionReason;
};

} // namespace nodo::economics

#endif
