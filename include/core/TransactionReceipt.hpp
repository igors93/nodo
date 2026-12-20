#ifndef NODO_CORE_TRANSACTION_RECEIPT_HPP
#define NODO_CORE_TRANSACTION_RECEIPT_HPP

#include "utils/Amount.hpp"
#include "core/TransactionType.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core {

enum class TransactionReceiptStatus {
    APPLIED,
    REJECTED
};

std::string transactionReceiptStatusToString(
    TransactionReceiptStatus status
);

class TransactionReceipt {
public:
    TransactionReceipt();

    TransactionReceipt(
        crypto::Hash256 transactionId,
        TransactionType transactionType,
        TransactionReceiptStatus status,
        std::string fromAddress,
        std::string toAddress,
        utils::Amount amount,
        utils::Amount fee,
        std::uint64_t senderNonceBefore,
        std::uint64_t senderNonceAfter,
        crypto::Hash256 stateRootAfter,
        std::vector<std::string> touchedDomains,
        std::string reason
    );

    static TransactionReceipt applied(
        crypto::Hash256 transactionId,
        TransactionType transactionType,
        std::string fromAddress,
        std::string toAddress,
        utils::Amount amount,
        utils::Amount fee,
        std::uint64_t senderNonceBefore,
        std::uint64_t senderNonceAfter,
        crypto::Hash256 stateRootAfter,
        std::vector<std::string> touchedDomains
    );

    static TransactionReceipt rejected(
        crypto::Hash256 transactionId,
        TransactionType transactionType,
        std::string fromAddress,
        std::string toAddress,
        utils::Amount amount,
        utils::Amount fee,
        std::uint64_t senderNonceBefore,
        crypto::Hash256 stateRootAfter,
        std::vector<std::string> touchedDomains,
        std::string reason
    );

    const crypto::Hash256& transactionId() const;
    TransactionType transactionType() const;
    TransactionReceiptStatus status() const;
    const std::string& fromAddress() const;
    const std::string& toAddress() const;
    utils::Amount amount() const;
    utils::Amount fee() const;
    std::uint64_t senderNonceBefore() const;
    std::uint64_t senderNonceAfter() const;
    const crypto::Hash256& stateRootAfter() const;
    const std::vector<std::string>& touchedDomains() const;
    const std::string& reason() const;

    std::uint64_t resourceUnits() const { return m_resourceUnits; }
    TransactionReceipt metered(std::uint64_t units) const;
    bool applied() const;
    bool isValid() const;
    // Canonical bytes: the receipts-root leaf. There is no text form.
    std::string encode() const;
    // Throws for anything but the canonical bytes of one valid receipt.
    static TransactionReceipt decode(std::string_view bytes);
    // H("RECEIPT", encode()).
    crypto::Hash256 receiptHash() const;

private:
    crypto::Hash256 m_transactionId;
    TransactionType m_transactionType;
    TransactionReceiptStatus m_status;
    std::string m_fromAddress;
    std::string m_toAddress;
    utils::Amount m_amount;
    utils::Amount m_fee;
    std::uint64_t m_senderNonceBefore;
    std::uint64_t m_senderNonceAfter;
    crypto::Hash256 m_stateRootAfter;
    std::vector<std::string> m_touchedDomains;
    std::string m_reason;
    std::uint64_t m_resourceUnits = 0;
};

} // namespace nodo::core

#endif
