#ifndef NODO_MEMPOOL_MEMPOOL_HPP
#define NODO_MEMPOOL_MEMPOOL_HPP

#include "core/AccountStateView.hpp"
#include "core/Transaction.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "utils/Amount.hpp"
#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace nodo::mempool {

class MempoolConfig {
public:
    MempoolConfig();

    MempoolConfig(
        std::size_t maxTransactions,
        std::int64_t minimumFeeRaw,
        bool replaceByHigherFee,
        std::int64_t maxTransactionAgeSeconds,
        std::size_t maxMempoolSizeBytes = 50 * 1024 * 1024,
        std::size_t maxTransactionSizeBytes = 131072
    );

    std::size_t maxTransactions() const;
    std::int64_t minimumFeeRaw() const;
    bool replaceByHigherFee() const;
    std::int64_t maxTransactionAgeSeconds() const;
    std::size_t maxMempoolSizeBytes() const;
    std::size_t maxTransactionSizeBytes() const;

    bool isValid() const;

private:
    std::size_t m_maxTransactions;
    std::int64_t m_minimumFeeRaw;
    bool m_replaceByHigherFee;
    std::int64_t m_maxTransactionAgeSeconds;
    std::size_t m_maxMempoolSizeBytes;
    std::size_t m_maxTransactionSizeBytes;
};

class MempoolEntry {
public:
    MempoolEntry(
        core::Transaction transaction,
        std::int64_t acceptedAt
    );

    const core::Transaction& transaction() const;
    std::int64_t acceptedAt() const;
    std::uint64_t priorityFeeRaw() const;

    std::string senderNonceKey() const;

    bool isValid(
        const crypto::CryptoPolicy& policy,
        crypto::SecurityContext context
    ) const;

    std::string serialize() const;

private:
    core::Transaction m_transaction;
    std::int64_t m_acceptedAt;
};

enum class MempoolAdmissionStatus {
    ACCEPTED,
    DUPLICATE,
    REPLACED,
    INVALID_CONFIG,
    INVALID_TRANSACTION,
    FEE_TOO_LOW,
    CAPACITY_REACHED,
    CONFLICTING_NONCE,
    TRANSACTION_TOO_LARGE
};

std::string mempoolAdmissionStatusToString(
    MempoolAdmissionStatus status
);

class MempoolAdmissionResult {
public:
    MempoolAdmissionResult();

    static MempoolAdmissionResult accepted(
        const crypto::Hash256& transactionId
    );

    static MempoolAdmissionResult duplicate(
        const crypto::Hash256& transactionId
    );

    static MempoolAdmissionResult replaced(
        const crypto::Hash256& transactionId,
        const crypto::Hash256& replacedTransactionId
    );

    static MempoolAdmissionResult rejected(
        MempoolAdmissionStatus status,
        std::string reason
    );

    MempoolAdmissionStatus status() const;
    const std::string& reason() const;
    // Set for accepted, duplicate and replaced results.
    const std::optional<crypto::Hash256>& transactionId() const;
    // Set for replaced results only.
    const std::optional<crypto::Hash256>& replacedTransactionId() const;

    bool accepted() const;
    bool duplicate() const;
    bool replaced() const;
    bool success() const;

    std::string serialize() const;

private:
    MempoolAdmissionStatus m_status;
    std::string m_reason;
    std::optional<crypto::Hash256> m_transactionId;
    std::optional<crypto::Hash256> m_replacedTransactionId;
};

/*
 * MempoolStats provides a snapshot of the current mempool state.
 */
struct MempoolStats {
    std::size_t totalCount{0};
    utils::Amount highestFee;
    utils::Amount lowestFee;
    utils::Amount averageFee;

    std::size_t countBySender(const std::string& address) const;

    // Per-sender counts are stored here for O(1) lookup by countBySender()
    std::map<std::string, std::size_t> countPerSender;

    std::string serialize() const;
};

/*
 * Mempool is the local admission queue for transactions waiting to enter a
 * block.
 *
 * Security principle:
 * The mempool never mutates State. It only admits structurally valid,
 * policy-compatible, non-duplicated transactions into a deterministic queue.
 */
class Mempool {
public:
    // Replacement fee minimum bump: incoming fee must be >= existing * 110 / 100
    static constexpr std::uint64_t REPLACEMENT_NUMERATOR   = 110;
    static constexpr std::uint64_t REPLACEMENT_DENOMINATOR = 100;

    static std::uint64_t minimumReplacementFee(std::uint64_t existingFeeRaw);
    static bool meetsReplacementFee(utils::Amount current, utils::Amount incoming);

    explicit Mempool(
        MempoolConfig config = MempoolConfig()
    );

    MempoolAdmissionResult admitTransaction(
        const core::Transaction& transaction,
        const crypto::CryptoPolicy& policy,
        crypto::SecurityContext context,
        std::int64_t acceptedAt
    );

    bool contains(
        const crypto::Hash256& transactionId
    ) const;

    const MempoolEntry* entry(
        const crypto::Hash256& transactionId
    ) const;

    bool removeTransaction(
        const crypto::Hash256& transactionId
    );

    std::size_t removeConflicting(
        const std::string& sender,
        std::uint64_t upToNonce
    );

    std::size_t pruneExpired(
        std::int64_t currentTime
    );

    std::vector<core::Transaction> transactionsForBlock(
        std::size_t maxCount
    ) const;

    /*
     * Select transactions that are executable from the supplied account state.
     *
     * This keeps per-account nonce queues safe: future nonce transactions can
     * wait in the mempool, but block production only receives contiguous nonces
     * starting at the sender's next state nonce.
     */
    std::vector<core::Transaction> transactionsForBlock(
        std::size_t maxCount,
        const core::AccountStateView& accountStateView
    ) const;

    /*
     * Select transactions sorted by fee descending, respecting per-sender
     * nonce continuity from the supplied account state.
     *
     * Highest-fee transactions appear first. Within each sender, nonces
     * must be contiguous starting from the sender's state nonce + 1.
     */
    std::vector<core::Transaction> transactionsForBlockByFee(
        std::size_t maxCount,
        const core::AccountStateView& accountStateView
    ) const;

    /*
     * Returns a snapshot of current mempool statistics.
     */
    MempoolStats stats() const;

    std::size_t size() const;
    bool empty() const;
    bool replaceByHigherFee() const;

    bool isValid(
        const crypto::CryptoPolicy& policy,
        crypto::SecurityContext context
    ) const;

    std::string serialize() const;
    std::size_t currentMempoolSizeBytes() const;

private:
    MempoolConfig m_config;
    utils::PersistentMap<crypto::Hash256, MempoolEntry> m_entriesById;
    utils::PersistentMap<std::string, crypto::Hash256> m_transactionIdBySenderNonce;
    std::size_t m_currentMempoolSizeBytes{0};

    static std::string senderNonceKey(
        const core::Transaction& transaction
    );

    void removeIndexesForEntry(
        const MempoolEntry& entry
    );
};

} // namespace nodo::mempool

#endif
