#include "../common/HashTestSupport.hpp"
#include "mempool/Mempool.hpp"
#include "core/AccountState.hpp"
#include "core/BlockCapacity.hpp"
#include "core/AccountStateView.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionType.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SigningDomain.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using nodo::core::Transaction;
using nodo::core::TransactionType;
using nodo::core::AccountState;
using nodo::core::AccountStateView;
using nodo::crypto::CryptoAlgorithm;
using nodo::crypto::CryptoPolicy;
using nodo::crypto::Ed25519SignatureProvider;
using nodo::crypto::KeyPair;
using nodo::crypto::PrivateKey;
using nodo::crypto::PublicKey;
using nodo::crypto::SecurityContext;
using nodo::crypto::SignatureBundle;
using nodo::crypto::SigningDomain;
using nodo::mempool::Mempool;
using nodo::mempool::MempoolAdmissionStatus;
using nodo::mempool::MempoolConfig;
using nodo::mempool::MempoolStats;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;
// Automatic selection already charges eight inputs and two output slots.
// Use enough named inputs to reverse the absolute fee ordering below.
constexpr std::size_t kHeavyInputCount = 35;

void requireCondition(
    bool condition,
    const std::string& failureMessage
) {
    if (!condition) {
        throw std::runtime_error(failureMessage);
    }
}

KeyPair keyPair(
    const std::string& suffix
) {
    return KeyPair::createDeterministicEd25519KeyPair(
        "mempool-key-" + suffix
    );
}

Transaction signedTransfer(
    const std::string& suffix,
    const std::string& from,
    const std::string& to,
    std::int64_t amountRaw,
    std::int64_t feeRaw,
    std::uint64_t nonce,
    std::int64_t timestamp
) {
    Transaction transaction(
        TransactionType::TRANSFER,
        from,
        to,
        Amount::fromRawUnits(amountRaw),
        Amount::fromRawUnits(feeRaw),
        nonce,
        timestamp
    );

    const KeyPair key =
        keyPair(suffix);
    const Ed25519SignatureProvider provider;

    transaction.attachSignatureBundle(
        SignatureBundle::createSignature(
            transaction.signingPayload(),
            key.publicKey(),
            key.privateKeyForSigningOnly(),
            provider,
            SigningDomain::USER_TRANSACTION
        )
    );

    return transaction;
}

std::vector<nodo::crypto::Hash256> explicitInputIds(
    const std::string& prefix,
    std::size_t count
) {
    std::vector<nodo::crypto::Hash256> inputs;
    inputs.reserve(count);

    for (std::size_t index = 0; index < count; ++index) {
        inputs.push_back(
            nodo::test::testHash(prefix + "_coin_lot_" + std::to_string(index))
        );
    }

    std::sort(inputs.begin(), inputs.end());
    return inputs;
}

Transaction signedTransferWithInputs(
    const std::string& suffix,
    const std::string& from,
    const std::string& to,
    std::int64_t amountRaw,
    std::int64_t feeRaw,
    std::uint64_t nonce,
    std::int64_t timestamp,
    std::vector<nodo::crypto::Hash256> inputCoinLotIds
) {
    Transaction transaction(
        TransactionType::TRANSFER,
        from,
        to,
        Amount::fromRawUnits(amountRaw),
        Amount::fromRawUnits(feeRaw),
        nonce,
        timestamp,
        std::move(inputCoinLotIds)
    );

    const KeyPair key =
        keyPair(suffix);
    const Ed25519SignatureProvider provider;

    transaction.attachSignatureBundle(
        SignatureBundle::createSignature(
            transaction.signingPayload(),
            key.publicKey(),
            key.privateKeyForSigningOnly(),
            provider,
            SigningDomain::USER_TRANSACTION
        )
    );

    return transaction;
}

void testAdmitValidTransaction() {
    Mempool mempool(
        MempoolConfig(
            10,
            100,
            true,
            3600
        )
    );

    const Transaction transaction =
        signedTransfer(
            "a",
            "igor",
            "ana",
            1000,
            150,
            1,
            kTimestamp
        );

    const auto result =
        mempool.admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 1
        );

    requireCondition(
        result.accepted(),
        "Valid transaction should be accepted."
    );

    requireCondition(
        mempool.contains(transaction.id()),
        "Accepted transaction should be present in mempool."
    );

    requireCondition(
        mempool.isValid(
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION
        ),
        "Mempool should remain valid after admission."
    );
}

void testDuplicateTransactionIsSafeNoOp() {
    Mempool mempool;

    const Transaction transaction =
        signedTransfer(
            "b",
            "igor",
            "ana",
            1000,
            100,
            2,
            kTimestamp + 10
        );

    requireCondition(
        mempool.admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 11
        ).accepted(),
        "Initial transaction should be accepted."
    );

    const auto duplicate =
        mempool.admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 12
        );

    requireCondition(
        duplicate.duplicate(),
        "Duplicate transaction should be reported as duplicate."
    );

    requireCondition(
        mempool.size() == 1U,
        "Duplicate transaction should not increase mempool size."
    );
}

void testLowFeeRejected() {
    Mempool mempool(
        MempoolConfig(
            10,
            500,
            true,
            3600
        )
    );

    const Transaction transaction =
        signedTransfer(
            "c",
            "igor",
            "ana",
            1000,
            100,
            3,
            kTimestamp + 20
        );

    const auto result =
        mempool.admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 21
        );

    requireCondition(
        result.status() == MempoolAdmissionStatus::FEE_TOO_LOW,
        "Low-fee transaction should be rejected."
    );

    requireCondition(
        mempool.empty(),
        "Rejected low-fee transaction should not enter mempool."
    );
}

void testSameSenderNonceCanBeReplacedByHigherFee() {
    Mempool mempool(
        MempoolConfig(
            10,
            0,
            true,
            3600
        )
    );

    const Transaction lowFee =
        signedTransfer(
            "d-low",
            "igor",
            "ana",
            1000,
            100,
            4,
            kTimestamp + 30
        );

    const Transaction highFee =
        signedTransfer(
            "d-high",
            "igor",
            "ana",
            1000,
            300,
            4,
            kTimestamp + 31
        );

    requireCondition(
        mempool.admitTransaction(
            lowFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 32
        ).accepted(),
        "Low-fee transaction should be accepted first."
    );

    const auto replacement =
        mempool.admitTransaction(
            highFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 33
        );

    requireCondition(
        replacement.status() == MempoolAdmissionStatus::REPLACED,
        "Higher-fee transaction with same sender nonce should replace the old one."
    );

    requireCondition(
        !mempool.contains(lowFee.id()) &&
        mempool.contains(highFee.id()),
        "Mempool should keep the replacement transaction only."
    );

    requireCondition(
        mempool.size() == 1U,
        "Sender nonce replacement should keep mempool size stable."
    );
}

void testCapacityLimit() {
    Mempool mempool(
        MempoolConfig(
            1,
            0,
            true,
            3600
        )
    );

    const Transaction first =
        signedTransfer(
            "e1",
            "igor",
            "ana",
            1000,
            100,
            5,
            kTimestamp + 40
        );

    const Transaction second =
        signedTransfer(
            "e2",
            "ana",
            "igor",
            1000,
            100,
            6,
            kTimestamp + 41
        );

    requireCondition(
        mempool.admitTransaction(
            first,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 42
        ).accepted(),
        "First transaction should be accepted."
    );

    const auto result =
        mempool.admitTransaction(
            second,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 43
        );

    requireCondition(
        result.status() == MempoolAdmissionStatus::CAPACITY_REACHED,
        "Second transaction should be rejected by capacity limit."
    );
}

void testTransactionsForBlockAreFeeOrdered() {
    Mempool mempool;

    const Transaction low =
        signedTransfer(
            "f-low",
            "igor",
            "ana",
            1000,
            100,
            7,
            kTimestamp + 50
        );

    const Transaction high =
        signedTransfer(
            "f-high",
            "ana",
            "igor",
            1000,
            500,
            8,
            kTimestamp + 51
        );

    requireCondition(
        mempool.admitTransaction(
            low,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 52
        ).accepted(),
        "Low-fee transaction should be accepted."
    );

    requireCondition(
        mempool.admitTransaction(
            high,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 53
        ).accepted(),
        "High-fee transaction should be accepted."
    );

    requireCondition(mempool.transactionsForBlock(0).empty(),
                     "An empty preview must not select any transaction.");
    const auto preview = mempool.transactionsForBlock(1);
    requireCondition(preview.size() == 1 && preview.front().id() == high.id(),
                     "A bounded preview must retain the highest-priority transaction.");
    const std::vector<Transaction> selected =
        mempool.transactionsForBlock(2);

    requireCondition(
        selected.size() == 2U,
        "Two transactions should be selected."
    );

    requireCondition(
        selected.front().id() == high.id(),
        "Higher-fee transaction should be selected first."
    );
}

void testPriorityPreviewMatchesFullOrder() {
    Mempool pool;
    for (std::uint64_t i = 1; i <= 48; ++i) {
        const auto tx = signedTransfer("preview", "igor", "ana", 1000,
                                       100 + (i % 4), i, kTimestamp);
        requireCondition(pool.admitTransaction(tx, CryptoPolicy::developmentPolicy(),
                         SecurityContext::USER_TRANSACTION, kTimestamp + i % 3).accepted(),
                         "Could not prepare the RPC preview pool.");
    }
    const auto all = pool.transactionsForBlock(pool.size());
    for (const auto limit : {1U, 8U, 20U, 47U, 48U, 60U}) {
        const auto partial = pool.transactionsForBlock(limit);
        requireCondition(partial.size() == (limit > 48 ? 48 : limit),
                         "Wrong length for the requested preview.");
        for (std::size_t index = 0; index < partial.size(); ++index) {
            requireCondition(partial[index].id() == all[index].id(),
                             "Preview changed priority or tie-breaking order.");
        }
    }
}

void testTransactionsForBlockWithAccountStateRespectsNonceOrder() {
    Mempool mempool;

    const Transaction nonceEightHighFee =
        signedTransfer(
            "nonce-eight",
            "igor",
            "ana",
            1000,
            900,
            8,
            kTimestamp + 70
        );

    const Transaction nonceSevenLowFee =
        signedTransfer(
            "nonce-seven",
            "igor",
            "ana",
            1000,
            100,
            7,
            kTimestamp + 71
        );

    const Transaction nonceTenGap =
        signedTransfer(
            "nonce-ten",
            "igor",
            "ana",
            1000,
            1000,
            10,
            kTimestamp + 72
        );

    requireCondition(
        mempool.admitTransaction(
            nonceEightHighFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 73
        ).accepted(),
        "Future nonce transaction should enter the queue."
    );

    requireCondition(
        mempool.admitTransaction(
            nonceSevenLowFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 74
        ).accepted(),
        "Ready nonce transaction should enter the queue."
    );

    requireCondition(
        mempool.admitTransaction(
            nonceTenGap,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 75
        ).accepted(),
        "Gapped future nonce transaction should enter but wait."
    );

    AccountStateView view;
    requireCondition(
        view.putAccount(
            AccountState(
                "igor",
                Amount::fromRawUnits(100000),
                6
            )
        ),
        "Account state fixture should be valid."
    );

    const std::vector<Transaction> selected =
        mempool.transactionsForBlock(3, view);

    requireCondition(
        selected.size() == 2U,
        "Only contiguous executable nonces should be selected."
    );

    requireCondition(
        selected[0].id() == nonceSevenLowFee.id() &&
        selected[1].id() == nonceEightHighFee.id(),
        "Nonce-aware selection should execute sender transactions in nonce order."
    );
}

void testPruneExpiredTransactions() {
    Mempool mempool(
        MempoolConfig(
            10,
            0,
            true,
            10
        )
    );

    const Transaction transaction =
        signedTransfer(
            "g",
            "igor",
            "ana",
            1000,
            100,
            9,
            kTimestamp + 60
        );

    requireCondition(
        mempool.admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 61
        ).accepted(),
        "Transaction should be accepted before pruning."
    );

    const std::size_t pruned =
        mempool.pruneExpired(kTimestamp + 100);

    requireCondition(
        pruned == 1U,
        "Expired transaction should be pruned."
    );

    requireCondition(
        mempool.empty(),
        "Mempool should be empty after pruning expired transaction."
    );
}

void testMempoolSizeCapacityLimitAndEviction() {
    const Transaction tx1 =
        signedTransfer(
            "size-1",
            "igor",
            "ana",
            1000,
            100,
            1,
            kTimestamp
        );

    const Transaction tx2 =
        signedTransfer(
            "size-2",
            "ana",
            "igor",
            1000,
            200,
            1,
            kTimestamp + 1
        );

    const Transaction tx3 =
        signedTransfer(
            "size-3",
            "bob",
            "charlie",
            1000,
            50,
            1,
            kTimestamp + 2
        );

    std::size_t size1 = tx1.encode().size();
    requireCondition(size1 > 0, "Serialized size of tx1 should be positive");

    Mempool mempool(
        MempoolConfig(
            10,
            0,
            true,
            3600,
            size1 + 10
        )
    );

    requireCondition(
        mempool.admitTransaction(
            tx1,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 10
        ).accepted(),
        "tx1 should be accepted"
    );

    requireCondition(
        mempool.currentMempoolSizeBytes() == size1,
        "Current size should equal tx1 size"
    );

    const auto result2 =
        mempool.admitTransaction(
            tx2,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 11
        );

    requireCondition(
        result2.accepted(),
        "tx2 should be accepted, causing tx1 eviction"
    );

    requireCondition(
        !mempool.contains(tx1.id()),
        "tx1 should be evicted from mempool"
    );

    requireCondition(
        mempool.contains(tx2.id()),
        "tx2 should be in mempool"
    );

    const auto result3 =
        mempool.admitTransaction(
            tx3,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 12
        );

    requireCondition(
        result3.status() == MempoolAdmissionStatus::FEE_TOO_LOW,
        "tx3 should be rejected with FEE_TOO_LOW because it cannot evict higher-fee tx2"
    );

    requireCondition(
        mempool.isValid(
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION
        ),
        "Mempool should remain valid after size eviction and rejection."
    );
}

void testSizeEvictionDryRunRejectLeavesMempoolUnchanged() {
    const Transaction lowFee =
        signedTransfer(
            "dry-low",
            "alice",
            "bob",
            1000,
            100,
            1,
            kTimestamp + 80
        );

    const Transaction midFee =
        signedTransfer(
            "dry-mid",
            "carol",
            "dave",
            1000,
            200,
            1,
            kTimestamp + 81
        );

    const Transaction incoming =
        signedTransferWithInputs(
            "dry-incoming",
            "erin",
            "frank",
            1000,
            450,
            1,
            kTimestamp + 82,
            explicitInputIds("dry_incoming", kHeavyInputCount)
        );

    const auto incomingUnits = nodo::core::BlockCapacity::estimate(incoming).value();
    requireCondition(
        incoming.fee().rawUnits() * nodo::core::BlockCapacity::estimate(lowFee).value() >
            lowFee.fee().rawUnits() * incomingUnits &&
        incoming.fee().rawUnits() * nodo::core::BlockCapacity::estimate(midFee).value() <
            midFee.fee().rawUnits() * incomingUnits,
        "The incoming fee rate must clear only the first eviction."
    );

    const std::size_t capacity =
        std::max(
            lowFee.encode().size() + midFee.encode().size(),
            incoming.encode().size()
        ) + 10U;

    Mempool mempool(
        MempoolConfig(
            10,
            0,
            true,
            3600,
            capacity
        )
    );

    requireCondition(
        mempool.admitTransaction(
            lowFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 83
        ).accepted(),
        "Low-fee fixture should enter mempool."
    );

    requireCondition(
        mempool.admitTransaction(
            midFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 84
        ).accepted(),
        "Mid-fee fixture should enter mempool."
    );

    const std::size_t originalSize =
        mempool.currentMempoolSizeBytes();

    const auto result =
        mempool.admitTransaction(
            incoming,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 85
        );

    requireCondition(
        result.status() == MempoolAdmissionStatus::FEE_TOO_LOW,
        "Incoming tx should be rejected when the second required eviction has a higher fee rate."
    );

    requireCondition(
        mempool.contains(lowFee.id()) &&
        mempool.contains(midFee.id()) &&
        !mempool.contains(incoming.id()),
        "Dry-run rejection must not remove existing transactions."
    );

    requireCondition(
        mempool.currentMempoolSizeBytes() == originalSize,
        "Dry-run rejection must preserve current mempool size."
    );

    requireCondition(
        mempool.isValid(
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION
        ),
        "Mempool should remain valid after failed dry-run eviction."
    );
}

void testSizeEvictionDryRunAcceptsHigherFeeTransaction() {
    const Transaction lowFee =
        signedTransfer(
            "evict-low",
            "gail",
            "hank",
            1000,
            100,
            1,
            kTimestamp + 90
        );

    const Transaction midFee =
        signedTransfer(
            "evict-mid",
            "iris",
            "jules",
            1000,
            200,
            1,
            kTimestamp + 91
        );

    const Transaction incoming =
        signedTransferWithInputs(
            "evict-incoming",
            "kira",
            "liam",
            1000,
            800,
            1,
            kTimestamp + 92,
            explicitInputIds("evict_incoming", kHeavyInputCount)
        );

    const std::size_t capacity =
        std::max(
            lowFee.encode().size() + midFee.encode().size(),
            incoming.encode().size()
        ) + 10U;

    Mempool mempool(
        MempoolConfig(
            10,
            0,
            true,
            3600,
            capacity
        )
    );

    requireCondition(
        mempool.admitTransaction(
            lowFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 93
        ).accepted(),
        "Low-fee fixture should enter mempool."
    );

    requireCondition(
        mempool.admitTransaction(
            midFee,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 94
        ).accepted(),
        "Mid-fee fixture should enter mempool."
    );

    const auto result =
        mempool.admitTransaction(
            incoming,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 95
        );

    requireCondition(
        result.accepted(),
        "Higher-fee incoming tx should evict lower-fee txs and be accepted."
    );

    requireCondition(
        !mempool.contains(lowFee.id()) &&
        !mempool.contains(midFee.id()) &&
        mempool.contains(incoming.id()),
        "Incoming tx should replace the lower-fee size victims."
    );

    requireCondition(
        mempool.isValid(
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION
        ),
        "Mempool should remain valid after successful size eviction."
    );
}

void testReplacementUpdatesMempoolSizeWithoutUnrelatedEviction() {
    const Transaction oldTransaction =
        signedTransfer(
            "replace-old",
            "mona",
            "nate",
            1000,
            100,
            1,
            kTimestamp + 100
        );

    const Transaction replacement =
        signedTransferWithInputs(
            "replace-new",
            "mona",
            "nate",
            1000,
            300,
            1,
            kTimestamp + 101,
            explicitInputIds("replace_new", 3)
        );

    Mempool mempool(
        MempoolConfig(
            10,
            0,
            true,
            3600,
            replacement.encode().size() + 5U
        )
    );

    requireCondition(
        mempool.admitTransaction(
            oldTransaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 102
        ).accepted(),
        "Original transaction should enter mempool."
    );

    const auto result =
        mempool.admitTransaction(
            replacement,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 103
        );

    requireCondition(
        result.replaced(),
        "Higher-fee same-nonce transaction should replace the original."
    );

    requireCondition(
        !mempool.contains(oldTransaction.id()) &&
        mempool.contains(replacement.id()) &&
        mempool.size() == 1U,
        "Replacement should keep only the new transaction."
    );

    requireCondition(
        mempool.currentMempoolSizeBytes() == replacement.encode().size(),
        "Replacement should update currentMempoolSizeBytes to the new serialized size."
    );

    requireCondition(
        mempool.isValid(
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION
        ),
        "Mempool should remain valid after replacement."
    );
}

void testTransactionsForBlockByFeeOrderedHighestFirst() {
    Mempool mempool;

    // Three senders, each with nonce=1 starting from account nonce=0
    const Transaction low =
        signedTransfer("byFee-low", "alice", "bob", 1000, 100, 1, kTimestamp + 200);
    const Transaction mid =
        signedTransfer("byFee-mid", "carol", "dave", 1000, 300, 1, kTimestamp + 201);
    const Transaction high =
        signedTransfer("byFee-high", "erin", "frank", 1000, 900, 1, kTimestamp + 202);

    requireCondition(
        mempool.admitTransaction(low, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 203).accepted(),
        "low should be accepted."
    );
    requireCondition(
        mempool.admitTransaction(mid, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 204).accepted(),
        "mid should be accepted."
    );
    requireCondition(
        mempool.admitTransaction(high, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 205).accepted(),
        "high should be accepted."
    );

    AccountStateView view;
    requireCondition(view.putAccount(AccountState("alice", Amount::fromRawUnits(100000), 0)),
        "alice account fixture.");
    requireCondition(view.putAccount(AccountState("carol", Amount::fromRawUnits(100000), 0)),
        "carol account fixture.");
    requireCondition(view.putAccount(AccountState("erin", Amount::fromRawUnits(100000), 0)),
        "erin account fixture.");

    const std::vector<Transaction> selected =
        mempool.transactionsForBlockByFee(3, view);

    requireCondition(
        selected.size() == 3U,
        "All three transactions should be selected."
    );

    requireCondition(
        selected[0].id() == high.id(),
        "Highest-fee transaction should appear first in transactionsForBlockByFee."
    );

    requireCondition(
        selected[1].id() == mid.id(),
        "Mid-fee transaction should appear second."
    );

    requireCondition(
        selected[2].id() == low.id(),
        "Low-fee transaction should appear last."
    );
}

void testReplacementRequiresTenPercentBump() {
    Mempool mempool(MempoolConfig(10, 0, true, 3600));

    const Transaction original =
        signedTransfer("rep10-orig", "greta", "hank", 1000, 100, 1, kTimestamp + 300);
    const Transaction exactBump =
        signedTransfer("rep10-exact", "greta", "hank", 1000, 110, 1, kTimestamp + 301);
    const Transaction tooSmallBump =
        signedTransfer("rep10-small", "greta", "hank", 1000, 105, 1, kTimestamp + 302);
    const Transaction sufficientBump =
        signedTransfer("rep10-ok", "greta", "hank", 1000, 120, 1, kTimestamp + 303);

    requireCondition(
        mempool.admitTransaction(original, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 304).accepted(),
        "Original should be accepted."
    );

    // Exactly 10% bump (100 -> 110) should succeed
    const auto exactResult =
        mempool.admitTransaction(exactBump, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 305);

    requireCondition(
        exactResult.status() == MempoolAdmissionStatus::REPLACED,
        "Exactly 10% bump (100->110) should be accepted as replacement."
    );

    // Now base is 110. A bump to 115 is less than 10% (need >= 121)
    const auto smallResult =
        mempool.admitTransaction(tooSmallBump, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 306);

    requireCondition(
        smallResult.status() == MempoolAdmissionStatus::CONFLICTING_NONCE,
        "Less-than-10% bump should be rejected with CONFLICTING_NONCE."
    );

    // A bump from 110 to 120 is < 10% (need >=121), should fail
    requireCondition(
        mempool.admitTransaction(sufficientBump, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 307).status()
            == MempoolAdmissionStatus::CONFLICTING_NONCE,
        "110->120 is less than 10% bump (need >=121), should be rejected."
    );
}

void testMeteredOrderingQuotasAndRollback() {
    const auto policy = CryptoPolicy::developmentPolicy();
    constexpr auto purpose = SecurityContext::USER_TRANSACTION;
    const auto add = [&](Mempool& pool, const Transaction& tx, std::int64_t delay = 1) {
        return pool.admitTransaction(tx, policy, purpose, kTimestamp + delay);
    };
    const auto make = [](const std::string& sender, std::int64_t fee, std::uint64_t nonce) {
        return signedTransfer(sender, sender, "recipient", 1000, fee, nonce, kTimestamp);
    };
    const auto cheap = make("alice", 4000, 1);
    const auto large = signedTransferWithInputs(
        "bruno", "bruno", "recipient", 1000, 8000, 1, kTimestamp, explicitInputIds("heavy", kHeavyInputCount));
    const auto units = nodo::core::BlockCapacity::estimate(cheap).value();
    const auto heavy = nodo::core::BlockCapacity::estimate(large).value();
    requireCondition(heavy * 3500 > units * 8000 && heavy <= 8000 && units <= 3500,
                     "Both rates must cover the floor and the 3500 challenger must outrank 8000.");
    Mempool pool(MempoolConfig(2, 0, true, 3600));
    pool.reprice(0, 1);
    requireCondition(add(pool, large).accepted() && add(pool, cheap, 2).accepted() &&
                     pool.transactionsForBlock(1).front().id() == cheap.id(),
                     "Fee rate must outrank absolute fee and earlier arrival.");
    const auto challenger = make("carol", 3500, 1);
    requireCondition(add(pool, challenger, 3).accepted() && !pool.contains(large.id()) &&
                     pool.contains(cheap.id()) && pool.contains(challenger.id()) &&
                     pool.isValid(policy, purpose), "Count eviction failed to use fee rate.");
    const auto replacement = signedTransferWithInputs(
        "alice", "alice", "recipient", 1000, 8000, 1, kTimestamp, explicitInputIds("new", kHeavyInputCount));
    const auto prior = pool.serialize();
    requireCondition(add(pool, replacement).status() == MempoolAdmissionStatus::CONFLICTING_NONCE &&
                     pool.serialize() == prior, "A heavier replacement reduced the paid rate.");

    const auto next = make("alice", 9000, 2);
    Mempool byCount(MempoolConfig(20, 0, true, 3600, 65536, 8192, 1, units * 4));
    requireCondition(add(byCount, cheap).accepted() && !add(byCount, next).success() &&
                     add(byCount, challenger).accepted() && byCount.size() == 2,
                     "Sender count quota must be isolated from other senders.");
    Mempool byUnits(MempoolConfig(20, 0, true, 3600, 65536, 8192, 10, units * 2));
    requireCondition(add(byUnits, cheap).accepted() && add(byUnits, next).accepted() &&
                     byUnits.stats().unitsPerSender.at("alice") == 2 * units,
                     "Exact pending work quota rejected.");
    const auto old = byUnits.serialize();
    requireCondition(!add(byUnits, make("alice", 8000, 3)).success() && byUnits.serialize() == old &&
                     add(byUnits, make("alice", 4400, 1)).replaced() &&
                     byUnits.stats().unitsPerSender.at("alice") == 2 * units,
                     "Work quota leaked across a failed admission or replacement.");
    const auto saved = byUnits;
    requireCondition(byUnits.reprice(0, 3) == 2 && byUnits.empty() &&
                     saved.size() == 2 && saved.isValid(policy, purpose) &&
                     !add(byUnits, cheap).accepted() && byUnits.empty(),
                     "Repricing must evict stale heads and dependent nonces without changing old views.");
    requireCondition(byUnits.reprice(0, UINT64_MAX) == 0 && !add(byUnits, next).success(),
                     "Overflowing required fee admitted.");

    Mempool tails(MempoolConfig(2, 0, true, 3600));
    requireCondition(add(tails, cheap).accepted() && add(tails, next).accepted() &&
                     !add(tails, make("carol", 7000, 1)).success() &&
                     !add(tails, make("alice", 50000, 3)).success() &&
                     tails.contains(cheap.id()) && tails.contains(next.id()),
                     "A high-rate child must not strand itself by evicting a predecessor.");
    requireCondition(add(tails, make("carol", 12000, 1)).accepted() &&
                     tails.contains(cheap.id()) && !tails.contains(next.id()) &&
                     tails.isValid(policy, purpose), "Nonce-tail eviction broke sender indices.");

    Mempool timed(MempoolConfig(3, 0, true, 10));
    requireCondition(add(timed, cheap).accepted() && add(timed, next, 5).accepted() &&
                     add(timed, challenger, 6).accepted() &&
                     timed.pruneExpired(kTimestamp + 12) == 2 &&
                     timed.size() == 1 && timed.contains(challenger.id()) &&
                     timed.isValid(policy, purpose), "Expired head stranded younger nonces or their quota.");

    Mempool tie;
    const auto first = make("david", 4000, 1);
    const auto last = make("bruno", 4000, 1);
    requireCondition(add(tie, cheap, 1).accepted() && add(tie, first, 2).accepted() &&
                     add(tie, last, 2).accepted(), "Rate tie fixture failed.");
    const auto order = tie.transactionsForBlock(3);
    requireCondition(order.front().id() == cheap.id() &&
                     order[1].id() == std::min(first.id(), last.id()) &&
                     order[2].id() == std::max(first.id(), last.id()),
                     "Rate ties must use local arrival then transaction id.");
}

void testMempoolStatsReporting() {
    Mempool mempool;

    // Empty mempool stats
    const MempoolStats emptyStats = mempool.stats();
    requireCondition(emptyStats.totalCount == 0U, "Empty mempool totalCount should be 0.");

    const Transaction t1 =
        signedTransfer("stats-1", "alice2", "bob2", 500, 100, 1, kTimestamp + 400);
    const Transaction t2 =
        signedTransfer("stats-2", "alice2", "bob2", 500, 300, 2, kTimestamp + 401);
    const Transaction t3 =
        signedTransfer("stats-3", "carol2", "dave2", 500, 200, 1, kTimestamp + 402);

    requireCondition(
        mempool.admitTransaction(t1, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 403).accepted(),
        "t1 should be accepted."
    );
    requireCondition(
        mempool.admitTransaction(t2, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 404).accepted(),
        "t2 should be accepted."
    );
    requireCondition(
        mempool.admitTransaction(t3, CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION, kTimestamp + 405).accepted(),
        "t3 should be accepted."
    );

    const MempoolStats s = mempool.stats();

    requireCondition(s.totalCount == 3U, "totalCount should be 3.");
    requireCondition(s.highestFee.rawUnits() == 300, "highestFee should be 300.");
    requireCondition(s.lowestFee.rawUnits() == 100, "lowestFee should be 100.");
    // average = (100 + 300 + 200) / 3 = 200
    requireCondition(s.averageFee.rawUnits() == 200, "averageFee should be 200.");
    requireCondition(s.countBySender("alice2") == 2U, "alice2 should have 2 txs.");
    requireCondition(s.countBySender("carol2") == 1U, "carol2 should have 1 tx.");
    requireCondition(s.countBySender("nobody") == 0U, "unknown sender should have 0.");
}

} // namespace

int main() {
    try {
        testAdmitValidTransaction();
        testDuplicateTransactionIsSafeNoOp();
        testLowFeeRejected();
        testSameSenderNonceCanBeReplacedByHigherFee();
        testCapacityLimit();
        testTransactionsForBlockAreFeeOrdered();
        testPriorityPreviewMatchesFullOrder();
        testTransactionsForBlockWithAccountStateRespectsNonceOrder();
        testPruneExpiredTransactions();
        testMempoolSizeCapacityLimitAndEviction();
        testSizeEvictionDryRunRejectLeavesMempoolUnchanged();
        testSizeEvictionDryRunAcceptsHigherFeeTransaction();
        testReplacementUpdatesMempoolSizeWithoutUnrelatedEviction();
        testTransactionsForBlockByFeeOrderedHighestFirst();
        testReplacementRequiresTenPercentBump();
        testMeteredOrderingQuotasAndRollback();
        testMempoolStatsReporting();

        std::cout << "Nodo mempool tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo mempool tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
