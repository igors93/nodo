#include "node/PersistentMempoolStore.hpp"
#include "serialization/ObjectCodec.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/TransactionAdmissionValidator.hpp"
#include "node/NodeRuntime.hpp"
#include "utils/Logger.hpp"

#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureBundle.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

constexpr const char* MEMPOOL_TRANSACTION_SCHEMA_ID =
    "NODO_MEMPOOL_TRANSACTION_V4";

serialization::KeyValueFileDocument parseTransactionDocument(
    const std::string& contents
) {
    serialization::KeyValueFileDocument document =
        serialization::KeyValueFileCodec::parse(
            contents,
            MEMPOOL_TRANSACTION_SCHEMA_ID
        );

    document.requireOnlyFields(
        {
            "transactionId",
            "acceptedAt",
            "transaction"
        }
    );

    return document;
}

bool samePublicKey(
    const crypto::PublicKey& left,
    const crypto::PublicKey& right
) {
    return left.algorithm() == right.algorithm() &&
           left.keyMaterial() == right.keyMaterial();
}

bool allSignaturesUsePublicKey(
    const core::Transaction& transaction,
    const crypto::PublicKey& publicKey
) {
    if (!transaction.hasSignatureBundle()) {
        return false;
    }

    for (const crypto::Signature& signature : transaction.signatureBundle().signatures()) {
        if (!samePublicKey(
                signature.publicKey(),
                publicKey
            )) {
            return false;
        }
    }

    return true;
}

void validatePersistentTransactionSignature(
    const core::Transaction& transaction,
    const crypto::PublicKey& publicKey,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    const crypto::SignatureProvider& provider,
    const std::string& expectedChainId
) {
    if (!allSignaturesUsePublicKey(
            transaction,
            publicKey
        )) {
        throw std::invalid_argument("Persistent transaction signature does not use the declared public key.");
    }

    if (!transaction.verifyAuthorization(
            expectedChainId, policy, context, provider
        )) {
        throw std::invalid_argument(
            "Persistent transaction chain, sender, or signature authorization failed."
        );
    }
}

std::vector<std::filesystem::path> canonicalMempoolFiles(
    const std::filesystem::path& mempoolDirectory
) {
    std::vector<std::filesystem::path> files;

    for (const auto& entry : std::filesystem::directory_iterator(mempoolDirectory)) {
        if (!entry.is_regular_file() ||
            entry.path().extension() != ".nodo") {
            continue;
        }

        files.push_back(entry.path());
    }

    std::sort(
        files.begin(),
        files.end()
    );

    return files;
}

// A signed pending queue is advisory. A committed peer block can consume
// its balance or change its domain preconditions. Keep malformed files and
// unexplained nonce gaps distinguishable from those ordinary invalidations.
bool validateTransactionForReload(
    const core::Transaction& transaction,
    const core::AccountStateView& accountStateView,
    const mempool::Mempool& mempool,
    std::int64_t minimumFeeRawUnits,
    const TransactionAdmissionContext* admissionContext
) {
    if (minimumFeeRawUnits < 0) {
        throw std::invalid_argument("Persistent mempool minimum fee is negative.");
    }

    if (transaction.fee() < utils::Amount::fromRawUnits(minimumFeeRawUnits)) {
        throw std::invalid_argument("Persistent transaction fee is below the network minimum.");
    }

    std::string reason;
    if (!TransactionAdmissionPolicy::validateTypeAndPayload(transaction, reason)) {
        throw std::invalid_argument("Persistent transaction policy rejected reload: " + reason);
    }
    const TransactionAdmissionResult runtime =
        TransactionAdmissionValidator::validateRuntimeState(
            transaction, accountStateView, mempool
        );
    const bool authenticatedParent = admissionContext && admissionContext->runtime();
    if (!runtime.accepted() &&
        !(authenticatedParent && runtime.status() == TransactionAdmissionStatus::INSUFFICIENT_BALANCE)) {
        throw std::invalid_argument("Persistent transaction runtime admission failed: " + runtime.reason());
    }
    auto prior = accountStateView.accountOrDefault(transaction.fromAddress()).nonce();
    for (const auto* queued : mempool.pendingForSender(transaction.fromAddress())) {
        if (queued->transaction().nonce() >= transaction.nonce()) break;
        if (prior == UINT64_MAX || queued->transaction().nonce() != prior + 1) break;
        ++prior;
    }
    if (prior == UINT64_MAX || transaction.nonce() != prior + 1) {
        throw std::invalid_argument("Persistent transaction nonce is in the future without its predecessor.");
    }
    if (!runtime.accepted()) return false;
    if (admissionContext != nullptr &&
        !TransactionAdmissionPolicy::validateDomain(
            transaction, *admissionContext, reason)) {
        if (authenticatedParent) return false;
        throw std::invalid_argument("Persistent transaction domain admission failed: " + reason);
    }
    return true;
}

} // namespace

std::string persistentMempoolWriteStatusToString(
    PersistentMempoolWriteStatus status
) {
    switch (status) {
        case PersistentMempoolWriteStatus::STORED:
            return "STORED";
        case PersistentMempoolWriteStatus::ALREADY_STORED:
            return "ALREADY_STORED";
        case PersistentMempoolWriteStatus::INVALID_CONFIG:
            return "INVALID_CONFIG";
        case PersistentMempoolWriteStatus::INVALID_TRANSACTION:
            return "INVALID_TRANSACTION";
        case PersistentMempoolWriteStatus::IO_ERROR:
            return "IO_ERROR";
        default:
            return "IO_ERROR";
    }
}

PersistentMempoolWriteResult::PersistentMempoolWriteResult()
    : m_status(PersistentMempoolWriteStatus::IO_ERROR),
      m_reason("Uninitialized persistent mempool write result."),
      m_transactionId(),
      m_path() {}

PersistentMempoolWriteResult PersistentMempoolWriteResult::stored(
    const crypto::Hash256& transactionId,
    std::filesystem::path path
) {
    PersistentMempoolWriteResult result;
    result.m_status = PersistentMempoolWriteStatus::STORED;
    result.m_reason = "";
    result.m_transactionId = transactionId;
    result.m_path = std::move(path);
    return result;
}

PersistentMempoolWriteResult PersistentMempoolWriteResult::alreadyStored(
    const crypto::Hash256& transactionId,
    std::filesystem::path path
) {
    PersistentMempoolWriteResult result;
    result.m_status = PersistentMempoolWriteStatus::ALREADY_STORED;
    result.m_reason = "Transaction already exists in persistent mempool.";
    result.m_transactionId = transactionId;
    result.m_path = std::move(path);
    return result;
}

PersistentMempoolWriteResult PersistentMempoolWriteResult::rejected(
    PersistentMempoolWriteStatus status,
    std::string reason
) {
    PersistentMempoolWriteResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

PersistentMempoolWriteStatus PersistentMempoolWriteResult::status() const {
    return m_status;
}

const std::string& PersistentMempoolWriteResult::reason() const {
    return m_reason;
}

const std::optional<crypto::Hash256>& PersistentMempoolWriteResult::transactionId() const {
    return m_transactionId;
}

const std::filesystem::path& PersistentMempoolWriteResult::path() const {
    return m_path;
}

bool PersistentMempoolWriteResult::stored() const {
    return m_status == PersistentMempoolWriteStatus::STORED;
}

bool PersistentMempoolWriteResult::alreadyStored() const {
    return m_status == PersistentMempoolWriteStatus::ALREADY_STORED;
}

bool PersistentMempoolWriteResult::success() const {
    return stored() || alreadyStored();
}

std::string PersistentMempoolWriteResult::serialize() const {
    std::ostringstream oss;

    oss << "PersistentMempoolWriteResult{"
        << "status=" << persistentMempoolWriteStatusToString(m_status)
        << ";reason=" << m_reason
        << ";transactionId="
        << (m_transactionId.has_value() ? m_transactionId->toHex() : "")
        << ";path=" << m_path.string()
        << "}";

    return oss.str();
}

PersistentMempoolLoadResult::PersistentMempoolLoadResult()
    : m_status(PersistentMempoolLoadStatus::IO_ERROR),
      m_reason("Uninitialized persistent mempool load result."),
      m_loadedTransactionCount(0),
      m_skippedTransactionCount(0) {}

PersistentMempoolLoadResult PersistentMempoolLoadResult::loaded(
    std::size_t loadedTransactionCount,
    std::size_t skippedTransactionCount
) {
    PersistentMempoolLoadResult result;
    result.m_status = PersistentMempoolLoadStatus::LOADED;
    result.m_reason = "";
    result.m_loadedTransactionCount = loadedTransactionCount;
    result.m_skippedTransactionCount = skippedTransactionCount;
    return result;
}

PersistentMempoolLoadResult PersistentMempoolLoadResult::rejected(
    PersistentMempoolLoadStatus status,
    std::string reason
) {
    PersistentMempoolLoadResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

PersistentMempoolLoadStatus PersistentMempoolLoadResult::status() const {
    return m_status;
}

const std::string& PersistentMempoolLoadResult::reason() const {
    return m_reason;
}

std::size_t PersistentMempoolLoadResult::loadedTransactionCount() const {
    return m_loadedTransactionCount;
}

std::size_t PersistentMempoolLoadResult::skippedTransactionCount() const {
    return m_skippedTransactionCount;
}

bool PersistentMempoolLoadResult::loaded() const {
    return m_status == PersistentMempoolLoadStatus::LOADED;
}

std::string PersistentMempoolLoadResult::serialize() const {
    std::ostringstream oss;

    oss << "PersistentMempoolLoadResult{"
        << "loadedTransactionCount=" << m_loadedTransactionCount
        << ";skippedTransactionCount=" << m_skippedTransactionCount
        << ";reason=" << m_reason
        << "}";

    return oss.str();
}

PersistentMempoolWriteResult PersistentMempoolStore::persistTransaction(
    const NodeDataDirectoryConfig& directoryConfig,
    const core::Transaction& transaction,
    const crypto::PublicKey& publicKey,
    std::int64_t acceptedAt,
    const TransactionAdmissionContext* admissionContext
) {
    if (!directoryConfig.isValid()) {
        return PersistentMempoolWriteResult::rejected(
            PersistentMempoolWriteStatus::INVALID_CONFIG,
            "Node data directory config is invalid."
        );
    }

    if (!NodeDataDirectory::isInitialized(directoryConfig)) {
        return PersistentMempoolWriteResult::rejected(
            PersistentMempoolWriteStatus::INVALID_CONFIG,
            "Node data directory is not initialized."
        );
    }

    if (!transaction.isStructurallyValid(
            crypto::CryptoPolicy::developmentPolicy(),
            crypto::SecurityContext::USER_TRANSACTION
        ) ||
        !publicKey.isValid() ||
        acceptedAt <= 0) {
        return PersistentMempoolWriteResult::rejected(
            PersistentMempoolWriteStatus::INVALID_TRANSACTION,
            "Persistent mempool rejected invalid transaction input."
        );
    }

    const crypto::Ed25519SignatureProvider provider;
    const NodeDataDirectoryReadResult manifest =
        NodeDataDirectory::loadManifest(directoryConfig);
    if (!manifest.loaded()) {
        return PersistentMempoolWriteResult::rejected(
            PersistentMempoolWriteStatus::INVALID_CONFIG,
            "Persistent mempool cannot load the runtime manifest."
        );
    }

    try {
        validatePersistentTransactionSignature(
            transaction,
            publicKey,
            crypto::CryptoPolicy::developmentPolicy(),
            crypto::SecurityContext::USER_TRANSACTION,
            provider,
            manifest.manifest().chainId()
        );
    } catch (const std::exception& error) {
        return PersistentMempoolWriteResult::rejected(
            PersistentMempoolWriteStatus::INVALID_TRANSACTION,
            error.what()
        );
    }

    const std::filesystem::path path =
        transactionFilePath(
            directoryConfig,
            transaction.id()
        );

    const std::string contents =
        transactionFileContents(
            transaction,
            publicKey,
            acceptedAt
        );

    try {
        std::optional<mempool::Mempool> projected;
        std::vector<crypto::Hash256> evicted;
        if (admissionContext) {
            projected = admissionContext->mempool();
            const auto admitted = projected->admitTransaction(
                transaction, crypto::CryptoPolicy::developmentPolicy(),
                crypto::SecurityContext::USER_TRANSACTION, acceptedAt);
            if (!admitted.success()) {
                return PersistentMempoolWriteResult::rejected(
                    PersistentMempoolWriteStatus::INVALID_TRANSACTION, admitted.reason());
            }
        }
        std::filesystem::create_directories(
            directoryConfig.mempoolDirectoryPath()
        );

        for (const std::filesystem::path& existingPath :
             canonicalMempoolFiles(directoryConfig.mempoolDirectoryPath())) {
            if (existingPath == path) {
                continue;
            }

            std::optional<core::Transaction> existingTransaction;

            try {
                existingTransaction =
                    decodeTransactionFile(
                        readTextFile(existingPath)
                    );
            } catch (const std::exception& error) {
                return PersistentMempoolWriteResult::rejected(
                    PersistentMempoolWriteStatus::INVALID_TRANSACTION,
                    "Invalid persistent mempool file "
                    + existingPath.string()
                    + ": "
                    + error.what()
                );
            }

            if (projected && admissionContext->mempool().contains(existingTransaction->id()) &&
                !projected->contains(existingTransaction->id())) {
                evicted.push_back(existingTransaction->id());
                continue;
            }
            if (existingTransaction->fromAddress() == transaction.fromAddress() &&
                existingTransaction->nonce() == transaction.nonce()) {
                return PersistentMempoolWriteResult::rejected(
                    PersistentMempoolWriteStatus::INVALID_TRANSACTION,
                    "Another persistent transaction with the same sender nonce already exists."
                );
            }
        }

        if (std::filesystem::exists(path)) {
            if (readTextFile(path) == contents) {
                return PersistentMempoolWriteResult::alreadyStored(
                    transaction.id(),
                    path
                );
            }

            return PersistentMempoolWriteResult::rejected(
                PersistentMempoolWriteStatus::INVALID_TRANSACTION,
                "Different persistent transaction content exists for same id."
            );
        }

        writeTextFile(
            path,
            contents
        );

        // Only a durable replacement may displace a persisted entry. A
        // restart also handles both files if cleanup was interrupted.
        if (!evicted.empty()) {
            try {
                // Removing a sender's tail first keeps any interrupted
                // cleanup reloadable, without a missing predecessor.
                const auto& prior = admissionContext->mempool();
                std::sort(evicted.begin(), evicted.end(), [&](const auto& a, const auto& b) {
                    return prior.entry(a)->transaction().nonce() >
                           prior.entry(b)->transaction().nonce();
                });
                removeTransactions(directoryConfig, evicted);
            } catch (const std::exception& error) {
                utils::log(utils::LogLevel::WARN, "Mempool")
                    << "Stored transaction, deferred eviction cleanup: " << error.what();
            }
        }
        return PersistentMempoolWriteResult::stored(
            transaction.id(),
            path
        );
    } catch (const std::exception& error) {
        return PersistentMempoolWriteResult::rejected(
            PersistentMempoolWriteStatus::IO_ERROR,
            error.what()
        );
    }
}

PersistentMempoolLoadResult PersistentMempoolStore::loadIntoMempool(
    const NodeDataDirectoryConfig& directoryConfig,
    mempool::Mempool& mempool,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context
) {
    if (!directoryConfig.isValid()) {
        return PersistentMempoolLoadResult::rejected(
            PersistentMempoolLoadStatus::INVALID_CONFIG,
            "Node data directory config is invalid."
        );
    }

    if (!std::filesystem::exists(directoryConfig.mempoolDirectoryPath())) {
        return PersistentMempoolLoadResult::loaded(0, 0);
    }

    auto staged = mempool;
    std::size_t loadedCount = 0;
    std::size_t skippedCount = 0;

    try {
        const crypto::Ed25519SignatureProvider provider;
        const NodeDataDirectoryReadResult manifest =
            NodeDataDirectory::loadManifest(directoryConfig);
        if (!manifest.loaded()) {
            return PersistentMempoolLoadResult::rejected(
                PersistentMempoolLoadStatus::INVALID_CONFIG,
                "Persistent mempool cannot load the runtime manifest."
            );
        }

        for (const std::filesystem::path& path :
             canonicalMempoolFiles(directoryConfig.mempoolDirectoryPath())) {
            const std::string contents =
                readTextFile(path);

            try {
                core::Transaction transaction =
                    decodeTransactionFile(contents);

                const std::int64_t acceptedAt =
                    decodeAcceptedAt(contents);

                validatePersistentTransactionSignature(
                    transaction,
                    transaction.signatureBundle().signatures().front().publicKey(),
                    policy,
                    context,
                    provider,
                    manifest.manifest().chainId()
                );

                const auto admission =
                    staged.admitTransaction(
                        transaction,
                        policy,
                        context,
                        acceptedAt
                    );

                if (admission.success()) {
                    ++loadedCount;
                } else {
                    return PersistentMempoolLoadResult::rejected(
                        PersistentMempoolLoadStatus::IO_ERROR,
                        "Invalid persistent mempool file "
                        + path.string()
                        + ": "
                        + admission.reason()
                    );
                }
            } catch (const std::exception& error) {
                return PersistentMempoolLoadResult::rejected(
                    PersistentMempoolLoadStatus::IO_ERROR,
                    "Invalid persistent mempool file "
                    + path.string()
                    + ": "
                    + error.what()
                );
            }
        }
    } catch (const std::exception& error) {
        return PersistentMempoolLoadResult::rejected(
            PersistentMempoolLoadStatus::IO_ERROR,
            error.what()
        );
    }

    mempool = std::move(staged);
    return PersistentMempoolLoadResult::loaded(
        loadedCount,
        skippedCount
    );
}

PersistentMempoolLoadResult PersistentMempoolStore::loadIntoMempool(
    const NodeDataDirectoryConfig& directoryConfig,
    mempool::Mempool& mempool,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    const core::AccountStateView& accountStateView,
    std::int64_t minimumFeeRawUnits,
    const crypto::SignatureProvider& provider,
    const TransactionAdmissionContext* admissionContext
) {
    if (!directoryConfig.isValid() ||
        !accountStateView.isValid() ||
        minimumFeeRawUnits < 0) {
        return PersistentMempoolLoadResult::rejected(
            PersistentMempoolLoadStatus::INVALID_CONFIG,
            "Persistent mempool load config is invalid."
        );
    }

    auto staged = mempool;
    const auto* runtime = admissionContext ? admissionContext->runtime() : nullptr;
    const auto price = runtime ? runtime->nextBaseFeePerUnit() : staged.baseFeePerUnit();
    const auto feeBase = static_cast<std::uint64_t>(minimumFeeRawUnits);
    staged.reprice(feeBase, price);
    if (!std::filesystem::exists(directoryConfig.mempoolDirectoryPath())) {
        mempool = std::move(staged);
        return PersistentMempoolLoadResult::loaded(0, 0);
    }
    const auto preview = admissionContext
        ? std::optional{admissionContext->withMempool(staged)} : std::nullopt;
    std::vector<DecodedGossipTransaction> pending;
    std::vector<crypto::Hash256> displaced;

    try {
        const NodeDataDirectoryReadResult manifest =
            NodeDataDirectory::loadManifest(directoryConfig);
        if (!manifest.loaded()) {
            return PersistentMempoolLoadResult::rejected(
                PersistentMempoolLoadStatus::INVALID_CONFIG,
                "Persistent mempool cannot load the runtime manifest."
            );
        }
        for (const std::filesystem::path& path :
             canonicalMempoolFiles(directoryConfig.mempoolDirectoryPath())) {
            const std::string contents =
                readTextFile(path);

            try {
                core::Transaction transaction =
                    decodeTransactionFile(contents);

                const std::int64_t acceptedAt =
                    decodeAcceptedAt(contents);

                validatePersistentTransactionSignature(
                    transaction,
                    transaction.signatureBundle().signatures().front().publicKey(),
                    policy,
                    context,
                    provider,
                    manifest.manifest().chainId()
                );

                if (acceptedAt <= 0 || path != transactionFilePath(directoryConfig, transaction.id())) {
                    throw std::invalid_argument("Invalid transaction arrival or file name.");
                }
                pending.push_back({std::move(transaction), acceptedAt});
            } catch (const std::exception& error) {
                return PersistentMempoolLoadResult::rejected(
                    PersistentMempoolLoadStatus::IO_ERROR,
                    "Invalid persistent mempool file "
                    + path.string()
                    + ": "
                    + error.what()
                );
            }
        }
        // Hashed filenames have no nonce order. Replay each queue from
        // its head, including any interrupted replacement cleanup.
        std::sort(pending.begin(), pending.end(), [](const auto& left, const auto& right) {
            const auto& a = left.transaction;
            const auto& b = right.transaction;
            if (a.fromAddress() != b.fromAddress()) return a.fromAddress() < b.fromAddress();
            if (a.nonce() != b.nonce()) return a.nonce() < b.nonce();
            if (a.fee() != b.fee()) return a.fee() > b.fee();
            if (left.acceptedAt != right.acceptedAt) return left.acceptedAt < right.acceptedAt;
            return a.id() < b.id();
        });
        std::optional<std::pair<std::string, std::uint64_t>> previous;
        std::optional<std::string> staleSender;
        for (const auto& item : pending) {
            const auto& tx = item.transaction;
            const auto key = std::make_pair(tx.fromAddress(), tx.nonce());
            if (previous == key || staleSender == tx.fromAddress()) continue;
            previous = key;
            if (runtime && (!mempool::Mempool::coversPrice(tx, feeBase, price) ||
                            tx.nonce() <= accountStateView.accountOrDefault(tx.fromAddress()).nonce())) {
                if (tx.nonce() > accountStateView.accountOrDefault(tx.fromAddress()).nonce()) {
                    staleSender = tx.fromAddress();
                }
                continue;
            }
            if (!validateTransactionForReload(tx, accountStateView, staged, minimumFeeRawUnits,
                                              preview ? &*preview : nullptr)) {
                staleSender = tx.fromAddress();
                continue;
            }
            const auto admission = staged.admitTransaction(tx, policy, context, item.acceptedAt);
            if (!admission.success()) {
                if (runtime && (admission.status() == mempool::MempoolAdmissionStatus::CAPACITY_REACHED ||
                                admission.status() == mempool::MempoolAdmissionStatus::FEE_TOO_LOW)) {
                    staleSender = tx.fromAddress();
                    continue;
                }
                throw std::invalid_argument("Persistent transaction rejected: " + admission.reason());
            }
        }
        // For each sender, durably remove successors before their head.
        for (auto it = pending.rbegin(); it != pending.rend(); ++it) {
            if (!staged.contains(it->transaction.id())) displaced.push_back(it->transaction.id());
        }
    } catch (const std::exception& error) {
        return PersistentMempoolLoadResult::rejected(
            PersistentMempoolLoadStatus::IO_ERROR,
            error.what()
        );
    }

    if (runtime && !displaced.empty()) {
        try {
            removeTransactions(directoryConfig, displaced);
        } catch (const std::exception& error) {
            utils::log(utils::LogLevel::WARN, "Mempool")
                << "Deferred repriced queue cleanup: " << error.what();
        }
    }
    mempool = std::move(staged);
    return PersistentMempoolLoadResult::loaded(pending.size() - displaced.size(), displaced.size());
}

std::size_t PersistentMempoolStore::removeTransactions(
    const NodeDataDirectoryConfig& directoryConfig,
    const std::vector<crypto::Hash256>& transactionIds
) {
    if (!directoryConfig.isValid()) {
        throw std::invalid_argument(
            "Invalid node data directory for persistent mempool removal."
        );
    }

    std::size_t removed = 0;

    for (const crypto::Hash256& transactionId : transactionIds) {
        const std::filesystem::path path =
            transactionFilePath(
                directoryConfig,
                transactionId
            );

        const bool fileRemoved = storage::AtomicFile::removeDurable(path);
        if (fileRemoved) {
            ++removed;
        }
    }

    return removed;
}

void PersistentMempoolStore::removeSpentNonces(
    const NodeDataDirectoryConfig& directoryConfig,
    const std::map<std::string, std::uint64_t>& spent
) {
    const auto directory = directoryConfig.mempoolDirectoryPath();
    if (spent.empty() || !std::filesystem::exists(directory)) return;
    // A peer can finalize a different transaction for the same nonce.
    // Keep later nonces and every unrelated sender, including during recovery.
    for (const auto& path : canonicalMempoolFiles(directory)) {
        const auto tx = decodeTransactionFile(readTextFile(path));
        const auto found = spent.find(tx.fromAddress());
        if (found != spent.end() && tx.nonce() <= found->second &&
            path == transactionFilePath(directoryConfig, tx.id())) {
            storage::AtomicFile::removeDurable(path);
        }
    }
#ifndef _WIN32
    // A previous cleanup can stop after unlink and before directory fsync.
    // Repeat the barrier even when recovery finds no more spent entries.
    storage::AtomicFile::syncParent(directory / ".");
#endif
}

std::filesystem::path PersistentMempoolStore::transactionFilePath(
    const NodeDataDirectoryConfig& directoryConfig,
    const crypto::Hash256& transactionId
) {
    // File names are an external textual interface: the canonical hex ID.
    return directoryConfig.mempoolDirectoryPath()
        / ("tx_" + transactionId.toHex() + ".nodo");
}

std::string PersistentMempoolStore::transactionFileContents(
    const core::Transaction& transaction,
    const crypto::PublicKey& publicKey,
    std::int64_t acceptedAt
) {
    if (!transaction.hasSignatureBundle() ||
        transaction.signatureBundle().signatures().empty()) {
        throw std::invalid_argument("Persistent mempool requires a signed transaction.");
    }

    if (!publicKey.isValid() ||
        !(transaction.signatureBundle().signatures().front().publicKey() ==
          publicKey)) {
        throw std::invalid_argument(
            "Persistent mempool public key does not match the transaction signature."
        );
    }

    return serialization::KeyValueFileCodec::serialize(
        MEMPOOL_TRANSACTION_SCHEMA_ID,
        {
            {"transactionId", transaction.id().toHex()},
            {"acceptedAt", std::to_string(acceptedAt)},
            {"transaction",
             serialization::KeyValueFileCodec::bytesText(transaction.encode())}
        }
    );
}

core::Transaction PersistentMempoolStore::decodeTransactionFile(
    const std::string& contents
) {
    const serialization::KeyValueFileDocument fields =
        parseTransactionDocument(contents);

    core::Transaction transaction = core::Transaction::decode(
        fields.requireBytes("transaction")
    );

    if (!transaction.hasSignatureBundle() ||
        transaction.signatureBundle().signatures().empty()) {
        throw std::invalid_argument("Persistent mempool transaction is unsigned.");
    }

    if (fields.requireHash("transactionId") != transaction.id()) {
        throw std::invalid_argument("Persistent transaction id does not match transaction payload.");
    }

    const std::int64_t acceptedAt =
        std::stoll(fields.requireField("acceptedAt"));

    if (transactionFileContents(
            transaction,
            transaction.signatureBundle().signatures().front().publicKey(),
            acceptedAt
        ) != contents) {
        throw std::invalid_argument("Persistent mempool file is not canonical.");
    }

    return transaction;
}

std::int64_t PersistentMempoolStore::decodeAcceptedAt(
    const std::string& contents
) {
    const serialization::KeyValueFileDocument fields =
        parseTransactionDocument(contents);

    return std::stoll(
        fields.requireField("acceptedAt")
    );
}

std::string PersistentMempoolStore::encodeForGossip(
    const core::Transaction& transaction,
    std::int64_t acceptedAt
) {
    if (!transaction.hasSignatureBundle() ||
        transaction.signatureBundle().signatures().empty() || acceptedAt <= 0) {
        return {};
    }
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::MEMPOOL_TRANSACTION);
    writer.writeString(transaction.encode());
    writer.writeInt64(acceptedAt);
    return writer.byteString();
}

std::optional<PersistentMempoolStore::DecodedGossipTransaction>
PersistentMempoolStore::decodeGossip(
    const std::string& payload,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    const std::string& expectedChainId
) {
    try {
        serialization::CanonicalReader reader = serialization::openObject(
            serialization::ObjectKind::MEMPOOL_TRANSACTION, payload);
        const core::Transaction transaction =
            core::Transaction::decode(reader.readString());
        const std::int64_t acceptedAt = reader.readInt64();
        reader.requireFullyConsumed();
        if (acceptedAt <= 0) {
            return std::nullopt;
        }

        if (!transaction.hasSignatureBundle() ||
            transaction.signatureBundle().signatures().empty()) {
            return std::nullopt;
        }

        const crypto::PublicKey& publicKey =
            transaction.signatureBundle().signatures().front().publicKey();

        const crypto::Ed25519SignatureProvider ed25519Provider;

        validatePersistentTransactionSignature(
            transaction, publicKey, policy, context, ed25519Provider,
            expectedChainId
        );

        return DecodedGossipTransaction{transaction, acceptedAt};
    } catch (...) {
        return std::nullopt;
    }
}

std::vector<PersistentMempoolStore::PendingLocalTransaction>
PersistentMempoolStore::collectTransactionsPendingGossip(
    const NodeDataDirectoryConfig& directoryConfig,
    const mempool::Mempool& mempool
) {
    std::vector<PendingLocalTransaction> pending;

    if (!directoryConfig.isValid() ||
        !std::filesystem::exists(directoryConfig.mempoolDirectoryPath())) {
        return pending;
    }

    for (const std::filesystem::path& path :
         canonicalMempoolFiles(directoryConfig.mempoolDirectoryPath())) {
        try {
            const std::string contents = readTextFile(path);
            core::Transaction transaction = decodeTransactionFile(contents);

            if (mempool.contains(transaction.id())) {
                continue;
            }

            std::string gossipPayload =
                encodeForGossip(transaction, decodeAcceptedAt(contents));
            pending.push_back(PendingLocalTransaction{
                std::move(transaction), std::move(gossipPayload)});
        } catch (const std::exception&) {
            continue;
        }
    }

    return pending;
}

void PersistentMempoolStore::writeTextFile(
    const std::filesystem::path& path,
    const std::string& contents
) {
    storage::AtomicFile::writeTextFile(
        path,
        contents
    );
}

std::string PersistentMempoolStore::readTextFile(
    const std::filesystem::path& path
) {
    return storage::AtomicFile::readTextFile(path);
}

} // namespace nodo::node
