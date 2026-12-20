#include "node/TransactionAdmissionValidator.hpp"

#include "utils/Amount.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/NodeRuntime.hpp"

#include <limits>
#include <sstream>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

bool samePublicKey(
    const crypto::PublicKey& left,
    const crypto::PublicKey& right
) {
    return left.algorithm() == right.algorithm() &&
           left.keyMaterial() == right.keyMaterial();
}

bool allSignaturesUseSigningKey(
    const core::Transaction& transaction,
    const crypto::StoredKeyMetadata& signingKey
) {
    if (!transaction.hasSignatureBundle()) {
        return false;
    }

    for (const crypto::Signature& signature : transaction.signatureBundle().signatures()) {
        if (!samePublicKey(
                signature.publicKey(),
                signingKey.publicKey()
            )) {
            return false;
        }
    }

    return true;
}

TransactionAdmissionResult rejectIfSenderCannotPay(
    const core::Transaction& transaction,
    const core::AccountState& sender
) {
    try {
        const utils::Amount required =
            core::TransactionTypePolicyRegistry::maximumDebit(transaction);

        if (sender.balance() < required) {
            return TransactionAdmissionResult::rejected(
                TransactionAdmissionStatus::INSUFFICIENT_BALANCE,
                "Transaction sender balance is insufficient for its maximum debit."
            );
        }
    } catch (const std::exception& error) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            std::string("Transaction maximum debit is invalid: ") + error.what()
        );
    }

    return TransactionAdmissionResult::acceptedResult();
}

utils::Amount transactionDebit(
    const core::Transaction& transaction
) {
    return core::TransactionTypePolicyRegistry::maximumDebit(transaction);
}

TransactionAdmissionResult validateTransactionAgainstRuntimeState(
    const core::Transaction& transaction,
    const core::AccountStateView& accountStateView,
    const mempool::Mempool& mempool
) {
    if (!accountStateView.isConsistent()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            "Current account state is invalid."
        );
    }

    if (mempool.contains(transaction.id())) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::DUPLICATE_TRANSACTION,
            "Transaction already exists in mempool."
        );
    }

    if (!accountStateView.hasAccount(transaction.fromAddress())) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            "Transaction sender account does not exist in current state."
        );
    }

    const core::AccountState sender =
        accountStateView.accountOrDefault(transaction.fromAddress());

    if (sender.nonce() == std::numeric_limits<std::uint64_t>::max()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::OLD_NONCE,
            "Current sender nonce cannot advance without overflow."
        );
    }

    if (transaction.nonce() <= sender.nonce()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::OLD_NONCE,
            "Transaction nonce is older than current account state."
        );
    }

    utils::Amount reservedByPendingSenderTransactions =
        utils::Amount::fromRawUnits(0);

    for (const auto* entry : mempool.pendingForSender(transaction.fromAddress())) {
        const auto& pending = entry->transaction();
        if (pending.nonce() == transaction.nonce()) {
            if (!mempool.replaceByHigherFee()) {
                return TransactionAdmissionResult::rejected(
                    TransactionAdmissionStatus::CONFLICTING_NONCE,
                    "A transaction with the same sender nonce is already pending."
                );
            }

            if (!mempool::Mempool::meetsReplacementFee(pending.fee(), transaction.fee())) {
                return TransactionAdmissionResult::rejected(
                    TransactionAdmissionStatus::CONFLICTING_NONCE,
                    "Replacement transaction does not satisfy the mempool fee bump."
                );
            }

            continue;
        }

        if (pending.nonce() <= sender.nonce()) {
            return TransactionAdmissionResult::rejected(
                TransactionAdmissionStatus::OLD_NONCE,
                "A pending sender transaction has already-expired nonce."
            );
        }

        try {
            reservedByPendingSenderTransactions =
                reservedByPendingSenderTransactions +
                transactionDebit(pending);
        } catch (const std::exception& error) {
            return TransactionAdmissionResult::rejected(
                TransactionAdmissionStatus::INVALID_TRANSACTION,
                std::string("Pending sender debit is invalid: ") + error.what()
            );
        }
    }

    const TransactionAdmissionResult balance =
        rejectIfSenderCannotPay(
            transaction,
            sender
        );

    if (!balance.accepted()) {
        return balance;
    }

    try {
        const utils::Amount totalReserved =
            reservedByPendingSenderTransactions +
            transactionDebit(transaction);

        if (sender.balance() < totalReserved) {
            return TransactionAdmissionResult::rejected(
                TransactionAdmissionStatus::INSUFFICIENT_BALANCE,
                "Sender balance cannot cover all queued pending transactions."
            );
        }
    } catch (const std::exception& error) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            std::string("Queued sender debit is invalid: ") + error.what()
        );
    }

    return TransactionAdmissionResult::acceptedResult();
}

TransactionAdmissionResult checkPrice(
    const core::Transaction& transaction,
    const config::NetworkParameters& network,
    std::optional<std::uint64_t> minimum,
    const TransactionAdmissionContext* admission
) {
    const auto* runtime = admission ? admission->runtime() : nullptr;
    const auto feeBase = runtime ? runtime->effectiveMinimumFeeRawUnits()
                                 : minimum.value_or(network.minimumFeeRawUnits());
    // A detached check can only establish the genesis floor. Runtime
    // submissions always use the authenticated parent and selected child row.
    const auto price = runtime ? runtime->nextBaseFeePerUnit() : (network.metered() ? 1U : 0U);
    if (feeBase > utils::Amount::MAX_RAW_UNITS || (network.metered() && !price)) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_NETWORK, "Invalid network resource price.");
    }
    if (!mempool::Mempool::coversPrice(transaction, feeBase, price)) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::BELOW_MINIMUM_FEE,
            "Transaction fee cannot cover its resource units at the next block price.");
    }
    return TransactionAdmissionResult::acceptedResult();
}

TransactionAdmissionResult checkQueue(
    const core::Transaction& transaction, const core::AccountStateView& accounts,
    const mempool::Mempool& mempool, const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context
) {
    const auto state = validateTransactionAgainstRuntimeState(transaction, accounts, mempool);
    if (!state.accepted()) return state;
    // CLI persistence must enforce the same quotas, replacement rate, and
    // eviction eligibility as daemon and RPC submissions.
    auto preview = mempool;
    const auto result = preview.admitTransaction(transaction, policy, context,
                                                transaction.timestamp());
    if (!result.success()) {
        return TransactionAdmissionResult::rejected(
            result.status() == mempool::MempoolAdmissionStatus::CONFLICTING_NONCE
                ? TransactionAdmissionStatus::CONFLICTING_NONCE
                : TransactionAdmissionStatus::INVALID_TRANSACTION, result.reason());
    }
    return state;
}

} // namespace

std::string transactionAdmissionStatusToString(
    TransactionAdmissionStatus status
) {
    switch (status) {
        case TransactionAdmissionStatus::ACCEPTED:
            return "ACCEPTED";
        case TransactionAdmissionStatus::INVALID_NETWORK:
            return "INVALID_NETWORK";
        case TransactionAdmissionStatus::INVALID_KEY:
            return "INVALID_KEY";
        case TransactionAdmissionStatus::INVALID_TRANSACTION:
            return "INVALID_TRANSACTION";
        case TransactionAdmissionStatus::BELOW_MINIMUM_FEE:
            return "BELOW_MINIMUM_FEE";
        case TransactionAdmissionStatus::INSUFFICIENT_BALANCE:
            return "INSUFFICIENT_BALANCE";
        case TransactionAdmissionStatus::DUPLICATE_TRANSACTION:
            return "DUPLICATE_TRANSACTION";
        case TransactionAdmissionStatus::CONFLICTING_NONCE:
            return "CONFLICTING_NONCE";
        case TransactionAdmissionStatus::OLD_NONCE:
            return "OLD_NONCE";
        case TransactionAdmissionStatus::FUTURE_NONCE:
            return "FUTURE_NONCE";
        case TransactionAdmissionStatus::INVALID_SIGNATURE:
            return "INVALID_SIGNATURE";
        case TransactionAdmissionStatus::DOMAIN_REJECTED:
            return "DOMAIN_REJECTED";
        default:
            return "INVALID_TRANSACTION";
    }
}

TransactionAdmissionResult::TransactionAdmissionResult()
    : m_status(TransactionAdmissionStatus::INVALID_TRANSACTION),
      m_reason("Uninitialized transaction admission result.") {}

TransactionAdmissionResult TransactionAdmissionResult::acceptedResult() {
    TransactionAdmissionResult result;
    result.m_status = TransactionAdmissionStatus::ACCEPTED;
    result.m_reason = "";
    return result;
}

TransactionAdmissionResult TransactionAdmissionResult::rejected(
    TransactionAdmissionStatus status,
    std::string reason
) {
    TransactionAdmissionResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

TransactionAdmissionStatus TransactionAdmissionResult::status() const {
    return m_status;
}

const std::string& TransactionAdmissionResult::reason() const {
    return m_reason;
}

bool TransactionAdmissionResult::accepted() const {
    return m_status == TransactionAdmissionStatus::ACCEPTED;
}

std::string TransactionAdmissionResult::serialize() const {
    std::ostringstream oss;

    oss << "TransactionAdmissionResult{"
        << "status=" << transactionAdmissionStatusToString(m_status)
        << ";reason=" << m_reason
        << "}";

    return oss.str();
}

TransactionAdmissionResult TransactionAdmissionValidator::validateRuntimeState(
    const core::Transaction& transaction,
    const core::AccountStateView& accountStateView,
    const mempool::Mempool& mempool
) {
    return validateTransactionAgainstRuntimeState(
        transaction, accountStateView, mempool
    );
}

TransactionAdmissionResult TransactionAdmissionValidator::validateLocalSubmission(
    const core::Transaction& transaction,
    const crypto::StoredKeyMetadata& signingKey,
    const config::NetworkParameters& networkParameters,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    const crypto::SignatureProvider& provider,
    std::optional<std::uint64_t> effectiveMinimumFeeRawUnits,
    const TransactionAdmissionContext* admissionContext
) {
    if (!networkParameters.isValid()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_NETWORK,
            "Network parameters are invalid."
        );
    }

    if (!signingKey.isValid() ||
        !signingKey.isLocalnetOnly() ||
        signingKey.keyType() != crypto::KeyStoreKeyType::USER) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_KEY,
            "Signing key metadata is invalid, not localnet-only, or not a user key."
        );
    }

    if (provider.algorithm() != signingKey.algorithm()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_KEY,
            "Signature provider does not match signing key algorithm."
        );
    }

    if (transaction.fromAddress() != signingKey.address()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_KEY,
            "Transaction sender does not match signing key address."
        );
    }

    if (!transaction.isStructurallyValid(
            policy,
            context
        )) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            "Transaction structure is invalid."
        );
    }

    std::string policyReason;
    if (!TransactionAdmissionPolicy::validateTypeAndPayload(transaction, policyReason)) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            policyReason
        );
    }

    if (!allSignaturesUseSigningKey(
            transaction,
            signingKey
        )) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_SIGNATURE,
            "Transaction signature does not use the expected local signing key."
        );
    }

    const auto priced = checkPrice(transaction, networkParameters,
                                   effectiveMinimumFeeRawUnits, admissionContext);
    if (!priced.accepted()) return priced;

    if (!transaction.verifyAuthorization(
            networkParameters.chainId(), policy, context, provider
        )) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_SIGNATURE,
            "Transaction chain binding, sender binding, or signature verification failed."
        );
    }

    if (admissionContext != nullptr &&
        !TransactionAdmissionPolicy::validateDomain(
            transaction, *admissionContext, policyReason)) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::DOMAIN_REJECTED, policyReason
        );
    }

    return TransactionAdmissionResult::acceptedResult();
}

TransactionAdmissionResult TransactionAdmissionValidator::validateRuntimeSubmission(
    const core::Transaction& transaction,
    const crypto::StoredKeyMetadata& signingKey,
    const config::NetworkParameters& networkParameters,
    const core::AccountStateView& accountStateView,
    const mempool::Mempool& mempool,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    const crypto::SignatureProvider& provider,
    std::optional<std::uint64_t> effectiveMinimumFeeRawUnits,
    const TransactionAdmissionContext* admissionContext
) {
    const TransactionAdmissionResult local =
        validateLocalSubmission(
            transaction,
            signingKey,
            networkParameters,
            policy,
            context,
            provider,
            effectiveMinimumFeeRawUnits,
            admissionContext
        );

    if (!local.accepted()) {
        return local;
    }

    return checkQueue(transaction, accountStateView, mempool, policy, context);
}

TransactionAdmissionResult TransactionAdmissionValidator::validateNetworkSubmission(
    const core::Transaction& transaction,
    const config::NetworkParameters& networkParameters,
    const core::AccountStateView& accountStateView,
    const mempool::Mempool& mempool,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    const crypto::SignatureProvider& provider,
    std::optional<std::uint64_t> effectiveMinimumFeeRawUnits,
    const TransactionAdmissionContext* admissionContext
) {
    if (!networkParameters.isValid()) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_NETWORK,
            "Network parameters are invalid."
        );
    }

    if (!transaction.isStructurallyValid(
            policy,
            context
        )) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            "Transaction structure is invalid."
        );
    }

    std::string policyReason;
    if (!TransactionAdmissionPolicy::validateTypeAndPayload(transaction, policyReason)) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_TRANSACTION,
            policyReason
        );
    }

    const auto priced = checkPrice(transaction, networkParameters,
                                   effectiveMinimumFeeRawUnits, admissionContext);
    if (!priced.accepted()) return priced;

    if (!transaction.verifyAuthorization(
            networkParameters.chainId(), policy, context, provider
        )) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::INVALID_SIGNATURE,
            "Transaction chain binding, sender binding, or signature verification failed."
        );
    }

    if (admissionContext != nullptr &&
        !TransactionAdmissionPolicy::validateDomain(
            transaction, *admissionContext, policyReason)) {
        return TransactionAdmissionResult::rejected(
            TransactionAdmissionStatus::DOMAIN_REJECTED, policyReason
        );
    }

    return checkQueue(transaction, accountStateView, mempool, policy, context);
}

} // namespace nodo::node
