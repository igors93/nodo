#include "core/StateTransitionPreview.hpp"

#include "core/BlockCapacity.hpp"
#include "core/DomainPageError.hpp"
#include "core/LedgerRecordDomainValidator.hpp"
#include "core/MerkleTree.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "crypto/Hash256.hpp"

#include <exception>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace nodo::core {

std::string stateTransitionPreviewStatusToString(
    StateTransitionPreviewStatus status
) {
    switch (status) {
        case StateTransitionPreviewStatus::VALID:
            return "VALID";
        case StateTransitionPreviewStatus::INVALID_BLOCK:
            return "INVALID_BLOCK";
        case StateTransitionPreviewStatus::CAPACITY_EXCEEDED:
            return "CAPACITY_EXCEEDED";
        case StateTransitionPreviewStatus::INVALID_CONTEXT:
            return "INVALID_CONTEXT";
        case StateTransitionPreviewStatus::INVALID_LEDGER_RECORD:
            return "INVALID_LEDGER_RECORD";
        case StateTransitionPreviewStatus::INVALID_TRANSACTION:
            return "INVALID_TRANSACTION";
        case StateTransitionPreviewStatus::UNSUPPORTED_TRANSITION:
            return "UNSUPPORTED_TRANSITION";
        case StateTransitionPreviewStatus::DUPLICATE_TRANSACTION:
            return "DUPLICATE_TRANSACTION";
        case StateTransitionPreviewStatus::INSUFFICIENT_BALANCE:
            return "INSUFFICIENT_BALANCE";
        case StateTransitionPreviewStatus::INVALID_NONCE:
            return "INVALID_NONCE";
        default:
            return "INVALID_TRANSACTION";
    }
}

StateTransitionPreviewResult::StateTransitionPreviewResult()
    : m_status(StateTransitionPreviewStatus::INVALID_BLOCK),
      m_reason("Uninitialized state transition preview result."),
      m_processedTransactionCount(0),
      m_totalFee(),
      m_touchedAccounts(),
      m_touchedDomains(),
      m_transactionIds(),
      m_accountState(),
      m_stateRoot(),
      m_receipts(),
      m_receiptsRoot() {}

StateTransitionPreviewResult StateTransitionPreviewResult::valid(
    std::size_t processedTransactionCount,
    utils::Amount totalFee,
    std::vector<std::string> touchedAccounts,
    std::vector<std::string> touchedDomains,
    std::vector<crypto::Hash256> transactionIds,
    AccountStateView accountState,
    crypto::Hash256 stateRoot,
    std::vector<TransactionReceipt> receipts,
    crypto::Hash256 receiptsRoot,
    BlockResources resources
) {
    StateTransitionPreviewResult result;
    result.m_status = StateTransitionPreviewStatus::VALID;
    result.m_reason = "";
    result.m_processedTransactionCount = processedTransactionCount;
    result.m_totalFee = totalFee;
    result.m_touchedAccounts = std::move(touchedAccounts);
    result.m_touchedDomains = std::move(touchedDomains);
    result.m_transactionIds = std::move(transactionIds);
    result.m_accountState = std::move(accountState);
    result.m_stateRoot = stateRoot;
    result.m_receipts = std::move(receipts);
    result.m_receiptsRoot = receiptsRoot;
    result.m_resources = resources;
    return result;
}

StateTransitionPreviewResult StateTransitionPreviewResult::rejected(
    StateTransitionPreviewStatus status,
    std::string reason,
    std::size_t processedTransactionCount
) {
    StateTransitionPreviewResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    result.m_processedTransactionCount = processedTransactionCount;
    return result;
}

StateTransitionPreviewStatus StateTransitionPreviewResult::status() const {
    return m_status;
}

const std::string& StateTransitionPreviewResult::reason() const {
    return m_reason;
}

bool StateTransitionPreviewResult::accepted() const {
    return m_status == StateTransitionPreviewStatus::VALID;
}

std::size_t StateTransitionPreviewResult::processedTransactionCount() const {
    return m_processedTransactionCount;
}

utils::Amount StateTransitionPreviewResult::totalFee() const {
    return m_totalFee;
}

const std::vector<std::string>& StateTransitionPreviewResult::touchedAccounts() const {
    return m_touchedAccounts;
}

const std::vector<std::string>& StateTransitionPreviewResult::touchedDomains() const {
    return m_touchedDomains;
}

const std::vector<crypto::Hash256>& StateTransitionPreviewResult::transactionIds() const {
    return m_transactionIds;
}

const AccountStateView& StateTransitionPreviewResult::accountState() const {
    return m_accountState;
}

std::vector<AccountState> StateTransitionPreviewResult::resultingAccounts() const {
    return m_accountState.accounts();
}

const crypto::Hash256& StateTransitionPreviewResult::stateRoot() const {
    return m_stateRoot;
}

const std::vector<TransactionReceipt>& StateTransitionPreviewResult::receipts() const {
    return m_receipts;
}

const crypto::Hash256& StateTransitionPreviewResult::receiptsRoot() const {
    return m_receiptsRoot;
}

std::string StateTransitionPreviewResult::serialize() const {
    std::ostringstream oss;

    oss << "StateTransitionPreviewResult{"
        << "status=" << stateTransitionPreviewStatusToString(m_status)
        << ";reason=" << m_reason
        << ";processedTransactionCount=" << m_processedTransactionCount
        << ";totalFeeRaw=" << m_totalFee.rawUnits()
        << ";touchedAccountCount=" << m_touchedAccounts.size()
        << ";touchedDomainCount=" << m_touchedDomains.size()
        << ";transactionCount=" << m_transactionIds.size()
        << ";resultingAccountCount=" << m_accountState.accountCount()
        << ";stateRoot=" << m_stateRoot.toHex()
        << ";receiptCount=" << m_receipts.size()
        << ";receiptsRoot=" << m_receiptsRoot.toHex()
        << "}";

    return oss.str();
}

StateTransitionPreviewResult StateTransitionPreview::previewBlock(
    const Block& block,
    std::int64_t minimumFeeRawUnits
) {
    return previewBlock(
        block,
        StateTransitionPreviewContext::structuralOnly(
            minimumFeeRawUnits
        )
    );
}

StateTransitionPreviewResult StateTransitionPreview::previewBlock(
    const Block& block,
    const StateTransitionPreviewContext& context
) {
    if (!context.isValid()) {
        return StateTransitionPreviewResult::rejected(
            StateTransitionPreviewStatus::INVALID_CONTEXT,
            "State transition preview context is invalid.",
            0
        );
    }

    if (!block.isValid(false)) {
        return StateTransitionPreviewResult::rejected(
            StateTransitionPreviewStatus::INVALID_BLOCK,
            "Block is structurally invalid.",
            0
        );
    }

    std::set<crypto::Hash256> sourceIds;
    std::set<crypto::Hash256> transactionIds;
    std::set<std::string> touchedAccountSet;
    std::set<std::string> touchedDomainSet;
    std::vector<crypto::Hash256> orderedTransactionIds;
    std::vector<Transaction> orderedTransactions;
    std::vector<LedgerRecord> orderedProtocolRecords;
    std::vector<TransactionReceipt> receipts;
    AccountStateView workingAccountState =
        context.accountStateView();
    std::unique_ptr<TransactionDomainExecutor> domainExecutor =
        context.createDomainExecutor();
    if (context.requireDomainExecutor() && !domainExecutor) {
        return StateTransitionPreviewResult::rejected(
            StateTransitionPreviewStatus::INVALID_CONTEXT,
            "State transition context requires a protocol-domain executor, but none was created.",
            0
        );
    }
    BlockCapacity capacity;
    const bool meter = context.requireDomainExecutor();
    const bool priced = context.baseFeePerUnit() != 0;
    if (domainExecutor || meter || priced) {
        const auto &expected = context.deterministicStateDomains().entries();
        if (!meter || !domainExecutor || domainExecutor->isHistoricalReplay() == priced ||
            domainExecutor->hasMonetaryLedger() != priced ||
            expected.contains("coin_lots") != priced) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::INVALID_CONTEXT, "Wrong monetary execution profile.", 0);
        }
        if (priced) {
            const auto actual = domainExecutor->domains();
            const auto found = actual.entries().find("coin_lots");
            if (found == actual.entries().end() ||
                found->second.leafHash != expected.at("coin_lots").leafHash) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_CONTEXT, "Wrong parent lot commitment.", 0);
            }
        }
    }
    const bool draft = !block.stateRoot() && !block.receiptsRoot();
    BlockResources measured;
    if (priced) {
        measured.baseFeePerUnit = context.baseFeePerUnit();
        measured.feeBase = static_cast<std::uint64_t>(context.minimumFeeRawUnits());
    }
    if (meter && ((!draft && (block.baseFeePerUnit() != measured.baseFeePerUnit ||
                             block.resources().feeBase != measured.feeBase)) ||
                  (draft && block.metered()))) {
        return StateTransitionPreviewResult::rejected(
            StateTransitionPreviewStatus::INVALID_BLOCK, "Block capacity check failed: incorrect parent-derived price or fixed fee.", 0);
    }
    if (meter) {
        const auto error = BlockCapacity::checkBody(block, domainExecutor->maxTransactionsPerBlock());
        if (!error.empty()) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::CAPACITY_EXCEEDED, error, 0);
        }
    }
    utils::Amount totalFee;
    std::size_t processedTransactionCount = 0;
    bool settlementStarted = false;
    std::optional<crypto::Hash256> previousEvidenceId;

    for (const LedgerRecord& record : block.records()) {
        if (!sourceIds.insert(record.sourceId()).second) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::DUPLICATE_TRANSACTION,
                "Block contains duplicate ledger record source ids.",
                processedTransactionCount
            );
        }

        if (record.type() != LedgerRecordType::TRANSACTION) {
            const LedgerRecordDomainValidator::Result domainResult =
                LedgerRecordDomainValidator::validate(record);
            if (!domainResult.valid) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_LEDGER_RECORD,
                    "Non-transaction ledger record failed domain validation: " + domainResult.reason,
                    processedTransactionCount
                );
            }
            if (meter && (record.type() == LedgerRecordType::VALIDATION_WORK ||
                          record.type() == LedgerRecordType::VALIDATOR_SCORE ||
                          record.type() == LedgerRecordType::PROTECTION_EPOCH ||
                          record.type() == LedgerRecordType::GENESIS_REWARD)) {
                // Only the protocol executor can verify and apply the complete
                // epoch bundle. Its position is after all users and evidence.
                settlementStarted = true;
                orderedProtocolRecords.push_back(record);
                continue;
            }
            if (record.type() != LedgerRecordType::SLASHING_EVIDENCE) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::UNSUPPORTED_TRANSITION,
                    "Non-genesis block contains a record without an implemented deterministic state transition.",
                    processedTransactionCount
                );
            }
            if (settlementStarted || record.timestamp() != block.timestamp() ||
                (previousEvidenceId.has_value() &&
                 record.sourceId() <= *previousEvidenceId)) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_LEDGER_RECORD,
                    "Slashing evidence records must use the block timestamp and canonical id order.",
                    processedTransactionCount
                );
            }
            previousEvidenceId = record.sourceId();
            orderedProtocolRecords.push_back(record);
            touchedDomainSet.insert("slashing");
            touchedDomainSet.insert("validators");
            touchedDomainSet.insert("staking");
            continue;
        }

        if (!orderedProtocolRecords.empty()) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::INVALID_LEDGER_RECORD,
                "Transactions cannot appear after protocol records.",
                processedTransactionCount
            );
        }

        try {
            const Transaction transaction =
                Transaction::decode(
                    record.payload()
                );

            if (record.sourceTransactionId() != transaction.id()) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_TRANSACTION,
                    "Transaction ledger source id does not match transaction id.",
                    processedTransactionCount
                );
            }

            if (context.protocolAuthorizationEnabled()) {
                const crypto::ProtocolCryptoContext& cryptoContext =
                    context.cryptoContext();
                if (!transaction.verifyAuthorization(
                        context.expectedChainId(),
                        cryptoContext.policy(),
                        crypto::SecurityContext::USER_TRANSACTION,
                        cryptoContext.userSignatureProvider()
                    )) {
                    return StateTransitionPreviewResult::rejected(
                        StateTransitionPreviewStatus::INVALID_TRANSACTION,
                        "Transaction chain binding, sender binding, or signature verification failed.",
                        processedTransactionCount
                    );
                }
            }

            std::string shapeReason;
            if (transaction.nonce() == 0 ||
                !TransactionTypePolicyRegistry::validateShape(transaction, shapeReason)) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_TRANSACTION,
                    "Block contains an invalid transaction ledger payload: " + shapeReason,
                    processedTransactionCount
                );
            }

            if (transaction.fee().signedRawUnits() < context.minimumFeeRawUnits()) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_TRANSACTION,
                    "Block contains a transaction below the network minimum fee.",
                    processedTransactionCount
                );
            }

            if (!transactionIds.insert(transaction.id()).second) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::DUPLICATE_TRANSACTION,
                    "Block contains duplicate transaction ids.",
                    processedTransactionCount
                );
            }

            const auto nextFee = totalFee.tryAdd(transaction.fee());
            if (!nextFee) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_TRANSACTION,
                    "Block fee sum exceeds the monetary limit.", processedTransactionCount);
            }
            const TransactionExecutionContext executionContext(
                workingAccountState, block.index(), block.timestamp(),
                context.enforceAccountState(), context.allowMissingAccounts(),
                context.requireDomainExecutor(), context.feeRecipientAddress(),
                domainExecutor.get()
            );
            const TransactionExecutionResult execution =
                TransactionExecutionRouter::execute(transaction, executionContext);
            if (!execution.success()) {
                StateTransitionPreviewStatus status = StateTransitionPreviewStatus::INVALID_TRANSACTION;
                if (execution.status() == TransactionExecutionStatus::INVALID_NONCE) {
                    status = StateTransitionPreviewStatus::INVALID_NONCE;
                } else if (execution.status() == TransactionExecutionStatus::INSUFFICIENT_BALANCE) {
                    status = StateTransitionPreviewStatus::INSUFFICIENT_BALANCE;
                }
                return StateTransitionPreviewResult::rejected(
                    status, execution.code() + ": " + execution.reason(), processedTransactionCount
                );
            }

            if (meter && !capacity.charge(transaction, execution, priced)) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::CAPACITY_EXCEEDED,
                    "Block capacity exceeded by transaction execution or receipt.",
                    processedTransactionCount);
            }
            if (priced && (!meter || !BlockCapacity::feeCovered(
                    transaction, capacity.lastUnits(), measured.baseFeePerUnit, measured.feeBase))) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_TRANSACTION,
                    "Insufficient fee for executed resource units.", processedTransactionCount);
            }
            workingAccountState = execution.accounts();
            for (const auto& address : execution.touchedAccounts()) {
                touchedAccountSet.insert(address);
            }
            for (const auto& domain : execution.touchedDomains()) {
                touchedDomainSet.insert(domain);
            }
            if (context.enforceAccountState()) {
                receipts.push_back(priced ? execution.receipt().metered(capacity.lastUnits())
                                          : execution.receipt());
            }

            totalFee = *nextFee;
            orderedTransactionIds.push_back(transaction.id());
            orderedTransactions.push_back(transaction);
            ++processedTransactionCount;
        } catch (const DomainPageError&) {
            throw;
        } catch (const std::exception& error) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::INVALID_TRANSACTION,
                error.what(),
                processedTransactionCount
            );
        }
    }

    std::vector<std::string> receiptPayloads;
    receiptPayloads.reserve(receipts.size());
    for (const TransactionReceipt& receipt : receipts) {
        if (!receipt.isValid()) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::INVALID_TRANSACTION,
                "State transition generated an invalid transaction receipt.",
                processedTransactionCount
            );
        }
        receiptPayloads.push_back(receipt.encode());
    }

    DeterministicStateTransitionResult protocolTransition;
    try {
        if (domainExecutor) {
            const TransactionDomainExecutionResult finalized = domainExecutor->finalizeBlock(
                workingAccountState, totalFee, orderedProtocolRecords,
                block.index(), block.timestamp()
            );
            protocolTransition = finalized.applied()
                ? DeterministicStateTransitionResult::accepted(finalized.accounts(), finalized.domains())
                : DeterministicStateTransitionResult::rejected(finalized.code() + ": " + finalized.reason());
        } else {
            protocolTransition = context.transitionProtocolState(
                workingAccountState, totalFee, orderedTransactions,
                orderedProtocolRecords, block.timestamp()
            );
        }
    } catch (const DomainPageError&) {
        throw;
    } catch (const std::exception& error) {
        return StateTransitionPreviewResult::rejected(
            StateTransitionPreviewStatus::INVALID_CONTEXT,
            std::string("Protocol state transition failed: ") + error.what(),
            processedTransactionCount
        );
    }

    if (!protocolTransition.valid()) {
        // An invalid commitment from the executor is a context failure.
        // Explicit transaction rejections carry no output domains.
        return StateTransitionPreviewResult::rejected(
            protocolTransition.domains().isComplete()
                ? StateTransitionPreviewStatus::INVALID_TRANSACTION
                : StateTransitionPreviewStatus::INVALID_CONTEXT,
            protocolTransition.reason(),
            processedTransactionCount
        );
    }

    workingAccountState = protocolTransition.accounts();

    if (totalFee.isPositive()) {
        touchedDomainSet.insert("accounts");
        touchedDomainSet.insert("burns");
        touchedDomainSet.insert("supply");
    }

    StateDomains stateRootDomains = protocolTransition.domains();
    if (priced && !stateRootDomains.entries().contains("coin_lots")) {
        return StateTransitionPreviewResult::rejected(StateTransitionPreviewStatus::INVALID_CONTEXT,
            "Missing lot commitment after settlement.", processedTransactionCount);
    }

    const std::optional<crypto::Hash256> combinedStateRoot =
        StateRootCalculator::calculateProtocolStateRoot(
            workingAccountState,
            stateRootDomains
        );
    if (!combinedStateRoot.has_value()) {
        return StateTransitionPreviewResult::rejected(
            StateTransitionPreviewStatus::INVALID_CONTEXT,
            "Protocol state transition produced an invalid state commitment.",
            processedTransactionCount
        );
    }

    const auto receiptsRoot = MerkleTree::buildRoot(MerkleKind::RECEIPT, receiptPayloads);
    if (meter) {
        try {
            // A producer can supply a draft. Use the complete local commitments
            // for the exact same size and transport checks as on a signed block.
            std::optional<Block> completed;
            if (draft) {
                // Units have a fixed-width field. Measure with the entire
                // suffix present, then replace the provisional value below.
                if (priced) measured.resourceUnits = 1;
                completed.emplace(block.index(), block.parent(), block.records(),
                                  block.timestamp(), *combinedStateRoot, receiptsRoot, measured);
            }
            const Block &candidate = completed ? *completed : block;
            const auto validators = domainExecutor->accountedValidators(candidate);
            const auto units = capacity.finish(candidate, validators);
            if (!units) {
                return StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::CAPACITY_EXCEEDED,
                    "Block capacity exceeded by execution, receipts or mandatory work.",
                    processedTransactionCount);
            }
            if (priced) measured.resourceUnits = *units;
            if (!draft && (block.resources() != measured || block.stateRoot() != combinedStateRoot ||
                           block.receiptsRoot() != receiptsRoot)) {
                // Retain only the computed commitments for diagnosis. No
                // accounts, receipts or domain mutations escape this rejection.
                auto rejected = StateTransitionPreviewResult::rejected(
                    StateTransitionPreviewStatus::INVALID_BLOCK,
                    block.resources() != measured ? "Block capacity check failed: resource units mismatch." :
                    block.stateRoot() != combinedStateRoot ? "State root mismatch." : "Receipts root mismatch.",
                    processedTransactionCount);
                rejected.m_stateRoot = *combinedStateRoot;
                rejected.m_receiptsRoot = receiptsRoot;
                return rejected;
            }
        } catch (const DomainPageError&) {
            throw;
        } catch (const std::exception &error) {
            return StateTransitionPreviewResult::rejected(
                StateTransitionPreviewStatus::CAPACITY_EXCEEDED,
                std::string("Block capacity verification failed: ") + error.what(),
                processedTransactionCount);
        }
    }
    auto result = StateTransitionPreviewResult::valid(
        processedTransactionCount,
        totalFee,
        std::vector<std::string>(
            touchedAccountSet.begin(),
            touchedAccountSet.end()
        ),
        std::vector<std::string>(
            touchedDomainSet.begin(),
            touchedDomainSet.end()
        ),
        orderedTransactionIds,
        std::move(workingAccountState),
        *combinedStateRoot,
        std::move(receipts),
        receiptsRoot,
        measured
    );
    if (domainExecutor) domainExecutor->publish();
    return result;
}

} // namespace nodo::core
