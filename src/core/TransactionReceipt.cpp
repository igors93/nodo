#include "utils/SafeScalar.hpp"
#include "core/TransactionReceipt.hpp"

#include "core/Transaction.hpp"
#include "core/BlockCapacity.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::core {

namespace {

bool isSafeScalar(
    const std::string& value,
    std::size_t maxSize
) {
  return utils::isSafeIdentifier(value, maxSize, "_-.:/");
}



} // namespace

std::string transactionReceiptStatusToString(
    TransactionReceiptStatus status
) {
    switch (status) {
        case TransactionReceiptStatus::APPLIED:
            return "APPLIED";
        case TransactionReceiptStatus::REJECTED:
            return "REJECTED";
        default:
            return "REJECTED";
    }
}

TransactionReceipt::TransactionReceipt()
    : m_transactionId(),
      m_transactionType(TransactionType::TRANSFER),
      m_status(TransactionReceiptStatus::REJECTED),
      m_fromAddress(""),
      m_toAddress(""),
      m_amount(),
      m_fee(),
      m_senderNonceBefore(0),
      m_senderNonceAfter(0),
      m_stateRootAfter(),
      m_touchedDomains(),
      m_reason("Uninitialized transaction receipt.") {}

TransactionReceipt::TransactionReceipt(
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
) : m_transactionId(transactionId),
    m_transactionType(transactionType),
    m_status(status),
    m_fromAddress(std::move(fromAddress)),
    m_toAddress(std::move(toAddress)),
    m_amount(amount),
    m_fee(fee),
    m_senderNonceBefore(senderNonceBefore),
    m_senderNonceAfter(senderNonceAfter),
    m_stateRootAfter(stateRootAfter),
    m_touchedDomains(std::move(touchedDomains)),
    m_reason(std::move(reason)) {}

TransactionReceipt TransactionReceipt::applied(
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
) {
    return TransactionReceipt(
        std::move(transactionId),
        transactionType,
        TransactionReceiptStatus::APPLIED,
        std::move(fromAddress),
        std::move(toAddress),
        amount,
        fee,
        senderNonceBefore,
        senderNonceAfter,
        std::move(stateRootAfter),
        std::move(touchedDomains),
        ""
    );
}

TransactionReceipt TransactionReceipt::rejected(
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
) {
    return TransactionReceipt(
        std::move(transactionId),
        transactionType,
        TransactionReceiptStatus::REJECTED,
        std::move(fromAddress),
        std::move(toAddress),
        amount,
        fee,
        senderNonceBefore,
        senderNonceBefore,
        std::move(stateRootAfter),
        std::move(touchedDomains),
        std::move(reason)
    );
}

const crypto::Hash256& TransactionReceipt::transactionId() const {
    return m_transactionId;
}

TransactionType TransactionReceipt::transactionType() const { return m_transactionType; }

TransactionReceiptStatus TransactionReceipt::status() const {
    return m_status;
}

const std::string& TransactionReceipt::fromAddress() const {
    return m_fromAddress;
}

const std::string& TransactionReceipt::toAddress() const {
    return m_toAddress;
}

utils::Amount TransactionReceipt::amount() const {
    return m_amount;
}

utils::Amount TransactionReceipt::fee() const {
    return m_fee;
}

std::uint64_t TransactionReceipt::senderNonceBefore() const {
    return m_senderNonceBefore;
}

std::uint64_t TransactionReceipt::senderNonceAfter() const {
    return m_senderNonceAfter;
}

const crypto::Hash256& TransactionReceipt::stateRootAfter() const {
    return m_stateRootAfter;
}

const std::vector<std::string>& TransactionReceipt::touchedDomains() const {
    return m_touchedDomains;
}

const std::string& TransactionReceipt::reason() const {
    return m_reason;
}

bool TransactionReceipt::applied() const {
    return m_status == TransactionReceiptStatus::APPLIED;
}

TransactionReceipt TransactionReceipt::metered(std::uint64_t units) const {
    if (!applied() || !units || units > BlockCapacity::limits.maxTxUnits)
        throw std::invalid_argument("Invalid receipt charge.");
    auto result = *this;
    result.m_resourceUnits = units;
    return result;
}

bool TransactionReceipt::isValid() const {
    if (m_transactionId.isZero() ||
        !isSafeScalar(m_fromAddress, 200) ||
        !isSafeScalar(m_toAddress, 200) ||
        m_stateRootAfter.isZero() ||
        !TransactionTypePolicyRegistry::hasPolicy(m_transactionType)) {
        return false;
    }

    if (m_touchedDomains.empty() ||
        !std::is_sorted(m_touchedDomains.begin(), m_touchedDomains.end()) ||
        std::adjacent_find(m_touchedDomains.begin(), m_touchedDomains.end()) != m_touchedDomains.end()) {
        return false;
    }
    for (const auto& domain : m_touchedDomains) if (!isSafeScalar(domain, 64)) return false;

    if (applied()) {
        const auto& policy = TransactionTypePolicyRegistry::policyFor(m_transactionType);
        if (policy.debitRule == TransactionDebitRule::AMOUNT_PLUS_FEE &&
            !m_amount.tryAdd(m_fee)) {
            return false;
        }
        return m_senderNonceBefore != std::numeric_limits<std::uint64_t>::max() &&
               m_senderNonceAfter == m_senderNonceBefore + 1 &&
               m_reason.empty();
    }

    return m_senderNonceAfter == m_senderNonceBefore &&
           !m_reason.empty() &&
           m_reason.size() <= 240;
}

std::string TransactionReceipt::encode() const {
    serialization::CanonicalWriter writer =
        serialization::beginObject(serialization::ObjectKind::RECEIPT);
    writer.writeHash(m_transactionId);
    writer.writeUInt8(static_cast<std::uint8_t>(m_transactionType));
    writer.writeUInt8(static_cast<std::uint8_t>(m_status));
    serialization::writeAccount(writer, m_fromAddress);
    serialization::writeAccount(writer, m_toAddress);
    writer.writeAmount(m_amount);
    writer.writeAmount(m_fee);
    writer.writeUInt64(m_senderNonceBefore);
    writer.writeUInt64(m_senderNonceAfter);
    writer.writeHash(m_stateRootAfter);
    writer.writeUInt32(static_cast<std::uint32_t>(m_touchedDomains.size()));
    for (const std::string& domain : m_touchedDomains) {
        writer.writeString(domain);
    }
    writer.writeString(m_reason);
    if (m_resourceUnits) writer.writeUInt64(m_resourceUnits);
    return writer.byteString();
}

TransactionReceipt TransactionReceipt::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::RECEIPT, bytes, 65536);
    TransactionReceipt receipt;
    receipt.m_transactionId = reader.readHash();
    receipt.m_transactionType = serialization::readEnum(
        reader, TransactionType::GOVERNANCE_EXECUTE);
    receipt.m_status = serialization::readEnum(
        reader, TransactionReceiptStatus::REJECTED);
    receipt.m_fromAddress = serialization::readAccount(reader);
    receipt.m_toAddress = serialization::readAccount(reader);
    receipt.m_amount = reader.readAmount();
    receipt.m_fee = reader.readAmount();
    receipt.m_senderNonceBefore = reader.readUInt64();
    receipt.m_senderNonceAfter = reader.readUInt64();
    receipt.m_stateRootAfter = reader.readHash();
    const std::uint32_t domainCount = reader.readCount(4);
    receipt.m_touchedDomains.reserve(domainCount);
    for (std::uint32_t index = 0; index < domainCount; ++index) {
        receipt.m_touchedDomains.push_back(reader.readString());
    }
    receipt.m_reason = reader.readString();
    if (reader.remaining()) receipt = receipt.metered(reader.readUInt64());
    reader.requireFullyConsumed();
    if (!receipt.isValid()) {
        throw std::invalid_argument("Encoded transaction receipt is invalid.");
    }
    return receipt;
}

crypto::Hash256 TransactionReceipt::receiptHash() const {
    return crypto::taggedHash("RECEIPT", encode());
}

} // namespace nodo::core
