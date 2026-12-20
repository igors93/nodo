#include "core/Transaction.hpp"

#include "core/TransactionTypePolicy.hpp"
#include "crypto/Address.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Hash256.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace nodo::core {

namespace {

constexpr std::size_t MAX_EXPLICIT_INPUT_COIN_LOTS = 128;
constexpr std::size_t MAX_TRANSACTION_DATA_BYTES = 4096;
constexpr std::size_t MIN_ADDRESS_LENGTH = 1;
constexpr std::size_t MAX_ADDRESS_LENGTH = 256;

bool isSafeTransactionAddress(const std::string &address) {
  if (address.size() < MIN_ADDRESS_LENGTH ||
      address.size() > MAX_ADDRESS_LENGTH) {
    return false;
  }

  for (const char c : address) {
    if (c == ';' || c == '=' || c == '{' || c == '}' || c == '[' || c == ']' ||
        c == ',' || c == '\n' || c == '\r' || c == '\t' || c == ' ') {
      return false;
    }
  }

  return true;
}

// Declared inputs are a canonical set, as in v1: strictly ascending, nonzero.
bool areInputCoinLotIdsStructurallyValid(
    const std::vector<crypto::Hash256> &inputCoinLotIds) {
  if (inputCoinLotIds.size() > MAX_EXPLICIT_INPUT_COIN_LOTS ||
      (!inputCoinLotIds.empty() && inputCoinLotIds.front().isZero())) {
    return false;
  }
  return std::adjacent_find(inputCoinLotIds.begin(), inputCoinLotIds.end(),
                            [](const crypto::Hash256 &left,
                               const crypto::Hash256 &right) {
                              return !(left < right);
                            }) == inputCoinLotIds.end();
}

// Wire tags 1..13 are the v1 transaction types.
std::uint8_t typeTag(TransactionType type) {
  return static_cast<std::uint8_t>(static_cast<unsigned>(type) + 1U);
}

TransactionType typeFromTag(std::uint8_t tag) {
  if (tag < 1U || tag > static_cast<unsigned>(TransactionType::COUNT)) {
    throw std::invalid_argument("Unknown transaction type tag.");
  }
  return static_cast<TransactionType>(tag - 1U);
}

} // namespace

std::string transactionTypeToString(TransactionType type) {
  switch (type) {
  case TransactionType::TRANSFER:
    return "TRANSFER";

  case TransactionType::VALIDATOR_REGISTER:
    return "VALIDATOR_REGISTER";

  case TransactionType::BURN:
    return "BURN";

  case TransactionType::STAKE_DEPOSIT:
    return "STAKE_DEPOSIT";

  case TransactionType::STAKE_UNLOCK:
    return "STAKE_UNLOCK";

  case TransactionType::STAKE_WITHDRAW:
    return "STAKE_WITHDRAW";

  case TransactionType::STAKE_TOP_UP:
    return "STAKE_TOP_UP";

  case TransactionType::VALIDATOR_EXIT_REQUEST:
    return "VALIDATOR_EXIT_REQUEST";

  case TransactionType::VALIDATOR_UNJAIL_REQUEST:
    return "VALIDATOR_UNJAIL_REQUEST";

  case TransactionType::VALIDATOR_KEY_ROTATE:
    return "VALIDATOR_KEY_ROTATE";

  case TransactionType::GOVERNANCE_PROPOSE:
    return "GOVERNANCE_PROPOSE";

  case TransactionType::GOVERNANCE_VOTE:
    return "GOVERNANCE_VOTE";

  case TransactionType::GOVERNANCE_EXECUTE:
    return "GOVERNANCE_EXECUTE";

  default:
    return "UNKNOWN";
  }
}

TransactionType transactionTypeFromString(const std::string &value) {
  if (value == "TRANSFER") {
    return TransactionType::TRANSFER;
  }

  if (value == "VALIDATOR_REGISTER") {
    return TransactionType::VALIDATOR_REGISTER;
  }

  if (value == "BURN") {
    return TransactionType::BURN;
  }

  if (value == "STAKE_DEPOSIT") {
    return TransactionType::STAKE_DEPOSIT;
  }

  if (value == "STAKE_UNLOCK") {
    return TransactionType::STAKE_UNLOCK;
  }

  if (value == "STAKE_WITHDRAW") {
    return TransactionType::STAKE_WITHDRAW;
  }

  if (value == "STAKE_TOP_UP") {
    return TransactionType::STAKE_TOP_UP;
  }

  if (value == "VALIDATOR_EXIT_REQUEST") {
    return TransactionType::VALIDATOR_EXIT_REQUEST;
  }

  if (value == "VALIDATOR_UNJAIL_REQUEST") {
    return TransactionType::VALIDATOR_UNJAIL_REQUEST;
  }

  if (value == "VALIDATOR_KEY_ROTATE") {
    return TransactionType::VALIDATOR_KEY_ROTATE;
  }

  if (value == "GOVERNANCE_PROPOSE") {
    return TransactionType::GOVERNANCE_PROPOSE;
  }

  if (value == "GOVERNANCE_VOTE") {
    return TransactionType::GOVERNANCE_VOTE;
  }

  if (value == "GOVERNANCE_EXECUTE") {
    return TransactionType::GOVERNANCE_EXECUTE;
  }

  throw std::invalid_argument("Unknown TransactionType: " + value);
}

bool requiresUserSignature(TransactionType type) {
  return TransactionTypePolicyRegistry::isMempoolType(type);
}

bool isStakingTransaction(TransactionType type) {
  return type == TransactionType::STAKE_DEPOSIT ||
         type == TransactionType::STAKE_UNLOCK ||
         type == TransactionType::STAKE_WITHDRAW ||
         type == TransactionType::STAKE_TOP_UP;
}

bool isValidatorLifecycleTransaction(TransactionType type) {
  return type == TransactionType::VALIDATOR_REGISTER ||
         type == TransactionType::VALIDATOR_EXIT_REQUEST ||
         type == TransactionType::VALIDATOR_UNJAIL_REQUEST ||
         type == TransactionType::VALIDATOR_KEY_ROTATE;
}

bool isGovernanceTransaction(TransactionType type) {
  return type == TransactionType::GOVERNANCE_PROPOSE ||
         type == TransactionType::GOVERNANCE_VOTE ||
         type == TransactionType::GOVERNANCE_EXECUTE;
}

Transaction::Transaction(TransactionType type, std::string fromAddress,
                         std::string toAddress, utils::Amount amount,
                         utils::Amount fee, std::uint64_t nonce,
                         std::int64_t timestamp)
    : Transaction(type, std::move(fromAddress), std::move(toAddress), amount,
                  fee, nonce, timestamp, std::vector<crypto::Hash256>{}) {}

Transaction::Transaction(TransactionType type, std::string fromAddress,
                         std::string toAddress, utils::Amount amount,
                         utils::Amount fee, std::uint64_t nonce,
                         std::int64_t timestamp,
                         std::vector<crypto::Hash256> inputCoinLotIds)
    : m_id(), m_type(type), m_fromAddress(std::move(fromAddress)),
      m_toAddress(std::move(toAddress)), m_amount(amount), m_fee(fee),
      m_nonce(nonce), m_timestamp(timestamp),
      m_inputCoinLotIds(std::move(inputCoinLotIds)), m_data(),
      m_signatureBundle(), m_hasSignatureBundle(false) {
  if (!areInputCoinLotIdsStructurallyValid(m_inputCoinLotIds)) {
    throw std::invalid_argument("Invalid explicit input CoinLot id list.");
  }

  if (m_type != TransactionType::TRANSFER && !m_inputCoinLotIds.empty()) {
    throw std::invalid_argument(
        "Only TRANSFER transactions can declare input CoinLot ids.");
  }

  m_id = computeTransactionIdFromPayload(signingPayload());
}

Transaction::Transaction(TransactionType type, std::string fromAddress,
                         std::string toAddress, utils::Amount amount,
                         utils::Amount fee, std::uint64_t nonce,
                         std::int64_t timestamp, std::string data)
    : m_id(), m_type(type), m_fromAddress(std::move(fromAddress)),
      m_toAddress(std::move(toAddress)), m_amount(amount), m_fee(fee),
      m_nonce(nonce), m_timestamp(timestamp), m_inputCoinLotIds(),
      m_data(std::move(data)), m_signatureBundle(),
      m_hasSignatureBundle(false) {
  if (m_data.size() > MAX_TRANSACTION_DATA_BYTES) {
    throw std::invalid_argument("Transaction data exceeds protocol limit.");
  }
  m_id = computeTransactionIdFromPayload(signingPayload());
}

const crypto::Hash256 &Transaction::id() const { return m_id; }

TransactionType Transaction::type() const { return m_type; }

const std::string &Transaction::fromAddress() const { return m_fromAddress; }

const std::string &Transaction::toAddress() const { return m_toAddress; }

utils::Amount Transaction::amount() const { return m_amount; }

utils::Amount Transaction::fee() const { return m_fee; }

std::uint64_t Transaction::nonce() const { return m_nonce; }

std::int64_t Transaction::timestamp() const { return m_timestamp; }

const std::string &Transaction::data() const { return m_data; }

const std::vector<crypto::Hash256> &Transaction::inputCoinLotIds() const {
  return m_inputCoinLotIds;
}

bool Transaction::hasExplicitInputCoinLotIds() const {
  return !m_inputCoinLotIds.empty();
}

bool Transaction::hasSignatureBundle() const { return m_hasSignatureBundle; }

const crypto::SignatureBundle &Transaction::signatureBundle() const {
  if (!m_hasSignatureBundle) {
    throw std::logic_error("Transaction has no SignatureBundle attached.");
  }

  return m_signatureBundle;
}

void Transaction::attachSignatureBundle(
    const crypto::SignatureBundle &signatureBundle) {
  if (signatureBundle.empty()) {
    throw std::invalid_argument(
        "Empty SignatureBundle rejected by Transaction.");
  }
  if (m_hasSignatureBundle) {
    throw std::logic_error(
        "Transaction SignatureBundle is immutable once attached.");
  }

  m_signatureBundle = signatureBundle;
  m_hasSignatureBundle = true;
}

// V1 field order (ADR 0008 kind 2), with the runtime's account references and
// timestamp in place of the sender key, genesis hash and expiry height.
std::string Transaction::signingPayload() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::TRANSACTION);
  writer.writeString(m_chainId);
  writer.writeUInt8(typeTag(m_type));
  serialization::writeAccount(writer, m_fromAddress);
  serialization::writeAccount(writer, m_toAddress);
  writer.writeUInt64(m_nonce);
  writer.writeInt64(m_timestamp);
  writer.writeAmount(m_amount);
  writer.writeAmount(m_fee);
  writer.writeUInt32(static_cast<std::uint32_t>(m_inputCoinLotIds.size()));
  for (const crypto::Hash256 &lot : m_inputCoinLotIds) {
    writer.writeHash(lot);
  }
  writer.writeString(m_data);
  return writer.byteString();
}

const std::string &Transaction::chainId() const { return m_chainId; }

Transaction &Transaction::withChainId(std::string chainId) {
  if (m_hasSignatureBundle) {
    throw std::logic_error("Cannot change chainId after transaction signing.");
  }
  if (!isSafeTransactionAddress(chainId)) {
    throw std::invalid_argument("Transaction chainId is empty or unsafe.");
  }
  m_chainId = std::move(chainId);
  // Recompute the deterministic id to reflect the new chain binding.
  m_id = computeTransactionIdFromPayload(signingPayload());
  return *this;
}

std::string Transaction::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeRaw(signingPayload());
  writer.writeBool(m_hasSignatureBundle);
  if (m_hasSignatureBundle) {
    writer.writeString(m_signatureBundle.encode());
  }
  return writer.byteString();
}

bool Transaction::isStructurallyValid(const crypto::CryptoPolicy &policy,
                                      crypto::SecurityContext context) const {
  if (m_timestamp <= 0) {
    return false;
  }

  if (m_nonce == 0) {
    return false;
  }

  std::string shapeReason;
  if (!TransactionTypePolicyRegistry::validateShape(*this, shapeReason)) {
    return false;
  }

  if (!areInputCoinLotIdsStructurallyValid(m_inputCoinLotIds)) {
    return false;
  }

  if (m_type != TransactionType::TRANSFER && !m_inputCoinLotIds.empty()) {
    return false;
  }

  if (m_id != computeTransactionIdFromPayload(signingPayload())) {
    return false;
  }

  if (requiresUserSignature(m_type) &&
      !isSafeTransactionAddress(m_fromAddress)) {
    return false;
  }

  if (!isSafeTransactionAddress(m_fromAddress) ||
      !isSafeTransactionAddress(m_toAddress) ||
      m_data.size() > MAX_TRANSACTION_DATA_BYTES) {
    return false;
  }

  if (requiresUserSignature(m_type)) {
    if (!m_hasSignatureBundle) {
      return false;
    }

    if (!m_signatureBundle.isValidForPolicy(policy, context)) {
      return false;
    }
  }

  // Require a chain id for all non-development contexts to prevent
  // cross-chain replay attacks. A transaction without a chain id can be
  // replayed on any network instance that shares the same account addresses.
  // Dev-mode policy (localnet) is exempt to keep test transactions simple.
  if (context != crypto::SecurityContext::DEVELOPMENT_ONLY &&
      !policy.developmentMode() && m_chainId.empty()) {
    return false;
  }

  return true;
}

crypto::Hash256 Transaction::computeTransactionIdFromPayload(
    const std::string &signingPayload) {
  return crypto::taggedHash("TXID", signingPayload);
}

Transaction Transaction::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::TRANSACTION, bytes, MAX_ENCODED_BYTES);
  std::string chainId = reader.readString();
  const TransactionType type = typeFromTag(reader.readUInt8());
  const std::string from = serialization::readAccount(reader);
  const std::string to = serialization::readAccount(reader);
  const std::uint64_t nonce = reader.readUInt64();
  const std::int64_t timestamp = reader.readInt64();
  const utils::Amount amount = reader.readAmount();
  const utils::Amount fee = reader.readAmount();
  if (TransactionTypePolicyRegistry::policyFor(type).debitRule ==
          TransactionDebitRule::AMOUNT_PLUS_FEE && !amount.tryAdd(fee)) {
    throw std::invalid_argument("Encoded transaction debit exceeds the monetary limit.");
  }
  const std::uint32_t lotCount = reader.readCount(crypto::Hash256::SIZE);
  std::vector<crypto::Hash256> inputLots;
  inputLots.reserve(lotCount);
  for (std::uint32_t index = 0; index < lotCount; ++index) {
    inputLots.push_back(reader.readHash());
  }
  std::string data = reader.readString();
  if (!inputLots.empty() && !data.empty()) {
    throw std::invalid_argument(
        "Encoded transaction has both input lots and data.");
  }

  Transaction transaction =
      data.empty() ? Transaction(type, from, to, amount, fee, nonce, timestamp,
                                 std::move(inputLots))
                   : Transaction(type, from, to, amount, fee, nonce, timestamp,
                                 std::move(data));
  if (!chainId.empty()) {
    transaction.withChainId(std::move(chainId));
  }
  if (reader.readBool()) {
    transaction.attachSignatureBundle(
        crypto::SignatureBundle::decode(reader.readString()));
  }
  reader.requireFullyConsumed();

  if (transaction.encode() != bytes) {
    throw std::invalid_argument("Transaction encoding is not canonical.");
  }
  return transaction;
}

bool Transaction::verifyAuthorization(
    const std::string &expectedChainId, const crypto::CryptoPolicy &policy,
    crypto::SecurityContext context,
    const crypto::SignatureProvider &provider) const {
  if (expectedChainId.empty() || m_chainId != expectedChainId ||
      !isStructurallyValid(policy, context)) {
    return false;
  }

  if (!requiresUserSignature(m_type)) {
    return true;
  }

  if (!m_hasSignatureBundle || m_signatureBundle.signatures().empty()) {
    return false;
  }

  const crypto::PublicKey &signingKey =
      m_signatureBundle.signatures().front().publicKey();
  if (signingKey.algorithm() != provider.algorithm()) {
    return false;
  }

  for (const crypto::Signature &signature : m_signatureBundle.signatures()) {
    if (signature.publicKey() != signingKey) {
      return false;
    }
  }

  const crypto::Address sender = crypto::Address::fromString(m_fromAddress);
  if (!sender.isValid() ||
      !crypto::AddressDerivation::verifyAddressForPublicKey(sender,
                                                            signingKey)) {
    return false;
  }

  return m_signatureBundle.verifyForPolicy(signingPayload(), policy, context,
                                           provider);
}

} // namespace nodo::core
