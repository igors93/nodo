#include "config/NetworkParameters.hpp"
#include "config/ProtocolVersion.hpp"
#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionPayload.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyStore.hpp"
#include "crypto/SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "mempool/Mempool.hpp"
#include "node/TransactionAdmissionValidator.hpp"
#include "node/NodeRuntime.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

std::filesystem::path tempPath() {
  return std::filesystem::temp_directory_path() /
         "nodo-transaction-admission-validator-tests";
}

void clean(const std::filesystem::path &path) {
  std::error_code error;
  std::filesystem::remove_all(path, error);
}

config::NetworkParameters
localnetWithMinimumFee(std::uint64_t minimumFeeRawUnits) {
  return config::NetworkParameters(config::NetworkParameterValues{
      .chainId = "nodo-localnet-admission-test",
      .networkName = "localnet",
      .protocolVersion = config::kProtocolVersion,
      .epochDurationSeconds = 60,
      .minimumValidatorCount = 1,
      .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3,
      .maxTransactionsPerBlock = 1000,
      .maxPeerCount = 128,
      .minimumFeeRawUnits = minimumFeeRawUnits,
  });
}

crypto::KeyStoreLoadResult createAndLoadKey(const std::filesystem::path &path,
                                            const std::string &keyId,
                                            const std::string &seed) {
  const crypto::KeyStoreCreateResult created = crypto::KeyStore::createLocalKey(
      path, keyId, crypto::KeyStoreKeyType::USER, seed, kTimestamp);

  if (!created.success()) {
    throw std::runtime_error("Key creation failed in admission test: " +
                             created.reason());
  }

  const crypto::KeyStoreLoadResult loaded =
      crypto::KeyStore::loadKey(path, keyId);

  if (!loaded.loaded()) {
    throw std::runtime_error("Key load failed in admission test: " +
                             loaded.reason());
  }

  return loaded;
}

core::Transaction buildTransaction(const crypto::KeyPair &keyPair,
                                   const crypto::SignatureProvider &provider,
                                   std::int64_t feeRawUnits,
                                   std::uint64_t nonce = 1,
                                   std::int64_t timestamp = kTimestamp + 10) {
  const crypto::Signer signer(keyPair, provider);

  return core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest(
          "nodo-localnet-recipient", utils::Amount::fromRawUnits(1000),
          utils::Amount::fromRawUnits(feeRawUnits), nonce, timestamp),
      signer, "nodo-localnet-admission-test");
}

node::NodeRuntime funded(const std::string &address, std::uint64_t amount) {
  const auto network = localnetWithMinimumFee(100);
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("admission-root");
  const config::GenesisConfig genesis{
      network, kTimestamp,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "validator")},
      {config::GenesisAccountConfig(address, utils::Amount(amount), 0)}, "admission"};
  const p2p::PeerInfo peer("admission-peer", "127.0.0.1:9999", config::kProtocolVersion, 0, kTimestamp);
  const auto started = node::NodeRuntimeFactory::startFromGenesis({genesis, peer, 16});
  requireCondition(started.started(), started.reason());
  return started.runtime();
}

node::TransactionAdmissionResult admit(const core::Transaction &tx,
                                       const crypto::StoredKeyMetadata &key,
                                       const crypto::SignatureProvider &provider,
                                       std::uint64_t balance, const mempool::Mempool &pending = mempool::Mempool{}) {
  auto runtime = funded(key.address(), balance);
  runtime.mutableMempool() = pending;
  const node::TransactionAdmissionContext admission(runtime.cachedAccountStateAtTip(0), runtime);
  return node::TransactionAdmissionValidator::validateRuntimeSubmission(
      tx, key, admission, crypto::CryptoPolicy::developmentPolicy(),
      crypto::SecurityContext::USER_TRANSACTION, provider);
}

core::Transaction
supportedTransaction(core::TransactionType type, const crypto::KeyPair &keyPair,
                     const crypto::SignatureProvider &provider) {
  const auto &typePolicy = core::TransactionTypePolicyRegistry::policyFor(type);
  const utils::Amount amount =
      typePolicy.amountRule == core::TransactionAmountRule::ZERO
          ? utils::Amount()
          : utils::Amount::fromRawUnits(
                type == core::TransactionType::VALIDATOR_REGISTER ? 1'000'000
                                                                  : 1000);
  std::string target = "nodo-target";
  std::string data;
  if (type == core::TransactionType::TRANSFER)
    target = "nodo-recipient";
  if (type == core::TransactionType::BURN)
    target = "nodo_burn";
  if (type == core::TransactionType::GOVERNANCE_PROPOSE) {
    target = "nodo_governance";
    data = core::GovernanceProposalPayload::parameterChange(
               nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 10, 10)
               .encode();
  }
  if (type == core::TransactionType::GOVERNANCE_VOTE) {
    target = "proposal-id";
    data = core::GovernanceVotePayload(nodo::test::testHash("proposal-id"), "validator-address",
                                       core::GovernanceVoteChoice::YES)
               .encode();
  }
  if (type == core::TransactionType::VALIDATOR_REGISTER) {
    const crypto::KeyPair validator =
        crypto::KeyPair::createDeterministicBls12381KeyPair(
            "admission-validator");
    target =
        crypto::AddressDerivation::deriveFromPublicKey(validator.publicKey())
            .value();
    data = core::ValidatorRegistrationPayload(validator.publicKey(),
                                              nodo::core::ValidatorMetadataId{"validator-metadata-hash"},
                                              crypto::Bls12381SignatureProvider::createProofOfPossession(
                                                  validator.publicKey(), validator.privateKeyForSigningOnly()))
               .encode();
  }
  if (type == core::TransactionType::VALIDATOR_KEY_ROTATE) {
    const crypto::KeyPair oldValidator =
        crypto::KeyPair::createDeterministicBls12381KeyPair(
            "admission-validator-old");
    const crypto::KeyPair newValidator =
        crypto::KeyPair::createDeterministicBls12381KeyPair(
            "admission-validator-new");
    target = crypto::AddressDerivation::deriveFromPublicKey(
                 oldValidator.publicKey())
                 .value();
    data = core::ValidatorKeyRotationPayload(
               target, newValidator.publicKey(), nodo::core::ValidatorMetadataId{"validator-rotation-metadata"},
               1, nodo::core::RotationReasonId{"validator-rotation-reason"},
               crypto::Bls12381SignatureProvider::createProofOfPossession(
                   newValidator.publicKey(), newValidator.privateKeyForSigningOnly()))
               .encode();
  }
  core::Transaction tx =
      data.empty() ? core::Transaction(type, keyPair.address().value(), target,
                                       amount, utils::Amount::fromRawUnits(10000),
                                       1, kTimestamp + 10)
                   : core::Transaction(type, keyPair.address().value(), target,
                                       amount, utils::Amount::fromRawUnits(10000),
                                       1, kTimestamp + 10, data);
  tx.withChainId("nodo-localnet-admission-test");
  return crypto::Signer(keyPair, provider).signTransaction(tx);
}

void testStructuralSignatureChecksCannotAuthorizeDetachedSubmission() {
  const std::filesystem::path path = tempPath();
  clean(path);
  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "matrix-user", "admission-matrix-seed");
  const crypto::Ed25519SignatureProvider provider;
  const auto network = localnetWithMinimumFee(100);
  const auto runtime = funded(key.metadata().address(), 2'000'000);
  const node::TransactionAdmissionContext detached(
      runtime.cachedAccountStateAtTip(0), runtime.mempool(), runtime.stakingRegistry(),
      runtime.validatorRegistry(), runtime.governanceExecutor(), 1, kTimestamp);
  for (const auto type : core::TransactionTypePolicyRegistry::allTypes()) {
    const core::Transaction tx =
        supportedTransaction(type, key.keyPair(), provider);
    const auto local =
        node::TransactionAdmissionValidator::checkLocalSignature(
            tx, key.metadata(), network,
            crypto::CryptoPolicy::developmentPolicy(),
            crypto::SecurityContext::USER_TRANSACTION, provider);
    requireCondition(local.accepted(), "Local admission matrix rejected " +
                                           core::transactionTypeToString(type) +
                                           ": " + local.reason());

    const auto networkResult =
        node::TransactionAdmissionValidator::validateNetworkSubmission(
            tx, detached, crypto::CryptoPolicy::developmentPolicy(),
            crypto::SecurityContext::USER_TRANSACTION, provider);
    requireCondition(!networkResult.accepted() &&
                         networkResult.status() == node::TransactionAdmissionStatus::INVALID_NETWORK,
                     "Detached domain rules authorized " + core::transactionTypeToString(type));
  }
  clean(path);
}

void testAcceptsValidLocalSubmission() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction transaction =
      buildTransaction(key.keyPair(), provider, 10000);

  const node::TransactionAdmissionResult result =
      admit(transaction, key.metadata(), provider, 11000);

  requireCondition(result.accepted(),
                   "Valid local transaction should pass admission validation.");

  clean(path);
}

void testRejectsTransactionBelowMinimumFee() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction transaction =
      buildTransaction(key.keyPair(), provider, 99);

  const node::TransactionAdmissionResult result =
      admit(transaction, key.metadata(), provider, 11000);

  requireCondition(!result.accepted() &&
                       result.status() ==
                           node::TransactionAdmissionStatus::BELOW_MINIMUM_FEE,
                   "Transaction below network minimum fee should be rejected.");

  clean(path);
}

void testRejectsTransactionSignedByDifferentKey() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult signerKey =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::KeyStoreLoadResult differentKey =
      createAndLoadKey(path, "other-user", "admission-other-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction transaction =
      buildTransaction(signerKey.keyPair(), provider, 10000);

  const node::TransactionAdmissionResult result =
      node::TransactionAdmissionValidator::checkLocalSignature(
          transaction, differentKey.metadata(), localnetWithMinimumFee(100),
          crypto::CryptoPolicy::developmentPolicy(),
          crypto::SecurityContext::USER_TRANSACTION, provider);

  requireCondition(!result.accepted() &&
                       result.status() ==
                           node::TransactionAdmissionStatus::INVALID_KEY,
                   "Transaction signed by one key must not be admitted with "
                   "another key metadata.");

  clean(path);
}

void testAcceptsRuntimeSubmissionWithSufficientBalance() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction transaction =
      buildTransaction(key.keyPair(), provider, 10000);

  const node::TransactionAdmissionResult result =
      admit(transaction, key.metadata(), provider, 11000);

  requireCondition(result.accepted(),
                   "Runtime admission should accept transaction when balance "
                   "covers amount plus fee.");

  clean(path);
}

void testRejectsRuntimeSubmissionWithInsufficientBalance() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction transaction =
      buildTransaction(key.keyPair(), provider, 10000);

  const node::TransactionAdmissionResult result =
      admit(transaction, key.metadata(), provider, 10999);

  requireCondition(
      !result.accepted() &&
          result.status() ==
              node::TransactionAdmissionStatus::INSUFFICIENT_BALANCE,
      "Runtime admission should reject transaction when balance cannot cover "
      "amount plus fee.");

  clean(path);
}

void testAcceptsRuntimeQueuedNonceWhenReservedBalanceIsSufficient() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction pending =
      buildTransaction(key.keyPair(), provider, 10000, 1, kTimestamp + 20);
  const core::Transaction queued =
      buildTransaction(key.keyPair(), provider, 10000, 2, kTimestamp + 21);

  mempool::Mempool mempool;
  requireCondition(
      mempool
          .admitTransaction(pending, crypto::CryptoPolicy::developmentPolicy(),
                            crypto::SecurityContext::USER_TRANSACTION,
                            kTimestamp + 22)
          .accepted(),
      "Pending nonce fixture should enter mempool.");

  const node::TransactionAdmissionResult result =
      admit(queued, key.metadata(), provider, 22000, mempool);

  requireCondition(result.accepted(), "Runtime admission should accept queued "
                                      "nonce when balance covers the queue.");

  clean(path);
}

void testAcceptsRuntimeReplacementWhenHigherFeeIsAllowed() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction pending =
      buildTransaction(key.keyPair(), provider, 10000, 1, kTimestamp + 20);
  const core::Transaction replacement =
      buildTransaction(key.keyPair(), provider, 20000, 1, kTimestamp + 21);

  mempool::Mempool mempool;
  requireCondition(
      mempool
          .admitTransaction(pending, crypto::CryptoPolicy::developmentPolicy(),
                            crypto::SecurityContext::USER_TRANSACTION,
                            kTimestamp + 22)
          .accepted(),
      "Pending replacement fixture should enter mempool.");

  const node::TransactionAdmissionResult result =
      admit(replacement, key.metadata(), provider, 21000, mempool);

  requireCondition(result.accepted(),
                   "Runtime admission should allow higher-fee replacement when "
                   "mempool policy allows it.");

  clean(path);
}

void testRejectsRuntimeReplacementWhenPolicyDisallowsIt() {
  const std::filesystem::path path = tempPath();

  clean(path);

  const crypto::KeyStoreLoadResult key =
      createAndLoadKey(path, "local-user", "admission-test-seed");

  const crypto::Ed25519SignatureProvider provider;
  const core::Transaction pending =
      buildTransaction(key.keyPair(), provider, 10000, 1, kTimestamp + 20);
  const core::Transaction replacement =
      buildTransaction(key.keyPair(), provider, 20000, 1, kTimestamp + 21);

  mempool::Mempool mempool(mempool::MempoolConfig(5000, 0, false, 60 * 60));
  requireCondition(
      mempool
          .admitTransaction(pending, crypto::CryptoPolicy::developmentPolicy(),
                            crypto::SecurityContext::USER_TRANSACTION,
                            kTimestamp + 22)
          .accepted(),
      "Pending no-replacement fixture should enter mempool.");

  const node::TransactionAdmissionResult result =
      admit(replacement, key.metadata(), provider, 21000, mempool);

  requireCondition(!result.accepted() &&
                       result.status() ==
                           node::TransactionAdmissionStatus::CONFLICTING_NONCE,
                   "Runtime admission should reject same-nonce replacement "
                   "when mempool policy disallows it.");

  clean(path);
}

} // namespace

int main() {
  try {
    testAcceptsValidLocalSubmission();
    testRejectsTransactionBelowMinimumFee();
    testRejectsTransactionSignedByDifferentKey();
    testAcceptsRuntimeSubmissionWithSufficientBalance();
    testRejectsRuntimeSubmissionWithInsufficientBalance();
    testAcceptsRuntimeQueuedNonceWhenReservedBalanceIsSufficient();
    testAcceptsRuntimeReplacementWhenHigherFeeIsAllowed();
    testRejectsRuntimeReplacementWhenPolicyDisallowsIt();
    testStructuralSignatureChecksCannotAuthorizeDetachedSubmission();

    std::cout << "Nodo transaction admission validator tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo transaction admission validator tests failed: "
              << error.what() << "\n";
    return 1;
  }
}
