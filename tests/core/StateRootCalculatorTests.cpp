#include "core/StateRootCalculator.hpp"
#include "core/SparseMerkleTree.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/KeyPair.hpp"
#include "serialization/CanonicalWriter.hpp"

#include "utils/Amount.hpp"

#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void requireCondition(
    bool condition,
    const std::string& message
) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

nodo::core::AccountState account(
    const std::string& address,
    std::int64_t balance,
    std::uint64_t nonce
) {
    return nodo::core::AccountState(
        address,
        nodo::utils::Amount::fromRawUnits(balance),
        nonce
    );
}

void testOrderIndependentRoot() {
    nodo::core::AccountStateView first;
    first.putAccount(account("b", 2, 0));
    first.putAccount(account("a", 1, 0));

    nodo::core::AccountStateView second;
    second.putAccount(account("a", 1, 0));
    second.putAccount(account("b", 2, 0));

    requireCondition(
        nodo::core::StateRootCalculator::calculateAccountStateRoot(first) ==
        nodo::core::StateRootCalculator::calculateAccountStateRoot(second),
        "Account state root should not depend on insertion order."
    );
}

void testBalanceChangesRoot() {
    nodo::core::AccountStateView first;
    first.putAccount(account("a", 1, 0));

    nodo::core::AccountStateView second;
    second.putAccount(account("a", 2, 0));

    requireCondition(
        nodo::core::StateRootCalculator::calculateAccountStateRoot(first) !=
        nodo::core::StateRootCalculator::calculateAccountStateRoot(second),
        "Balance changes should change account state root."
    );
}

void testNonceChangesRoot() {
    nodo::core::AccountStateView first;
    first.putAccount(account("a", 1, 0));

    nodo::core::AccountStateView second;
    second.putAccount(account("a", 1, 1));

    requireCondition(
        nodo::core::StateRootCalculator::calculateAccountStateRoot(first) !=
        nodo::core::StateRootCalculator::calculateAccountStateRoot(second),
        "Nonce changes should change account state root."
    );
}

void testExtraAccountChangesRoot() {
    nodo::core::AccountStateView first;
    first.putAccount(account("a", 1, 0));

    nodo::core::AccountStateView second;
    second.putAccount(account("a", 1, 0));
    second.putAccount(account("b", 0, 0));

    requireCondition(
        nodo::core::StateRootCalculator::calculateAccountStateRoot(first) !=
        nodo::core::StateRootCalculator::calculateAccountStateRoot(second),
        "Extra account should change account state root."
    );
}

void testEmptyRootIsExplicit() {
    const nodo::core::AccountStateView view;

    requireCondition(
        nodo::core::StateRootCalculator::calculateAccountStateRoot(view).has_value(),
        "Empty account state should have an explicit deterministic root."
    );
}

void testIncrementalAccountMutations() {
    using nodo::core::SparseMerkleTree;
    using nodo::core::StateRootCalculator;
    nodo::core::AccountStateView view;
    auto check = [&] {
        SparseMerkleTree rebuilt;
        for (const auto& entry : view.accounts())
            rebuilt.update(StateRootCalculator::addressKey(entry.address()),
                           StateRootCalculator::accountLeafHash(entry));
        requireCondition(StateRootCalculator::calculateAccountStateRoot(view) ==
                             rebuilt.root(),
                         "Account incremental root differs from full rebuild.");
    };
    check();
    for (int i = 0; i < 40; ++i)
        requireCondition(view.putAccount(account("account-" + std::to_string(i),
                                                 i + 1, i)),
                         "Account insertion failed.");
    check();
    const auto snapshot = view;
    const auto snapshotRoot = snapshot.stateRoot();
    requireCondition(view.putAccount(account("account-7", 900, 10)),
                     "Account update failed.");
    requireCondition(view.eraseAccount("account-8") &&
                         !view.eraseAccount("account-8"),
                     "Account deletion did not distinguish absent key.");
    check();
    requireCondition(snapshot.stateRoot() == snapshotRoot &&
                         snapshot.accountCount() == 40,
                     "Account snapshot changed with later mutations.");
    const auto proof = StateRootCalculator::accountInclusionProof(
        view, "account-7");
    requireCondition(SparseMerkleTree::verifyProof(
                         StateRootCalculator::addressKey("account-7"),
                         StateRootCalculator::accountLeafHash(
                             view.accountOrDefault("account-7")),
                         view.stateRoot(), proof),
                     "Incremental account proof did not verify.");
    requireCondition(!StateRootCalculator::accountInclusionProof(
                         view, "account-8").isValid(),
                     "Deleted account still has an inclusion proof.");
    const std::string malformed("account\0alias", 13);
    requireCondition(!view.putAccount(account(malformed, 1, 0)),
                     "Embedded NUL address was accepted.");
    check();
}

void testIncrementalValidatorMutations() {
    using nodo::core::SparseMerkleTree;
    using nodo::core::StateRootCalculator;
    using nodo::core::ValidatorRegistrationRecord;
    using nodo::core::ValidatorRegistry;
    auto registration = [](const std::string& suffix) {
        const auto key = nodo::crypto::KeyPair::createDeterministicBls12381KeyPair(
            "state-root-validator-" + suffix);
        return ValidatorRegistrationRecord(
            nodo::crypto::AddressDerivation::deriveFromPublicKey(key.publicKey()).value(),
            key, 1, "metadata-" + suffix, 1900000000);
    };
    ValidatorRegistry registry;
    auto check = [&] {
        SparseMerkleTree rebuilt;
        for (const auto& address : registry.validatorAddresses()) {
            const auto* entry = registry.entryForAddress(address);
            requireCondition(entry != nullptr, "Validator lookup failed.");
            rebuilt.update(StateRootCalculator::addressKey(address),
                           StateRootCalculator::validatorLeafHash(*entry));
        }
        requireCondition(StateRootCalculator::calculateValidatorStateRoot(
                             registry) == rebuilt.root(),
                         "Validator incremental root differs from full rebuild.");
    };
    check();
    const auto a = registration("a"), b = registration("b"), c = registration("c");
    requireCondition(registry.registerValidator(a).accepted(),
                     "Validator A registration failed.");
    requireCondition(registry.registerPendingValidator(
                         b, ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS,
                         b.validatorAddress()).accepted(),
                     "Validator B registration failed.");
    check();
    const auto snapshot = registry;
    const auto oldRoot = registry.stateRoot();
    requireCondition(registry.updateStake(
                         a.validatorAddress(),
                         2 * ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS,
                         1900000001).accepted(),
                     "Validator stake update failed.");
    check();
    requireCondition(registry.rotateValidatorKey(
                         a.validatorAddress(), c, 1900000002).success(),
                     "Validator key rotation failed.");
    check();
    const auto* cEntry = registry.entryForAddress(c.validatorAddress());
    requireCondition(cEntry && SparseMerkleTree::verifyProof(
                         StateRootCalculator::addressKey(c.validatorAddress()),
                         StateRootCalculator::validatorLeafHash(*cEntry),
                         registry.stateRoot(),
                         StateRootCalculator::validatorInclusionProof(
                             registry, c.validatorAddress())),
                     "Rotated validator proof failed.");
    requireCondition(!StateRootCalculator::validatorInclusionProof(
                         registry, a.validatorAddress()).isValid(),
                     "Old validator key still has an inclusion proof.");
    const auto stakeRoot = registry.stateRoot();
    requireCondition(registry.deactivateValidator(
                         c.validatorAddress(), 1900000003).success(),
                     "Validator lifecycle update failed.");
    requireCondition(registry.stateRoot() == stakeRoot,
                     "Status-only change altered stake-domain commitment.");
    check();
    requireCondition(snapshot.stateRoot() == oldRoot &&
                         registry.stateRoot() != oldRoot,
                     "Validator snapshot was not independent.");
}

void testDomainCacheMatchesCanonicalTree() {
    using namespace nodo::core;
    AccountStateView accounts;
    accounts.putAccount(account("a", 10, 1));
    StateDomains domains;
    std::map<std::string, std::string> values;
    const auto check = [&] {
        std::vector<std::string> leaves;
        const auto append = [&](const std::string& name, const std::string& bytes) {
            nodo::serialization::CanonicalWriter writer;
            writer.writeString(name);
            writer.writeString(bytes);
            leaves.push_back(writer.byteString());
        };
        append("accounts", accounts.stateRoot().toBytes());
        for (const auto& [name, bytes] : values) {
            append(name, bytes);
        }
        requireCondition(domains.values() == values &&
            StateRootCalculator::calculateProtocolStateRoot(accounts, domains) ==
                MerkleTree::buildRoot(MerkleKind::STATE_DOMAIN, leaves),
            "Cached domains diverged from the full canonical tree.");
    };
    const auto set = [&](const std::string& name, const std::string& bytes) {
        values[name] = bytes;
        domains.set(name, bytes);
        check();
    };
    set("staking", "shared");
    const auto original = domains;
    const auto oldLeaf = original.entries().at("staking");
    set("supply", "shared");
    set("burns", "shared");
    set("slashing", "shared");
    requireCondition(domains.entries().at("staking").bytes == oldLeaf.bytes &&
                     domains.entries().at("staking").leafHash != oldLeaf.leafHash,
                     "Reindexing must reuse bytes and recompute the shifted leaf.");
    set("staking", std::string("new\0bytes", 9));
    requireCondition(original.entries().at("staking").leafHash == oldLeaf.leafHash &&
                     *original.entries().at("staking").bytes == "shared",
                     "A domain replacement changed an older version.");
    StateDomains renamed;
    renamed.set("supply", "shared");
    requireCondition(renamed.entries().at("supply").leafHash != oldLeaf.leafHash,
                     "A same-index leaf must bind the domain name.");
    for (const std::string name : {"", "accounts", "staking"}) {
        auto invalid = domains;
        invalid.set(name, name == "staking" ? "" : "value");
        requireCondition(!StateRootCalculator::calculateProtocolStateRoot(accounts, invalid),
                         "Invalid domain was committed.");
    }
}

} // namespace

int main() {
    try {
        testOrderIndependentRoot();
        testBalanceChangesRoot();
        testNonceChangesRoot();
        testExtraAccountChangesRoot();
        testEmptyRootIsExplicit();
        testIncrementalAccountMutations();
        testIncrementalValidatorMutations();
        testDomainCacheMatchesCanonicalTree();

        std::cout << "Nodo state root calculator tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo state root calculator tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
