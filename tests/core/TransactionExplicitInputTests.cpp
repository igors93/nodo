#include "core/CoinLot.hpp"
#include "core/CoinLotRegistry.hpp"
#include "core/CoinLotTransactionValidator.hpp"
#include "core/CoinLotTransferPlan.hpp"
#include "core/State.hpp"
#include "core/Transaction.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::core::CoinLot;
using nodo::core::CoinLotRegistry;
using nodo::core::CoinLotStatus;
using nodo::core::CoinLotTransactionValidator;
using nodo::core::CoinLotTransferPlan;
using nodo::core::State;
using nodo::core::Transaction;
using nodo::core::TransactionType;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& failureMessage
) {
    if (!condition) {
        throw std::runtime_error(failureMessage);
    }
}

CoinLot makeLot(
    const std::string& id,
    const std::string& origin,
    const std::string& owner,
    std::int64_t wholeNodo,
    CoinLotStatus status = CoinLotStatus::AVAILABLE
) {
    return CoinLot(
        nodo::test::testHash(id),
        nodo::test::testHash(origin),
        owner,
        Amount::fromNodo(wholeNodo),
        status,
        1,
        0,
        kTimestamp
    );
}

Transaction makeExplicitTransfer(
    const std::vector<nodo::crypto::Hash256>& inputLotIds
) {
    return Transaction(
        TransactionType::TRANSFER,
        "nodo1igor",
        "nodo1ana",
        Amount::fromNodo(30),
        Amount::fromNodo(2),
        1,
        kTimestamp,
        inputLotIds
    );
}

CoinLotRegistry sampleRegistry() {
    CoinLotRegistry registry;

    registry.addLot(
        makeLot(
            "lot-a",
            "origin-a",
            "nodo1igor",
            20
        )
    );

    registry.addLot(
        makeLot(
            "lot-b",
            "origin-b",
            "nodo1igor",
            20
        )
    );

    registry.addLot(
        makeLot(
            "lot-c",
            "origin-c",
            "nodo1igor",
            100
        )
    );

    registry.addLot(
        makeLot(
            "lot-wrong-owner",
            "origin-d",
            "nodo1other",
            50
        )
    );

    return registry;
}

std::vector<nodo::crypto::Hash256> sortedLots(
    std::vector<nodo::crypto::Hash256> lots
) {
    std::sort(lots.begin(), lots.end());
    return lots;
}

void testExplicitInputsArePartOfTransactionIdentity() {
    const std::vector<nodo::crypto::Hash256> canonicalPair =
        sortedLots({nodo::test::testHash("lot-a"), nodo::test::testHash("lot-b")});
    const Transaction first =
        makeExplicitTransfer(canonicalPair);

    const Transaction differentInputs =
        makeExplicitTransfer(
            sortedLots({nodo::test::testHash("lot-a"), nodo::test::testHash("lot-c")})
        );

    bool unsortedRejected = false;
    try {
        (void)makeExplicitTransfer({canonicalPair[1], canonicalPair[0]});
    } catch (const std::invalid_argument&) {
        unsortedRejected = true;
    }

    requireCondition(
        unsortedRejected,
        "Non-canonical unsorted explicit input lot order must be rejected."
    );

    requireCondition(
        first.hasExplicitInputCoinLotIds(),
        "Explicit transaction should report input lots."
    );

    requireCondition(
        first.id() != differentInputs.id(),
        "Changing explicit input lots should change transaction id."
    );

    requireCondition(
        first.signingPayload().find(canonicalPair[0].toBytes()) != std::string::npos &&
        first.signingPayload().find(canonicalPair[1].toBytes()) != std::string::npos,
        "Signing payload should commit raw binary explicit input lots."
    );

    const Transaction loaded =
        Transaction::decode(
            first.encode()
        );

    requireCondition(
        loaded.id() == first.id(),
        "Deserialized explicit-input transaction id mismatch."
    );

    requireCondition(
        loaded.inputCoinLotIds().size() == 2U,
        "Deserialized explicit-input transaction input count mismatch."
    );

    requireCondition(
        loaded.inputCoinLotIds() == canonicalPair,
        "Deserialized explicit-input transaction input order mismatch."
    );
}

void testAutomaticInputTransactionRoundTrip() {
    const Transaction automaticInputs(
        TransactionType::TRANSFER,
        "nodo1igor",
        "nodo1ana",
        Amount::fromNodo(10),
        Amount::fromNodo(1),
        1,
        kTimestamp
    );

    requireCondition(
        !automaticInputs.hasExplicitInputCoinLotIds(),
        "Automatic-input transaction should not declare explicit lots."
    );

    requireCondition(
        automaticInputs.signingPayload().find("inputLots=") == std::string::npos,
        "Automatic-input transaction payload should not add an empty lot list."
    );

    const Transaction loaded =
        Transaction::decode(
            automaticInputs.encode()
        );

    requireCondition(
        loaded.id() == automaticInputs.id(),
        "Automatic-input transaction id changed after round-trip."
    );

    requireCondition(
        loaded.signingPayload() == automaticInputs.signingPayload(),
        "Automatic-input transaction payload changed after round-trip."
    );
}

void testExplicitInputsAreValidatedAndUsedOnly() {
    CoinLotRegistry registry =
        sampleRegistry();

    const Transaction transaction =
        makeExplicitTransfer(
            sortedLots({nodo::test::testHash("lot-a"), nodo::test::testHash("lot-b")})
        );

    const CoinLotTransferPlan plan =
        CoinLotTransactionValidator::buildTransferPlan(
            transaction,
            registry,
            2
        );

    requireCondition(
        plan.isValid(),
        "Explicit input transfer plan should be valid."
    );

    requireCondition(
        plan.inputLotIds().size() == 2U,
        "Explicit transfer plan should use exactly declared input lots."
    );

    requireCondition(
        plan.totalInputAmount() == Amount::fromNodo(40),
        "Explicit transfer should collect only declared inputs."
    );

    requireCondition(
        plan.changeAmount() == Amount::fromNodo(8),
        "Explicit transfer change is wrong."
    );

    CoinLotTransactionValidator::applyTransfer(
        registry,
        transaction,
        2
    );

    requireCondition(
        registry.lot(nodo::test::testHash("lot-a")).isSpent(),
        "Explicit input lot-a should be spent."
    );

    requireCondition(
        registry.lot(nodo::test::testHash("lot-b")).isSpent(),
        "Explicit input lot-b should be spent."
    );

    requireCondition(
        registry.lot(nodo::test::testHash("lot-c")).isAvailable(),
        "Undeclared spendable lot-c must not be touched."
    );

    requireCondition(
        registry.availableBalanceForOwner("nodo1ana") == Amount::fromNodo(30),
        "Recipient balance is wrong after explicit transfer."
    );

    requireCondition(
        registry.availableBalanceForOwner(State::feePoolAddress()) == Amount::fromNodo(2),
        "Fee pool balance is wrong after explicit transfer."
    );

    requireCondition(
        registry.availableBalanceForOwner("nodo1igor") == Amount::fromNodo(108),
        "Sender remaining balance is wrong after explicit transfer."
    );
}

void testExplicitInputsRejectSilentInputSubstitution() {
    CoinLotRegistry registry =
        sampleRegistry();

    const Transaction transaction =
        makeExplicitTransfer(
            {nodo::test::testHash("lot-a")}
        );

    requireCondition(
        !CoinLotTransactionValidator::validateTransferTransaction(
            transaction,
            registry
        ).success(),
        "Explicit transfer should reject insufficient declared inputs even when other funds exist."
    );

    requireCondition(
        registry.lot(nodo::test::testHash("lot-c")).isAvailable(),
        "Validator must not substitute undeclared lot-c."
    );
}

void testExplicitInputsRejectUnsafeOrInvalidLots() {
    bool duplicateRejected = false;

    try {
        (void)makeExplicitTransfer(
            {nodo::test::testHash("lot-a"), nodo::test::testHash("lot-a")}
        );
    } catch (const std::exception&) {
        duplicateRejected = true;
    }

    requireCondition(
        duplicateRejected,
        "Duplicate explicit input ids should be rejected by Transaction."
    );

    bool unsafeRejected = false;

    try {
        (void)makeExplicitTransfer(
            {nodo::crypto::Hash256()}
        );
    } catch (const std::exception&) {
        unsafeRejected = true;
    }

    requireCondition(
        unsafeRejected,
        "An all-zero explicit input id should be rejected by Transaction."
    );

    CoinLotRegistry registry =
        sampleRegistry();

    requireCondition(
        !CoinLotTransactionValidator::validateTransferTransaction(
            makeExplicitTransfer(
            {nodo::test::testHash("missing-lot")}
        ),
            registry
        ).success(),
        "Missing explicit input lot should be rejected."
    );

    requireCondition(
        !CoinLotTransactionValidator::validateTransferTransaction(
            makeExplicitTransfer(
            {nodo::test::testHash("lot-wrong-owner")}
        ),
            registry
        ).success(),
        "Wrong-owner explicit input lot should be rejected."
    );
}

void testAutomaticInputSelectionWorksWithoutDeclaredLots() {
    CoinLotRegistry registry =
        sampleRegistry();

    const Transaction legacy(
        TransactionType::TRANSFER,
        "nodo1igor",
        "nodo1ana",
        Amount::fromNodo(30),
        Amount::fromNodo(2),
        1,
        kTimestamp
    );

    const CoinLotTransferPlan plan =
        CoinLotTransactionValidator::buildTransferPlan(
            legacy,
            registry,
            2
        );

    requireCondition(
        plan.isValid(),
        "Legacy automatic-input transfer plan should remain valid."
    );

    requireCondition(
        !plan.inputLotIds().empty() &&
        plan.totalInputAmount() >= Amount::fromNodo(32) &&
        plan.changeAmount() == plan.totalInputAmount() - Amount::fromNodo(32),
        "Legacy transfer should deterministically pick enough input lots in Hash256 order."
    );

    const CoinLotTransferPlan secondPlan =
        CoinLotTransactionValidator::buildTransferPlan(
            legacy,
            registry,
            2
        );
    requireCondition(
        secondPlan.inputLotIds() == plan.inputLotIds() &&
        secondPlan.totalInputAmount() == plan.totalInputAmount(),
        "Legacy automatic transfer selection must be deterministic."
    );
}

} // namespace

int main() {
    try {
        testExplicitInputsArePartOfTransactionIdentity();
        testAutomaticInputTransactionRoundTrip();
        testExplicitInputsAreValidatedAndUsedOnly();
        testExplicitInputsRejectSilentInputSubstitution();
        testExplicitInputsRejectUnsafeOrInvalidLots();
        testAutomaticInputSelectionWorksWithoutDeclaredLots();

        std::cout << "Nodo explicit transaction input tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo explicit transaction input tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
