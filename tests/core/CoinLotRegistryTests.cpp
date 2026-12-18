#include "core/CoinLot.hpp"
#include "core/CoinLotRegistry.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::core::CoinLot;
using nodo::core::CoinLotRegistry;
using nodo::core::CoinLotStatus;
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

void testRegistryAddsAndVerifiesLots() {
    CoinLotRegistry registry;

    const CoinLot lot =
        makeLot(
            "lot-1",
            "origin-1",
            "nodo1owner",
            10
        );

    registry.addLot(lot);

    requireCondition(
        registry.size() == 1U,
        "Registry should contain one lot."
    );

    requireCondition(
        registry.hasLot(nodo::test::testHash("lot-1")),
        "Registry should find inserted lot."
    );

    requireCondition(
        registry.verifyExists(nodo::test::testHash("lot-1")).success(),
        "Existing lot should verify."
    );

    requireCondition(
        registry.verifySpendable(nodo::test::testHash("lot-1"), "nodo1owner").success(),
        "Owner should be able to verify spendable lot."
    );

    requireCondition(
        !registry.verifySpendable(nodo::test::testHash("lot-1"), "nodo1wrong").success(),
        "Wrong owner should not verify spendable lot."
    );

    requireCondition(
        registry.verifyExactSpend(
            nodo::test::testHash("lot-1"),
            "nodo1owner",
            Amount::fromNodo(10)
        ).success(),
        "Exact amount should verify."
    );

    requireCondition(
        !registry.verifyExactSpend(
            nodo::test::testHash("lot-1"),
            "nodo1owner",
            Amount::fromNodo(9)
        ).success(),
        "Wrong amount should not verify."
    );
}

void testDuplicateLotsAreRejected() {
    CoinLotRegistry registry;

    registry.addLot(
        makeLot(
            "duplicate-lot",
            "origin",
            "nodo1owner",
            5
        )
    );

    bool rejected = false;

    try {
        registry.addLot(
            makeLot(
                "duplicate-lot",
                "origin",
                "nodo1owner",
                5
            )
        );
    } catch (const std::exception&) {
        rejected = true;
    }

    requireCondition(
        rejected,
        "Registry accepted duplicate lot id."
    );
}

void testConsumeLotAndCreateOutputs() {
    CoinLotRegistry registry;

    registry.addLot(
        makeLot(
            "input-lot",
            "origin-input",
            "nodo1igor",
            50
        )
    );

    const std::vector<CoinLot> outputs = {
        makeLot(
            "recipient-lot",
            "input-lot",
            "nodo1ana",
            20
        ),
        makeLot(
            "change-lot",
            "input-lot",
            "nodo1igor",
            29
        ),
        makeLot(
            "fee-lot",
            "input-lot",
            "nodo1fee",
            1
        )
    };

    registry.consumeLotAndCreateOutputs(
        nodo::test::testHash("input-lot"),
        "nodo1igor",
        outputs
    );

    requireCondition(
        registry.lot(nodo::test::testHash("input-lot")).isSpent(),
        "Input lot should be marked spent."
    );

    requireCondition(
        registry.lot(nodo::test::testHash("recipient-lot")).isAvailable(),
        "Recipient output lot should be available."
    );

    requireCondition(
        registry.availableBalanceForOwner("nodo1ana") == Amount::fromNodo(20),
        "Recipient available balance is wrong."
    );

    requireCondition(
        registry.availableBalanceForOwner("nodo1igor") == Amount::fromNodo(29),
        "Change balance is wrong."
    );

    requireCondition(
        registry.totalAvailableAmount() == Amount::fromNodo(50),
        "Total available output amount is wrong."
    );

    requireCondition(
        registry.totalSpentAmount() == Amount::fromNodo(50),
        "Total spent amount is wrong."
    );

    bool doubleSpendRejected = false;

    try {
        registry.markSpent(
            nodo::test::testHash("input-lot"),
            "nodo1igor"
        );
    } catch (const std::exception&) {
        doubleSpendRejected = true;
    }

    requireCondition(
        doubleSpendRejected,
        "Registry allowed double spend of spent input lot."
    );
}

void testInvalidSplitIsRejected() {
    CoinLotRegistry registry;

    registry.addLot(
        makeLot(
            "input-lot",
            "origin-input",
            "nodo1igor",
            50
        )
    );

    const std::vector<CoinLot> badOutputs = {
        makeLot(
            "recipient-lot",
            "input-lot",
            "nodo1ana",
            20
        ),
        makeLot(
            "change-lot",
            "input-lot",
            "nodo1igor",
            20
        )
    };

    bool rejected = false;

    try {
        registry.consumeLotAndCreateOutputs(
            nodo::test::testHash("input-lot"),
            "nodo1igor",
            badOutputs
        );
    } catch (const std::exception&) {
        rejected = true;
    }

    requireCondition(
        rejected,
        "Registry accepted output sum that did not match input amount."
    );

    requireCondition(
        registry.lot(nodo::test::testHash("input-lot")).isAvailable(),
        "Input lot should remain available after failed split."
    );
}

void testLockedAndSlashedLotsAreNotSpendable() {
    CoinLotRegistry registry;

    registry.addLot(
        makeLot(
            "lock-lot",
            "origin-lock",
            "nodo1owner",
            10
        )
    );

    registry.lockForSecurity(
        nodo::test::testHash("lock-lot"),
        "nodo1owner",
        100
    );

    requireCondition(
        registry.lot(nodo::test::testHash("lock-lot")).isLockedForSecurity(),
        "Lot should be locked for security."
    );

    requireCondition(
        !registry.verifySpendable(nodo::test::testHash("lock-lot"), "nodo1owner").success(),
        "Locked lot should not be spendable."
    );

    requireCondition(
        registry.lockedBalanceForOwner("nodo1owner") == Amount::fromNodo(10),
        "Locked balance is wrong."
    );

    registry.unlockIfMature(
        nodo::test::testHash("lock-lot"),
        100
    );

    requireCondition(
        registry.lot(nodo::test::testHash("lock-lot")).isAvailable(),
        "Mature locked lot should unlock."
    );

    registry.markSlashed(nodo::test::testHash("lock-lot"));

    requireCondition(
        registry.lot(nodo::test::testHash("lock-lot")).isSlashed(),
        "Lot should be slashed."
    );

    requireCondition(
        !registry.verifySpendable(nodo::test::testHash("lock-lot"), "nodo1owner").success(),
        "Slashed lot should not be spendable."
    );
}

} // namespace

int main() {
    try {
        testRegistryAddsAndVerifiesLots();
        testDuplicateLotsAreRejected();
        testConsumeLotAndCreateOutputs();
        testInvalidSplitIsRejected();
        testLockedAndSlashedLotsAreNotSpendable();

        std::cout << "Nodo coin lot registry tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo coin lot registry tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
