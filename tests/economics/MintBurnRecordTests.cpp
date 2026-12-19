#include "economics/BurnRecord.hpp"
#include "economics/MintRecord.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <stdexcept>
#include <string>

namespace {

// ---- MintRecord tests ----

nodo::economics::MintRecord validMint() {
    return nodo::economics::MintRecord(
        nodo::test::testHash("mint-001"),
        nodo::test::testHash("auth-genesis-001"),
        "nodo1recipient001",
        nodo::utils::Amount::fromRawUnits(500),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        1,
        10,
        nodo::test::testHash("block-hash-abcdef"),
        1900000001
    );
}

void testValidMintRecordIsValid() {
    const auto mint = validMint();
    assert(mint.isValid());
    assert(mint.rejectionReason().empty());
    assert(mint.id() == nodo::test::testHash("mint-001"));
    assert(mint.authorizationId() == nodo::test::testHash("auth-genesis-001"));
    assert(mint.recipientAddress() == "nodo1recipient001");
    assert(mint.amount() == nodo::utils::Amount::fromRawUnits(500));
    assert(mint.reason() == nodo::economics::MintReason::GENESIS_ALLOCATION);
}

void testMintWithZeroAmountIsInvalid() {
    const nodo::economics::MintRecord mint(
        nodo::test::testHash("mint-zero"),
        nodo::test::testHash("auth-001"),
        "nodo1recipient001",
        nodo::utils::Amount::fromRawUnits(0),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        1, 10, nodo::test::testHash("block-hash"), 1900000001
    );
    assert(!mint.isValid());
    assert(!mint.rejectionReason().empty());
}

void testMintWithEmptyIdIsInvalid() {
    const nodo::economics::MintRecord mint(
        nodo::crypto::Hash256(),
        nodo::test::testHash("auth-001"),
        "nodo1recipient001",
        nodo::utils::Amount::fromRawUnits(100),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        1, 10, nodo::test::testHash("block-hash"), 1900000001
    );
    assert(!mint.isValid());
}

void testMintWithEmptyAuthorizationIdIsInvalid() {
    const nodo::economics::MintRecord mint(
        nodo::test::testHash("mint-no-auth"),
        nodo::crypto::Hash256(),
        "nodo1recipient001",
        nodo::utils::Amount::fromRawUnits(100),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        1, 10, nodo::test::testHash("block-hash"), 1900000001
    );
    assert(!mint.isValid());
    assert(mint.rejectionReason().find("authorizationId") != std::string::npos);
}

void testMintWithEmptyRecipientIsInvalid() {
    const nodo::economics::MintRecord mint(
        nodo::test::testHash("mint-002"),
        nodo::test::testHash("auth-002"),
        "",
        nodo::utils::Amount::fromRawUnits(100),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        1, 10, nodo::test::testHash("block-hash"), 1900000001
    );
    assert(!mint.isValid());
}

void testMintWithEmptySourceBlockHashIsInvalid() {
    const nodo::economics::MintRecord mint(
        nodo::test::testHash("mint-003"),
        nodo::test::testHash("auth-003"),
        "nodo1recipient001",
        nodo::utils::Amount::fromRawUnits(100),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        1, 10, nodo::crypto::Hash256(), 1900000001
    );
    assert(!mint.isValid());
}

void testMintSerializationIncludesAuthorizationId() {
    const auto mint = validMint();
    const std::string s = mint.encode();
    assert(!s.empty());
    assert(s.find(nodo::test::testHash("auth-genesis-001").toBytes()) != std::string::npos);
    assert(s.find(nodo::test::testHash("mint-001").toBytes()) != std::string::npos);
    assert(s.find("nodo1recipient001") != std::string::npos);
}

void testMintReasonRoundtrip() {
    assert(nodo::economics::mintReasonToString(
               nodo::economics::MintReason::GENESIS_ALLOCATION) == "GENESIS_ALLOCATION");
    assert(nodo::economics::mintReasonFromString("GENESIS_ALLOCATION") ==
           nodo::economics::MintReason::GENESIS_ALLOCATION);
    assert(nodo::economics::mintReasonToString(
               nodo::economics::MintReason::NETWORK_DEFENSE_REWARD) == "NETWORK_DEFENSE_REWARD");
}

// ---- BurnRecord tests ----

nodo::economics::BurnRecord validBurn() {
    return nodo::economics::BurnRecord(
        nodo::test::testHash("burn-001"),
        10,
        1,
        "nodo1sender001",
        nodo::utils::Amount::fromRawUnits(100),
        nodo::economics::BurnType::FEE_BURN
    );
}

void testValidBurnRecordIsValid() {
    const auto burn = validBurn();
    assert(burn.isValid());
    assert(burn.rejectionReason().empty());
    assert(burn.burnId() == nodo::test::testHash("burn-001"));
    assert(burn.sourceAddress() == "nodo1sender001");
    assert(burn.amount() == nodo::utils::Amount::fromRawUnits(100));
    assert(burn.burnType() == nodo::economics::BurnType::FEE_BURN);
}

void testBurnWithEmptyIdIsInvalid() {
    const nodo::economics::BurnRecord burn(
        nodo::crypto::Hash256(), 10, 1, "nodo1sender001",
        nodo::utils::Amount::fromRawUnits(100), nodo::economics::BurnType::FEE_BURN
    );
    assert(!burn.isValid());
    assert(!burn.rejectionReason().empty());
}

void testBurnWithZeroAmountIsInvalid() {
    const nodo::economics::BurnRecord burn(
        nodo::test::testHash("burn-z"), 10, 1, "nodo1sender001",
        nodo::utils::Amount::fromRawUnits(0), nodo::economics::BurnType::FEE_BURN
    );
    assert(!burn.isValid());
}

void testBurnWithEmptySourceIsInvalid() {
    const nodo::economics::BurnRecord burn(
        nodo::test::testHash("burn-002"), 10, 1, "",
        nodo::utils::Amount::fromRawUnits(100), nodo::economics::BurnType::FEE_BURN
    );
    assert(!burn.isValid());
}

void testBurnWithUnknownTypeIsInvalid() {
    const nodo::economics::BurnRecord burn(
        nodo::test::testHash("burn-003"), 10, 1, "nodo1sender001",
        nodo::utils::Amount::fromRawUnits(100), static_cast<nodo::economics::BurnType>(255)
    );
    assert(!burn.isValid());
}

void testBurnTypeRoundtrip() {
    assert(nodo::economics::burnTypeToString(nodo::economics::BurnType::FEE_BURN) == "FEE_BURN");
    assert(nodo::economics::burnTypeFromString("SLASH_BURN") == nodo::economics::BurnType::SLASH_BURN);
    assert(nodo::economics::burnTypeToString(nodo::economics::BurnType::PENALTY_BURN) == "PENALTY_BURN");
    assert(nodo::economics::burnTypeToString(
               nodo::economics::BurnType::GOVERNANCE_DEPOSIT_BURN) == "GOVERNANCE_DEPOSIT_BURN");
    assert(nodo::economics::burnTypeToString(
               nodo::economics::BurnType::VOLUNTARY_BURN) == "VOLUNTARY_BURN");
}

void testBurnTypeFromStringUnknownThrows() {
    bool threw = false;
    try {
        nodo::economics::burnTypeFromString("UNKNOWN_TYPE");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
}

void testBurnSerializationContainsKeyFields() {
    const auto burn = validBurn();
    const std::string s = burn.encode();
    assert(!s.empty());
    assert(s.find(nodo::test::testHash("burn-001").toBytes()) != std::string::npos);
    assert(s.find("nodo1sender001") != std::string::npos);
    // Historical tokens are fixed bytes derived exclusively from the type.
    assert(s.find("fee burn") != std::string::npos);
    assert(nodo::economics::BurnRecord::decode(s).encode() == s);
    auto renamed = s;
    renamed[renamed.find("fee burn")] = 'F';
    auto mistyped = s;
    mistyped.back() = static_cast<char>(nodo::economics::BurnType::VOLUNTARY_BURN);
    for (const auto& altered : {renamed, mistyped}) {
        bool rejected = false;
        try {
            (void)nodo::economics::BurnRecord::decode(altered);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        assert(rejected);
    }
}

} // namespace

int main() {
    testValidMintRecordIsValid();
    testMintWithZeroAmountIsInvalid();
    testMintWithEmptyIdIsInvalid();
    testMintWithEmptyAuthorizationIdIsInvalid();
    testMintWithEmptyRecipientIsInvalid();
    testMintWithEmptySourceBlockHashIsInvalid();
    testMintSerializationIncludesAuthorizationId();
    testMintReasonRoundtrip();

    testValidBurnRecordIsValid();
    testBurnWithEmptyIdIsInvalid();
    testBurnWithZeroAmountIsInvalid();
    testBurnWithEmptySourceIsInvalid();
    testBurnWithUnknownTypeIsInvalid();
    testBurnTypeRoundtrip();
    testBurnTypeFromStringUnknownThrows();
    testBurnSerializationContainsKeyFields();
    return 0;
}
