#include "../common/HashTestSupport.hpp"
#include "economics/MonetaryFirewall.hpp"

#include <cassert>
#include <string>
#include <vector>

namespace {

const std::string kPolicyVersion = "NODO_MONETARY_POLICY_V1";
const std::string kChainId = "nodo-testnet-1";

nodo::economics::MonetaryPolicy testPolicy() {
    return nodo::economics::MonetaryPolicy::localnetDefault(
        kChainId, nodo::utils::Amount::fromRawUnits(1000000)
    );
}

nodo::economics::MintAuthorization makeAuth(
    const std::string& authId,
    std::uint64_t epoch,
    std::uint64_t expiresAtEpoch,
    std::int64_t maxRawUnits
) {
    return nodo::economics::MintAuthorization(
        nodo::test::testHash(authId),
        kPolicyVersion,
        epoch,
        expiresAtEpoch,
        nodo::utils::Amount::fromRawUnits(maxRawUnits),
        "test authorization",
        "GENESIS_COMMITTEE"
    );
}

// blockIndex and blockHash must match the SupplyDelta this mint belongs to.
nodo::economics::MintRecord makeMint(
    const std::string& mintId,
    const std::string& authId,
    std::int64_t rawUnits,
    std::uint64_t epoch = 1,
    std::uint64_t blockIndex = 5,
    const std::string& blockHash = "block-hash-test"
) {
    return nodo::economics::MintRecord(
        nodo::test::testHash(mintId),
        nodo::test::testHash(authId),
        "nodo1recipient001",
        nodo::utils::Amount::fromRawUnits(rawUnits),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        epoch, blockIndex, nodo::test::testHash(blockHash), 1900000001
    );
}

nodo::economics::BurnRecord makeBurn(
    const std::string& burnId,
    std::int64_t rawUnits,
    std::uint64_t blockHeight = 5
) {
    return nodo::economics::BurnRecord(
        nodo::test::testHash(burnId), blockHeight, 1, "nodo1sender001",
        nodo::utils::Amount::fromRawUnits(rawUnits),
        "fee", nodo::economics::BurnType::FEE_BURN
    );
}

nodo::economics::SupplyDelta noOpDelta(
    nodo::utils::Amount supply,
    std::uint64_t epoch = 1
) {
    return nodo::economics::SupplyDelta::noOp(1, nodo::test::testHash("block-hash-A"), epoch, supply);
}

// ---- Tests ----

void testValidNoOpDeltaPasses() {
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        noOpDelta(nodo::utils::Amount::fromRawUnits(1000)),
        {}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(result.isAccepted());
    assert(result.status() == nodo::economics::MonetaryFirewallStatus::ACCEPTED);
    assert(result.reason().empty());
}

void testValidBurnOnlyDeltaPasses() {
    // Burn has blockHeight=5, epoch=1 — matches delta(5, "block-hash-B", 1).
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-B"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(50),
        nodo::utils::Amount::fromRawUnits(950),
        {},
        {makeBurn("burn-001", 50)}
    );
    const nodo::economics::MonetaryFirewallContext ctx(testPolicy(), delta, {});
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(result.isAccepted());
}

void testValidAuthorizedMintPasses() {
    // Mint must match delta: epoch=1, blockIndex=5, blockHash="block-hash-C".
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-C"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(500),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1500),
        {makeMint("mint-001", "auth-001", 500, 1, 5, "block-hash-C")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        delta,
        {makeAuth("auth-001", 1, 10, 1000)}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(result.isAccepted());
}

void testInvalidPolicyRejected() {
    const nodo::economics::MonetaryPolicy invalidPolicy;  // default, empty
    const nodo::economics::MonetaryFirewallContext ctx(
        invalidPolicy, noOpDelta(nodo::utils::Amount::fromRawUnits(1000)), {}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() == nodo::economics::MonetaryFirewallStatus::INVALID_POLICY);
}

void testInvalidSupplyDeltaRejected() {
    // Delta with empty block hash is invalid.
    const nodo::economics::SupplyDelta badDelta(
        1, nodo::crypto::Hash256(), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1000),
        {}, {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(testPolicy(), badDelta, {});
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() == nodo::economics::MonetaryFirewallStatus::INVALID_SUPPLY_DELTA);
}

void testMintWithUnknownAuthorizationIdRejected() {
    // Mint matches delta block/epoch so the firewall reaches its auth check.
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-D"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(100),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1100),
        {makeMint("mint-001", "unknown-auth", 100, 1, 5, "block-hash-D")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(testPolicy(), delta, {});
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() == nodo::economics::MonetaryFirewallStatus::UNAUTHORIZED_MINT);
    assert(result.reason().find(nodo::test::testHash("unknown-auth").toHex()) != std::string::npos);
}

void testMintWithExpiredAuthorizationRejected() {
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-E"), 5,  // epoch 5
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(100),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1100),
        {makeMint("mint-001", "auth-expired", 100, 5, 5, "block-hash-E")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        delta,
        {makeAuth("auth-expired", 1, 3, 1000)}  // expired at epoch 3
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() == nodo::economics::MonetaryFirewallStatus::EXPIRED_MINT_AUTHORIZATION);
}

void testMintWithInvalidAuthorizationRejected() {
    // Auth with zero amount is invalid.
    const nodo::economics::MintAuthorization badAuth(
        nodo::test::testHash("auth-bad"), kPolicyVersion, 1, 10,
        nodo::utils::Amount::fromRawUnits(0),  // invalid: zero amount
        "reason", "approver"
    );
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-F"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(100),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1100),
        {makeMint("mint-001", "auth-bad", 100, 1, 5, "block-hash-F")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(testPolicy(), delta, {badAuth});
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() == nodo::economics::MonetaryFirewallStatus::UNAUTHORIZED_MINT);
}

void testMintPolicyVersionMismatchRejected() {
    const nodo::economics::MintAuthorization wrongVersionAuth(
        nodo::test::testHash("auth-wrong-version"), "WRONG_POLICY_V99", 1, 10,
        nodo::utils::Amount::fromRawUnits(1000), "reason", "approver"
    );
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-G"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(100),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1100),
        {makeMint("mint-001", "auth-wrong-version", 100, 1, 5, "block-hash-G")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(), delta, {wrongVersionAuth}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() ==
           nodo::economics::MonetaryFirewallStatus::MINT_POLICY_VERSION_MISMATCH);
}

void testMintAmountExceedingAuthorizationRejected() {
    // Auth allows max 200, but mint is for 300.
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-H"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(300),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1300),
        {makeMint("mint-001", "auth-limited", 300, 1, 5, "block-hash-H")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        delta,
        {makeAuth("auth-limited", 1, 10, 200)}  // max 200
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() ==
           nodo::economics::MonetaryFirewallStatus::MINT_AMOUNT_EXCEEDS_AUTHORIZATION);
}

void testMultipleMintsSameAuthWithinLimitPass() {
    // Two mints of 100 each = 200 total, auth allows 300.
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-I"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(200),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1200),
        {
            makeMint("mint-001", "auth-shared", 100, 1, 5, "block-hash-I"),
            makeMint("mint-002", "auth-shared", 100, 1, 5, "block-hash-I")
        },
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        delta,
        {makeAuth("auth-shared", 1, 10, 300)}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(result.isAccepted());
}

void testMultipleMintsSameAuthExceedingLimitFail() {
    // Two mints of 200 each = 400 total, auth allows 300.
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-J"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(400),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1400),
        {
            makeMint("mint-001", "auth-shared", 200, 1, 5, "block-hash-J"),
            makeMint("mint-002", "auth-shared", 200, 1, 5, "block-hash-J")
        },
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        delta,
        {makeAuth("auth-shared", 1, 10, 300)}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() ==
           nodo::economics::MonetaryFirewallStatus::MINT_AMOUNT_EXCEEDS_AUTHORIZATION);
}

void testDuplicateAuthorizationIdsRejected() {
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-K"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(100),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(1100),
        {makeMint("mint-001", "auth-dup", 100, 1, 5, "block-hash-K")},
        {}
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        delta,
        {
            makeAuth("auth-dup", 1, 10, 200),
            makeAuth("auth-dup", 1, 10, 200)  // duplicate
        }
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(!result.isAccepted());
    assert(result.status() ==
           nodo::economics::MonetaryFirewallStatus::DUPLICATE_MINT_AUTHORIZATION);
}

// Item 2: unused invalid authorizations must not break burn-only or no-op deltas.

void testUnusedInvalidAuthorizationDoesNotBreakBurnOnlyDelta() {
    // An invalid authorization (zero amount) is in the list, but no mints exist.
    // The firewall accepts early at step 3 (no mints).
    const nodo::economics::MintAuthorization unusedBadAuth(
        nodo::test::testHash("auth-unused-bad"), kPolicyVersion, 1, 10,
        nodo::utils::Amount::fromRawUnits(0),  // invalid: zero amount
        "reason", "approver"
    );
    const nodo::economics::SupplyDelta delta(
        5, nodo::test::testHash("block-hash-burn-only"), 1,
        nodo::utils::Amount::fromRawUnits(1000),
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(50),
        nodo::utils::Amount::fromRawUnits(950),
        {},
        {makeBurn("burn-only-001", 50)}
    );
    const nodo::economics::MonetaryFirewallContext ctx(testPolicy(), delta, {unusedBadAuth});
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(result.isAccepted());
}

void testUnusedInvalidAuthorizationDoesNotBreakNoOpDelta() {
    // An invalid authorization is in the list, but the delta is a no-op.
    const nodo::economics::MintAuthorization unusedBadAuth(
        nodo::test::testHash("auth-unused-noop"), kPolicyVersion, 1, 10,
        nodo::utils::Amount::fromRawUnits(0),
        "reason", "approver"
    );
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        noOpDelta(nodo::utils::Amount::fromRawUnits(1000)),
        {unusedBadAuth}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    assert(result.isAccepted());
}

void testStatusToString() {
    assert(nodo::economics::monetaryFirewallStatusToString(
               nodo::economics::MonetaryFirewallStatus::ACCEPTED) == "ACCEPTED");
    assert(nodo::economics::monetaryFirewallStatusToString(
               nodo::economics::MonetaryFirewallStatus::UNAUTHORIZED_MINT) == "UNAUTHORIZED_MINT");
    assert(nodo::economics::monetaryFirewallStatusToString(
               nodo::economics::MonetaryFirewallStatus::EXPIRED_MINT_AUTHORIZATION)
           == "EXPIRED_MINT_AUTHORIZATION");
}

void testResultSerialize() {
    const nodo::economics::MonetaryFirewallContext ctx(
        testPolicy(),
        noOpDelta(nodo::utils::Amount::fromRawUnits(1000)),
        {}
    );
    const auto result = nodo::economics::MonetaryFirewall::validate(ctx);
    const std::string s = result.serialize();
    assert(!s.empty());
    assert(s.find("ACCEPTED") != std::string::npos);
}

} // namespace

int main() {
    testValidNoOpDeltaPasses();
    testValidBurnOnlyDeltaPasses();
    testValidAuthorizedMintPasses();
    testInvalidPolicyRejected();
    testInvalidSupplyDeltaRejected();
    testMintWithUnknownAuthorizationIdRejected();
    testMintWithExpiredAuthorizationRejected();
    testMintWithInvalidAuthorizationRejected();
    testMintPolicyVersionMismatchRejected();
    testMintAmountExceedingAuthorizationRejected();
    testMultipleMintsSameAuthWithinLimitPass();
    testMultipleMintsSameAuthExceedingLimitFail();
    testDuplicateAuthorizationIdsRejected();
    // Item 2: unused invalid auth
    testUnusedInvalidAuthorizationDoesNotBreakBurnOnlyDelta();
    testUnusedInvalidAuthorizationDoesNotBreakNoOpDelta();
    testStatusToString();
    testResultSerialize();
    return 0;
}
