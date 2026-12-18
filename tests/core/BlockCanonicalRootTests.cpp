#include "../common/HashTestSupport.hpp"
#include "core/Block.hpp"
#include "core/Blockchain.hpp"
#include "core/LedgerRecord.hpp"
#include "crypto/Hash256.hpp"
#include "economics/ValidationWorkRecord.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::core::Block;
using nodo::core::Blockchain;
using nodo::core::LedgerRecord;
using nodo::economics::ValidationWorkRecord;
using nodo::economics::ValidationWorkResult;
using nodo::economics::ValidationWorkType;

constexpr std::int64_t kTimestamp = 1900000000;

static const std::string kValidHash64 =
    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
static const nodo::crypto::Hash256 kValidHash =
    nodo::crypto::Hash256::parseHex(kValidHash64);
static const nodo::crypto::Hash256 kParentHash =
    nodo::crypto::sha256(std::string_view("canonical-root-test-parent"));

std::string replaceOnce(std::string text, const std::string& from,
                        const std::string& to) {
    const std::size_t position = text.find(from);
    if (position == std::string::npos) {
        throw std::runtime_error("Fixture does not contain " + from);
    }
    return text.replace(position, from.size(), to);
}

bool decodes(const std::string& bytes) {
    try {
        (void)Block::decode(bytes);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void requireCondition(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

ValidationWorkRecord workRecord(const std::string& id) {
    return ValidationWorkRecord(
        "canonical-root-test-validator",
        1,
        ValidationWorkType::VALIDATE_BLOCK,
        ValidationWorkResult::ACCEPTED,
        nodo::test::testHash("canonical-root-test-target-" + id),
        nodo::test::testHash(id),
        1,
        kTimestamp
    );
}

// ---------------------------------------------------------------------------
// isCanonicalCommitmentRoot tests
// ---------------------------------------------------------------------------

void testAcceptsValid64CharLowercaseHex() {
    requireCondition(
        Block::isCanonicalCommitmentRoot(kValidHash64),
        "64-char lowercase hex string must be accepted as canonical."
    );
}

void testAcceptsAllZeroHash() {
    requireCondition(
        Block::isCanonicalCommitmentRoot(
            "0000000000000000000000000000000000000000000000000000000000000000"
        ),
        "64-char all-zero string must be accepted as canonical."
    );
}

void testAcceptsMaxHexHash() {
    requireCondition(
        Block::isCanonicalCommitmentRoot(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ),
        "64-char all-'f' string must be accepted as canonical."
    );
}

void testRejects63CharString() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot(
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1"
        ),
        "63-char string must be rejected (too short)."
    );
}

void testRejects65CharString() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot(
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c"
        ),
        "65-char string must be rejected (too long)."
    );
}

void testRejectsEmptyString() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot(""),
        "Empty string must be rejected."
    );
}

void testRejectsUppercaseHex() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot(
            "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2"
        ),
        "64-char uppercase hex must be rejected (not canonical)."
    );
}

void testRejectsMixedCaseHex() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot(
            "a1B2c3D4e5F6a1B2c3D4e5F6a1B2c3D4e5F6a1B2c3D4e5F6a1B2c3D4e5F6a1B2"
        ),
        "Mixed-case hex must be rejected."
    );
}

void testRejectsNonHexChars() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot(
            "g1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        ),
        "String containing 'g' must be rejected (not hex)."
    );
    requireCondition(
        !Block::isCanonicalCommitmentRoot(
            "DRAFT_STATE_ROOT_____________________________________________________"
        ),
        "Placeholder string must be rejected."
    );
}

void testRejectsPlaceholderStrings() {
    requireCondition(
        !Block::isCanonicalCommitmentRoot("DRAFT_STATE_ROOT"),
        "DRAFT_STATE_ROOT must be rejected."
    );
    requireCondition(
        !Block::isCanonicalCommitmentRoot("DRAFT_RECEIPTS_ROOT"),
        "DRAFT_RECEIPTS_ROOT must be rejected."
    );
    requireCondition(
        !Block::isCanonicalCommitmentRoot("wrong-state-root"),
        "Hyphenated placeholder must be rejected."
    );
    requireCondition(
        !Block::isCanonicalCommitmentRoot("placeholder-receipts-root"),
        "Placeholder receipts root string must be rejected."
    );
}

// ---------------------------------------------------------------------------
// Block::isValid(requireProtocolCommitments) integration tests
// ---------------------------------------------------------------------------

void testGenesisBlockPassesIsValidWithEmptyRoots() {
    const Block genesis = Block::createGenesisBlock(
        {LedgerRecord::fromValidationWorkRecord(workRecord("genesis"), kTimestamp + 1)},
        kTimestamp + 2
    );

    requireCondition(
        genesis.isValid(true),
        "Genesis block (index 0) must pass isValid(true) even with empty roots."
    );
}

void testNonGenesisBlockWithCanonicalRootsPassesIsValid() {
    const Block block(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("block1"), kTimestamp + 1)},
        kTimestamp + 1,
        kValidHash,
        kValidHash
    );

    requireCondition(
        block.isValid(true),
        "Non-genesis block with canonical roots must pass isValid(true)."
    );
}

void testNonGenesisBlockWithoutStateRootFailsIsValid() {
    const Block block(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("block1-bad"), kTimestamp + 1)},
        kTimestamp + 1,
        std::nullopt,
        kValidHash
    );

    requireCondition(
        !block.isValid(true),
        "Non-genesis block without a stateRoot must fail isValid(true)."
    );
}

void testNonGenesisBlockWithoutReceiptsRootFailsIsValid() {
    const Block block(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("block1-bad-rx"), kTimestamp + 1)},
        kTimestamp + 1,
        kValidHash,
        std::nullopt
    );

    requireCondition(
        !block.isValid(true),
        "Non-genesis block without a receiptsRoot must fail isValid(true)."
    );
}

void testPlaceholderRootIsRejectedAtDecode() {
    const Block block(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("block1-text"), kTimestamp + 1)},
        kTimestamp + 1,
        kValidHash,
        nodo::test::testHash("receipts")
    );
    const std::string bytes = block.encode();
    // A root is 32 raw bytes. Text in its place, whatever it spells, changes
    // the length or the kind of the field and never decodes.
    for (const std::string& placeholder :
         {std::string("DRAFT_STATE_ROOT"), std::string("wrong-state-root"),
          kValidHash64}) {
        requireCondition(
            !decodes(replaceOnce(bytes, block.stateRoot()->toBytes(), placeholder)),
            "Text in place of a stateRoot must be rejected: " + placeholder);
        requireCondition(
            !decodes(replaceOnce(bytes, block.receiptsRoot()->toBytes(), placeholder)),
            "Text in place of a receiptsRoot must be rejected: " + placeholder);
    }
}

void testNonGenesisBlockPassesIsValidWithoutProtocolRequirement() {
    const Block block(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("block1-structural"), kTimestamp + 1)},
        kTimestamp + 1
    );

    requireCondition(
        block.isValid(false),
        "Non-genesis block with absent roots must pass isValid(false) in structural mode."
    );
}

void testHasCanonicalStateRootHelper() {
    const Block goodBlock(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("good"), kTimestamp + 1)},
        kTimestamp + 1,
        kValidHash,
        kValidHash
    );
    requireCondition(goodBlock.hasCanonicalStateRoot(), "hasCanonicalStateRoot must be true for a present root.");

    const Block badBlock(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("bad"), kTimestamp + 2)},
        kTimestamp + 2,
        std::nullopt,
        kValidHash
    );
    requireCondition(!badBlock.hasCanonicalStateRoot(), "hasCanonicalStateRoot must be false for an absent root.");
}

void testHasCanonicalReceiptsRootHelper() {
    const Block goodBlock(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("good-rx"), kTimestamp + 1)},
        kTimestamp + 1,
        kValidHash,
        kValidHash
    );
    requireCondition(goodBlock.hasCanonicalReceiptsRoot(), "hasCanonicalReceiptsRoot must be true for a present root.");

    const Block badBlock(
        1,
        kParentHash,
        {LedgerRecord::fromValidationWorkRecord(workRecord("bad-rx"), kTimestamp + 2)},
        kTimestamp + 2,
        kValidHash,
        std::nullopt
    );
    requireCondition(!badBlock.hasCanonicalReceiptsRoot(), "hasCanonicalReceiptsRoot must be false for an absent root.");
}

void testCompactHeaderCommitsOrderedBody() {
    const auto first = LedgerRecord::fromValidationWorkRecord(
        workRecord("first"), kTimestamp + 1);
    const auto second = LedgerRecord::fromValidationWorkRecord(
        workRecord("other"), kTimestamp + 2);
    const Block block(1, kValidHash, {first, second}, kTimestamp + 3,
                      kValidHash, kValidHash);
    const Block reversed(1, kValidHash, {second, first}, kTimestamp + 3,
                         kValidHash, kValidHash);
    const std::string header = block.header().encode();
    requireCondition(header.find(first.encode()) == std::string::npos,
                     "A compact header must not contain body records.");
    requireCondition(header.size() < block.encode().size(),
                     "The body must be outside the header.");
    requireCondition(block.hash() != reversed.hash(),
                     "Changing execution order must change the block ID.");
    const Block decoded = Block::decode(block.encode());
    requireCondition(decoded.encode() == block.encode() &&
                         decoded.hash() == block.hash(),
                     "The compact-header block must round trip canonically.");
    const auto parsed = nodo::core::BlockHeader::decode(header);
    requireCondition(parsed == block.header() && parsed.blockId() == block.hash(),
                     "The header alone must reproduce the block ID.");
}

void testRejectsUncommittedBodyMutation() {
    const auto first = LedgerRecord::fromValidationWorkRecord(
        workRecord("first"), kTimestamp + 1);
    const auto second = LedgerRecord::fromValidationWorkRecord(
        workRecord("other"), kTimestamp + 2);
    const Block block(1, kValidHash, {first, second}, kTimestamp + 3,
                      kValidHash, kValidHash);
    const std::string firstBytes = first.encode();
    const std::string secondBytes = second.encode();
    requireCondition(firstBytes.size() == secondBytes.size(),
                     "The records of this fixture have equal length.");
    requireCondition(!decodes(replaceOnce(block.encode(), secondBytes, firstBytes)),
                     "A substituted body record must fail root verification.");
    requireCondition(!decodes(block.header().encode()),
                     "A header without its records is not a block.");
}

} // namespace

int main() {
    try {
        testAcceptsValid64CharLowercaseHex();
        testAcceptsAllZeroHash();
        testAcceptsMaxHexHash();
        testRejects63CharString();
        testRejects65CharString();
        testRejectsEmptyString();
        testRejectsUppercaseHex();
        testRejectsMixedCaseHex();
        testRejectsNonHexChars();
        testRejectsPlaceholderStrings();
        testGenesisBlockPassesIsValidWithEmptyRoots();
        testNonGenesisBlockWithCanonicalRootsPassesIsValid();
        testNonGenesisBlockWithoutStateRootFailsIsValid();
        testNonGenesisBlockWithoutReceiptsRootFailsIsValid();
        testPlaceholderRootIsRejectedAtDecode();
        testNonGenesisBlockPassesIsValidWithoutProtocolRequirement();
        testHasCanonicalStateRootHelper();
        testHasCanonicalReceiptsRootHelper();
        testCompactHeaderCommitsOrderedBody();
        testRejectsUncommittedBodyMutation();

        std::cout << "Block canonical root tests passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAILED: " << e.what() << '\n';
        return 1;
    }
}
