#include "../common/HashTestSupport.hpp"
#include "core/Block.hpp"
#include "core/BlockParent.hpp"
#include "core/Blockchain.hpp"
#include "core/LedgerRecord.hpp"
#include "crypto/Hash256.hpp"
#include "economics/ValidationWorkRecord.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::core::Block;
using nodo::core::BlockParent;
using nodo::core::Blockchain;
using nodo::core::LedgerRecord;
using nodo::crypto::Hash256;

constexpr std::int64_t kTimestamp = 1900000000;
const std::string kZeroHex(64, '0');

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

Hash256 label(const std::string &text) { return nodo::crypto::sha256(text); }

LedgerRecord record(const std::string &id, std::int64_t timestamp) {
  return LedgerRecord::fromValidationWorkRecord(
      nodo::economics::ValidationWorkRecord(
          "block-parent-test-validator", 1,
          nodo::economics::ValidationWorkType::VALIDATE_BLOCK,
          nodo::economics::ValidationWorkResult::ACCEPTED,
          label("block-parent-target-" + id), label(id), 1, timestamp),
      timestamp);
}

Block genesisBlock() {
  return Block::createGenesisBlock({record("genesis", kTimestamp)},
                                   kTimestamp + 1);
}

Block childOf(const Block &parent, const std::string &id) {
  return Block(parent.index() + 1, parent.hash(),
               {record(id, parent.timestamp() + 1)}, parent.timestamp() + 1,
               label("state-" + id), label("receipts-" + id));
}

std::string replaceOnce(std::string text, const std::string &from,
                        const std::string &to) {
  const std::size_t position = text.find(from);
  requireCondition(position != std::string::npos,
                   "Test fixture does not contain '" + from + "'.");
  return text.replace(position, from.size(), to);
}

bool decodes(const std::string &bytes) {
  try {
    (void)Block::decode(bytes);
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

bool throwsInvalidArgument(const auto &operation) {
  try {
    operation();
  } catch (const std::invalid_argument &) {
    return true;
  }
  return false;
}

void testParentKindsAreTyped() {
  const BlockParent genesis = BlockParent::genesis();
  const BlockParent snapshot = BlockParent::snapshotBase();
  const Hash256 parentId = label("parent");
  const BlockParent block = parentId;

  requireCondition(genesis.isGenesis() && !genesis.isBlock() &&
                       !genesis.isSnapshotBase(),
                   "Genesis parent kind is wrong.");
  requireCondition(snapshot.isSnapshotBase() && !snapshot.isGenesis(),
                   "Snapshot-base parent kind is wrong.");
  requireCondition(block.isBlock() && block.references(parentId) &&
                       !block.references(label("other")),
                   "Block parent must reference exactly its parent ID.");
  requireCondition(!genesis.references(Hash256::zero()) &&
                       !snapshot.references(Hash256::zero()),
                   "Only a BLOCK parent references a block ID.");
  requireCondition(genesis.committedId().isZero() &&
                       genesis.toText() == kZeroHex,
                   "Genesis commits the all-zero parent ID (ADR 0005).");
  requireCondition(snapshot.toText().empty(),
                   "A snapshot base has no parseable textual form.");
  requireCondition(throwsInvalidArgument([] {
                     (void)BlockParent::block(Hash256::zero());
                   }),
                   "The all-zero ID cannot name a parent block.");
}

void testParentTextParsingIsHeightBound() {
  const Hash256 parentId = label("parent");
  requireCondition(BlockParent::fromText(kZeroHex, 0) == BlockParent::genesis(),
                   "The zero ID at height 0 parses as genesis.");
  requireCondition(!BlockParent::fromText(kZeroHex, 1).has_value(),
                   "The zero ID above height 0 must be rejected.");
  requireCondition(!BlockParent::fromText(parentId.toHex(), 0).has_value(),
                   "Height 0 cannot name a parent block.");
  requireCondition(BlockParent::fromText(parentId.toHex(), 7) ==
                       BlockParent(parentId),
                   "A canonical non-zero ID above height 0 is a block parent.");
  for (const std::string &sentinel :
       {std::string("GENESIS"), std::string("SNAPSHOT"), std::string(),
        std::string("nil")}) {
    requireCondition(!BlockParent::fromText(sentinel, 0).has_value() &&
                         !BlockParent::fromText(sentinel, 5).has_value(),
                     "Legacy sentinel '" + sentinel + "' must be rejected.");
  }
}

void testGenesisEncodesWithoutSentinelAndRoundTrips() {
  const Block genesis = genesisBlock();
  const std::string bytes = genesis.encode();
  requireCondition(bytes.find("GENESIS") == std::string::npos,
                   "Encoded genesis must not contain the GENESIS sentinel.");
  requireCondition(genesis.header().parentId.isZero(),
                   "Encoded genesis must carry the all-zero parent ID.");
  const Block decoded = Block::decode(bytes);
  requireCondition(decoded.isGenesisBlock() && decoded.hash() == genesis.hash(),
                   "Genesis must round-trip as a typed genesis parent.");
  requireCondition(!decodes("Block{index=0;previousHash=GENESIS}"),
                   "A legacy text block must be rejected.");
}

void testSnapshotSentinelCannotBeForged() {
  const Block genesis = genesisBlock();
  const Block child = childOf(genesis, "child");
  const std::string bytes = child.encode();
  requireCondition(!decodes(replaceOnce(bytes, genesis.hash().toBytes(),
                                        Hash256::zero().toBytes())),
                   "A non-genesis block cannot claim the genesis parent.");
  const std::string genesisZeroHeightAndParent =
      std::string(8, '\0') + Hash256::zero().toBytes();
  requireCondition(
      !decodes(replaceOnce(genesisBlock().encode(), genesisZeroHeightAndParent,
                           std::string(8, '\0') + genesis.hash().toBytes())),
      "A genesis block cannot name a parent.");

  requireCondition(throwsInvalidArgument([&] {
                     (void)Block(5, BlockParent::snapshotBase(),
                                 {record("forged", kTimestamp)}, kTimestamp);
                   }),
                   "Only createSnapshotBase may build a snapshot base.");
}

void testSnapshotBaseIsLocalAndTyped() {
  const Hash256 boundaryHash = label("boundary");
  const Hash256 boundaryRoot = label("boundary-root");
  Blockchain chain;
  chain.resetFromSnapshot(41, boundaryHash, boundaryRoot);
  const Block &base = chain.latestBlock();
  requireCondition(base.isSnapshotBase() && base.parent().isSnapshotBase() &&
                       base.hash() == boundaryHash &&
                       base.stateRoot() == boundaryRoot,
                   "resetFromSnapshot must install a typed snapshot base.");
  requireCondition(chain.isValid(false),
                   "A chain starting at a snapshot base must stay valid.");
  bool encoded = true;
  try {
    (void)base.encode();
  } catch (const std::exception &) {
    encoded = false;
  }
  requireCondition(!encoded, "A snapshot base has no transmissible encoding.");
  requireCondition(chain.blockByHash(boundaryHash).has_value(),
                   "The snapshot base must be indexed by its binary ID.");

  const Block next(42, boundaryHash, {record("after-base", kTimestamp + 5)},
                   kTimestamp + 5, label("s"), label("r"));
  requireCondition(chain.canAppendBlock(next),
                   "The next block must link to the snapshot base by ID.");
}

void testOptionalRootsAreExplicit() {
  const Block genesis = genesisBlock();
  requireCondition(!genesis.stateRoot().has_value() && genesis.isValid(true),
                   "Genesis may omit its commitment roots.");

  const Block structural(1, genesis.hash(), {record("structural", kTimestamp)},
                         kTimestamp + 2);
  requireCondition(structural.isValid(false) && !structural.isValid(true),
                   "A non-genesis block without roots is structural only.");
  const Block decoded = Block::decode(structural.encode());
  requireCondition(!decoded.stateRoot().has_value() &&
                       !decoded.receiptsRoot().has_value() &&
                       decoded.hash() == structural.hash(),
                   "Absent roots must stay absent across the encoding.");

  const Block committed = childOf(genesis, "committed");
  requireCondition(committed.hash() !=
                       Block(1, genesis.hash(), {record("committed", genesis.timestamp() + 1)},
                             genesis.timestamp() + 1)
                           .hash(),
                   "An absent root must change the block ID.");
  for (const std::string &text :
       {committed.stateRoot()->toHex(), std::string("DRAFT_STATE_ROOT")}) {
    requireCondition(!decodes(replaceOnce(committed.encode(),
                                          committed.stateRoot()->toBytes(),
                                          text)),
                     "Text in place of a root must be rejected.");
  }
}

void testHeaderAloneNamesItsParent() {
  const Block genesis = genesisBlock();
  const Block child = childOf(genesis, "header");
  const auto genesisHeader =
      nodo::core::BlockHeader::decode(genesis.header().encode());
  const auto childHeader =
      nodo::core::BlockHeader::decode(child.header().encode());
  requireCondition(genesisHeader.parentId.isZero() &&
                       genesisHeader.blockId() == genesis.hash(),
                   "A decoded genesis header must reproduce the block ID.");
  requireCondition(childHeader.parentId == genesis.hash() &&
                       childHeader.blockId() == child.hash(),
                   "Headers must link by 32-byte parent IDs.");
}

} // namespace

int main() {
  try {
    testParentKindsAreTyped();
    testParentTextParsingIsHeightBound();
    testGenesisEncodesWithoutSentinelAndRoundTrips();
    testSnapshotSentinelCannotBeForged();
    testSnapshotBaseIsLocalAndTyped();
    testOptionalRootsAreExplicit();
    testHeaderAloneNamesItsParent();
    std::cout << "Block parent tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Block parent tests failed: " << error.what() << "\n";
    return 1;
  }
}
