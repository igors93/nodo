#include "../common/FundedProtocolFixture.hpp"
#include "../common/HashTestSupport.hpp"
#include "node/BlockAnnounceHandler.hpp"
#include "p2p/NetworkEnvelope.hpp"

#include <iostream>
#include <string>
#include <utility>

namespace {
using namespace nodo;
namespace funded = test::fundedProtocol;
using test::require;

p2p::NetworkEnvelope envelopeFor(std::string bytes) {
  const auto &network = funded::genesis().networkParameters();
  return p2p::NetworkEnvelope(network.networkName(), network.chainId(), network.protocolVersion(),
                              p2p::NetworkMessageType::BLOCK_ANNOUNCE, "peer-a",
                              funded::timestamp + 1, 60, std::move(bytes));
}

node::BlockAnnounceResult announce(core::Blockchain &blockchain, const core::Block &block) {
  return node::BlockAnnounceHandler::processEnvelope(
      envelopeFor(block.encode()), blockchain, funded::context(blockchain));
}

void testWrongRoot(bool state) {
  auto chain = funded::base().blockchain();
  const auto good = funded::committed(chain);
  const auto wrong = test::testHash("unrelated commitment");
  const core::Block bad(good.index(), good.parent(), good.records(), good.timestamp(),
                        state ? wrong : *good.stateRoot(), state ? *good.receiptsRoot() : wrong,
                        good.resources());

  const auto result = announce(chain, bad);
  require(result.status == node::BlockAnnounceStatus::INVALID_BLOCK,
          "Block with incorrect roots was not rejected as INVALID_BLOCK.");
  require(result.reason.find(state ? "State root mismatch" : "Receipts root mismatch") !=
              std::string::npos, "Expected a root mismatch. " + result.reason);
  require(chain.size() == 1 && chain.tipHash() == good.previousHash(),
          "An invalid announcement changed the local chain.");
}

void testAcceptsBlockWithCorrectRoots() {
  auto chain = funded::base().blockchain();
  const auto block = funded::committed(chain);
  const auto result = announce(chain, block);
  require(result.status == node::BlockAnnounceStatus::APPLIED,
          "Block with correct roots must be accepted. " + result.reason);
  require(chain.size() == 2 && chain.tipHash() == block.hash(),
          "Announcement failed to append the validated block.");
}

void testRejectsDuplicateBlock() {
  auto chain = funded::base().blockchain();
  const auto block = funded::committed(chain);
  chain.addBlock(block);
  const auto result = announce(chain, block);
  require(result.status == node::BlockAnnounceStatus::ALREADY_KNOWN && chain.size() == 2,
          "Duplicate block must be flagged ALREADY_KNOWN.");
}

void testRejectsNonCanonicalStateRoot() {
  auto chain = funded::base().blockchain();
  const auto block = funded::committed(chain);
  auto bytes = block.encode();
  const auto offset = bytes.find(block.stateRoot()->toBytes());
  require(offset != std::string::npos, "Missing state root in block encoding.");
  bytes.replace(offset, crypto::Hash256::SIZE, "DRAFT_STATE_ROOT");
  const auto result = node::BlockAnnounceHandler::processEnvelope(
      envelopeFor(std::move(bytes)), chain, funded::context(chain));
  require(result.status == node::BlockAnnounceStatus::DECODE_FAILED && chain.size() == 1,
          "A short placeholder root must fail strict decoding.");
}

} // namespace

int main() {
  try {
    testWrongRoot(true);
    testWrongRoot(false);
    testAcceptsBlockWithCorrectRoots();
    testRejectsDuplicateBlock();
    testRejectsNonCanonicalStateRoot();

    std::cout << "BlockAnnounceHandler protocol validation tests passed.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "FAILED: " << e.what() << '\n';
    return 1;
  }
}
