#include "../common/V1AuthenticatedPeer.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
namespace fs = std::filesystem;
namespace peer = nodo::test::v1;
using Chain = nodo::node::V1ValidationContext;
using Codec = Chain::Codec;
using Bytes = Chain::Bytes;
using Digest = Chain::Digest;
using Store = nodo::node::FinalizedBlockStore;
using Pipeline = nodo::node::RuntimeBlockPipeline;
using Import = nodo::node::PersistentBlockStateSyncApplier;
using Producer = nodo::consensus::BlockProductionPhase;
using Voter = nodo::consensus::BlockVotingPhase;
using nodo::test::require;

constexpr Codec::PrivateKeyBytes payer{11}, signer{21};
constexpr std::uint32_t transferBytes = 181 + 8 + 7 * 32 + 32;
constexpr std::uint32_t completeBody = 20 + 150 * (transferBytes - 4) + 2 * 105;

struct Fixture {
  Codec::Genesis g;
  std::map<Digest, Codec::PrivateKeyBytes> keys;
  std::vector<Codec::Transaction> txs;

  Fixture(std::uint32_t txLimit, std::uint32_t bodyLimit, unsigned count) {
    g.chainId = "capacity";
    g.genesisTime = 1'700'000'000;
    g.ruleSetHash = {99};
    g.parameters = {1440, 60, 1000, txLimit, bodyLimit, 5'000'000, 50'000, 1, 1,
                    100, 1000, 2, 3333, 2, 2419200, 1814400, 1209600, 30,
                    500, 500, 2419200};
    const auto key = Codec::deriveEd25519PublicKey(payer);
    const auto owner = Codec::deriveAccountId(key);
    g.initialAccounts.push_back(key);
    for (unsigned i = 1; i <= count; ++i) {
      Codec::Transaction tx;
      tx.chainId = g.chainId;
      tx.senderKey = key;
      tx.type = 1;
      tx.amount = 1;
      tx.fee = 10'000;
      tx.nonce = i;
      tx.expiryHeight = 1;
      tx.decodedPayload = Codec::TransferPayload{{42}};
      for (unsigned char j = 1; j <= 7; ++j) {
        const Digest lot{1, static_cast<unsigned char>(i), j};
        g.initialLots.push_back({lot, lot, owner, 2000, 1});
        tx.inputLots.push_back(lot);
      }
      txs.push_back(tx);
    }
    for (unsigned char i = 21; i <= 24; ++i) {
      const Codec::PrivateKeyBytes seed{i};
      const auto pub = Codec::deriveEd25519PublicKey(seed);
      const auto id = Codec::deriveValidatorId(pub);
      const auto weight = seed == signer ? 7000U : 1000U;
      g.initialLots.push_back({{i}, {i}, owner, weight, 2});
      g.initialStakes.push_back({{i}, owner, id, {{i}}});
      g.validators.entries.push_back({id, owner, pub, weight, 2});
      keys.emplace(id, seed);
    }
    std::sort(g.validators.entries.begin(), g.validators.entries.end(),
              [](const auto &a, const auto &b) { return a.validatorId < b.validatorId; });
    const auto hash = Codec::hashGenesis(g);
    for (auto &tx : txs) {
      tx.genesisHash = hash;
      tx.signature = Codec::signDomainPreimage(
          "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), payer);
      require(Codec::encodeTransaction(tx).size() == transferBytes, "transfer size");
    }
  }

  Chain start() const {
    return {g.chainId, Codec::hashGenesis(g), g.ruleSetHash, Codec::encodeGenesis(g)};
  }
};

// Use real test signatures for both accepted and rejected artifacts. One
// signer has a strict quorum, but liveness must charge all four validators.
void checkPaths(const Fixture &f, Codec::Proposal p, const std::vector<Codec::Receipt> &receipts,
                const std::string &rejection) {
  const bool valid = rejection.empty();
  p.signature = Codec::signDomainPreimage("SIGN/PROPOSAL",
      Codec::encodeProposalUnsignedPreimage(p), f.keys.at(p.proposer));
  const auto proposed = Codec::encodeProposal(p);
  const auto &h = p.header;
  const auto voter = Codec::deriveValidatorId(Codec::deriveEd25519PublicKey(signer));
  Codec::QuorumCertificate qc{h.chainId, h.genesisHash, h.height, h.round, 2,
      Codec::hashHeader(h), h.validatorSetRoot, {{voter, h.time, {}}}, 10'000, 7000, 6667};
  auto &vote = qc.votes.front();
  vote.signature = Codec::signDomainPreimage("SIGN/VOTE",
      Codec::encodeVoteUnsignedPreimage(Codec::certificateVote(qc, vote)), signer);
  require(Codec::verifyQuorumCertificate(qc, f.g.validators), "invalid test certificate");
  const Codec::FinalizedArtifact artifact{h, p.body, receipts, p.parentQc, qc};
  const auto bytes = Codec::encodeFinalizedArtifact(artifact);
  const auto dir = fs::temp_directory_path() / ("nodo-v1-capacity-" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  require(fs::create_directory(dir), "cannot create capacity test directory");
  const auto path = dir / "history.v1";
  const auto expected = valid ? h.stateRoot : f.start().stateRoot();
  // Seed the same valid nonce prefix even if the proposal replaces it
  // with a conflicting spend. Rejection must not evict pending transfers.
  const bool queued = p.body.transactions.size() == 2;
  const auto seed = [&](Chain &chain) {
    if (queued) require(chain.admitTransactions({f.txs[0], f.txs[1]}, 1), "Admission failed");
  };
  const auto checkState = [&](const Chain &chain) {
    require(chain.pendingCount() == (queued && !valid ? 2U : 0U),
            "Rejected artifact evicted transactions or accepted block retained them");
    require(chain.finalizedHeight() == (valid ? 1U : 0U) && chain.stateRoot() == expected,
            "capacity decision changed the wrong state");
  };
  {
    auto chain = f.start();
    seed(chain);
    Store::reload(chain, dir);
    require(Producer::produce(chain, proposed) == (valid ? Codec::encodeHeader(h) : Bytes{}) &&
                Voter::validateForPrevote(chain, proposed) == valid, "proposal path mismatch");
    require(Pipeline::commitCertifiedBlock(chain, proposed, Codec::encodeQuorumCertificate(qc)) ==
                valid && chain.error() == rejection, "certification mismatch: " + chain.error());
    checkState(chain);
    require(fs::exists(path) == valid, "rejected block reached storage");
  }
  {
    auto chain = f.start();
    seed(chain);
    require(Import::importFinalizedBatch(chain, {bytes}) == valid && chain.error() == rejection,
            "import mismatch: " + chain.error());
    checkState(chain);
  }
  {
    auto chain = f.start();
    seed(chain);
    peer::Wire receiver(chain);
    peer::Peer source{chain.chainId(), chain.genesisHash()};
    peer::Connection c(source);
    require(receiver.authenticate(c.guard, c.local, c.remote, c.transcript,
                                  source.frame(c.auth), peer::now) &&
                receiver.expectRange({1, 1, 1}), "range request rejected");
    const auto frame = source.frame(Codec::BlockRangeResponseMessage{1, {artifact}});
    require(receiver.admit(frame, peer::now) == valid && chain.error() == rejection,
            "singleton sync mismatch: " + chain.error());
    checkState(chain);
  }
  if (!valid) {
    // Inject the exact rejected artifact into a properly framed local history.
    std::string frame;
    for (int shift : {24, 16, 8, 0}) {
      frame.push_back(static_cast<char>((bytes.size() >> shift) & 255U));
    }
    frame.append(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    nodo::storage::AtomicFile::writeTextFile(path, frame);
  }
  {
    auto chain = f.start();
    seed(chain);
    std::string error;
    try {
      Store::reload(chain, dir);
    } catch (const std::invalid_argument &e) {
      error = e.what();
    }
    require(error == rejection, "replay mismatch: " + error);
    checkState(chain);
  }
  fs::remove_all(dir);
}

void testBytes(bool aggregate, int slack) {
  const auto txLimit = aggregate ? 500U : static_cast<std::uint32_t>(int(transferBytes) + slack);
  const auto bodyLimit = static_cast<std::uint32_t>(int(completeBody) + (aggregate ? slack : 0));
  const Fixture f(txLimit, bodyLimit, aggregate ? 150 : 1);
  auto chain = f.start();
  std::vector<Codec::Receipt> receipts;
  Codec::Proposal p;
  bool built = false;
  try {
    p = chain.buildCandidate(0, {}, f.txs, {}, &receipts);
    built = true;
  } catch (const std::invalid_argument &) {
    if (slack >= 0) throw;
  }
  require(built == (slack >= 0), "unsigned candidate did not enforce active limits");
  if (!built) {
    // An out-of-budget proposal cannot have valid execution roots. Rebuild
    // all body commitments and require B_SIZE before any execution root check.
    p = chain.buildCandidate(0, {}, {}, {}, &receipts);
    p.body.transactions = f.txs;
    std::vector<Bytes> leaves;
    for (const auto &tx : f.txs) leaves.push_back(Codec::encodeTransaction(tx));
    p.header.txRoot = peer::Encoding::merkleRoot("tx", leaves);
    p.header.bodyRoot = Codec::hashBlockBody(p.body);
    p.header.bodyBytes = static_cast<std::uint32_t>(Codec::encodeBlockBody(p.body).size());
  } else {
    const auto &r = receipts.front();
    require(receipts.size() == f.txs.size() + 2 &&
                r.units == transferBytes + Codec::encodeReceipt(r).size() + 1024 +
                           7 * 128 + 2 * 256 + 64 * r.effectIds.size() + 256 &&
                receipts.at(f.txs.size()).units == 1317 + 4 * 128 &&
                receipts.back().units == 1317, "wrong lot or mandatory work charge");
  }
  require(p.header.bodyBytes == 20 + f.txs.size() * (transferBytes - 4) + 2 * 105,
          "candidate must include both mandatory records");
  checkPaths(f, p, receipts, built ? "" : "B_SIZE");
  if (!aggregate && slack == 0) {
    const auto actual = p.header.resourceUnits;
    for (const auto declared : {actual - 1, actual + 1, f.g.parameters.maxBlockUnits + 1}) {
      p.header.resourceUnits = declared;
      checkPaths(f, p, receipts, declared > f.g.parameters.maxBlockUnits ? "B_SIZE" : "UNITS");
    }
  }
}
void testLotBacking() {
  const Fixture f(transferBytes, completeBody, 2);
  auto chain = f.start();
  const auto root = chain.stateRoot();
  std::vector<Codec::Receipt> receipts;
  const auto valid = chain.buildCandidate(0, {}, f.txs, {}, &receipts);
  const auto check = [&](Codec::Transaction tx, const Codec::PrivateKeyBytes &key) {
    tx.signature = Codec::signDomainPreimage(
        "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), key);
    auto forged = valid;
    auto &transactions = forged.body.transactions;
    transactions.back() = tx;
    require(!chain.admitTransactions(transactions, 1) && chain.pendingCount() == 0 &&
                chain.stateRoot() == root, "invalid debit leaked a pending prefix");
    std::string error;
    try {
      (void)chain.buildCandidate(0, {}, transactions, {});
    } catch (const std::invalid_argument &e) {
      error = e.what();
    }
    require(error == "LOT" && chain.stateRoot() == root,
            "unsigned candidate accepted an invalid debit: " + error);
    // Commit to the actual modified bytes and sign a fresh quorum. The
    // failure must come from execution, before comparing output roots.
    forged.header.txRoot = peer::Encoding::merkleRoot(
        "tx", {Codec::encodeTransaction(transactions.front()), Codec::encodeTransaction(tx)});
    forged.header.bodyRoot = Codec::hashBlockBody(forged.body);
    checkPaths(f, forged, receipts, "LOT");
  };
  auto tx = f.txs.back();
  tx.inputLots = f.txs.front().inputLots;
  check(tx, payer); // already consumed in the same block
  tx = f.txs.back();
  tx.inputLots.back() = Digest{21}; // payer's own stake
  check(tx, payer);
  tx.inputLots.back() = Digest{99}; // nonexistent
  check(tx, payer);
  tx = f.txs.back();
  tx.senderKey = Codec::deriveEd25519PublicKey(signer);
  tx.nonce = 1;
  check(tx, signer); // authentic signature, foreign inputs
  checkPaths(f, valid, receipts, "");
}

void testPendingTransactions() {
  const Fixture f(transferBytes, completeBody, 65);
  auto chain = f.start();
  const auto root = chain.stateRoot();
  auto invalid = f.txs.at(1);
  invalid.signature.front() ^= 1;
  require(!chain.admitTransactions({f.txs.front(), invalid}, 1) &&
              chain.pendingCount() == 0 && chain.stateRoot() == root,
          "Failed admission published a partial response");
  require(chain.admitTransactions({f.txs[1], f.txs[0]}, 1) && chain.pendingCount() == 2,
          "Unordered response lost its valid nonce prefix");
  require(!chain.admitTransactions({f.txs.begin() + 2, f.txs.end()}, 2) &&
              chain.pendingCount() == 2, "Sender quota was not atomic");
  std::vector<Codec::Receipt> receipts, expected;
  const auto pending = chain.buildPendingCandidate(0, {}, {}, &receipts);
  const auto direct = chain.buildCandidate(0, {}, {f.txs[0], f.txs[1]}, {}, &expected);
  require(pending.header == direct.header && pending.body == direct.body &&
              receipts == expected && chain.stateRoot() == root &&
              chain.pendingCount() == 2, "Pool build diverged from execution");
  checkPaths(f, pending, receipts, "");
  auto wrong = pending;
  ++wrong.header.baseFeePerUnit;
  checkPaths(f, wrong, receipts, "BASE_FEE");
}

} // namespace

int main() {
  try {
    testLotBacking();
    testPendingTransactions();
    for (const int slack : {1, 0, -1}) {
      testBytes(false, slack);
      testBytes(true, slack);
    }
    std::cout << "V1 candidate, PREVOTE, finality, import, range and replay capacity agree.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "V1 capacity pipeline failed: " << e.what() << '\n';
    return 1;
  }
}
