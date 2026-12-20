#include "../common/TestFramework.hpp"
#include "../common/VectorFile.hpp"

#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"
#include "serialization/V1MerkleTree.hpp"
#include "serialization/V1SnapshotReader.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// Rebuilds the largest v1 objects from the recipe in docs/spec/vectors-v1.md
// and compares their digests with the Python encoder (roadmap 1.9 and 1.17).
namespace {

using Codec = nodo::serialization::V1CanonicalCodec;
using Merkle = nodo::serialization::V1MerkleTree;
using Primitives = nodo::serialization::V1EncodingPrimitives;
using Reader = nodo::serialization::V1SnapshotReader;
using Digest = Codec::Digest;
using Kind = Codec::Kind;
using nodo::test::Bytes;
using nodo::test::require;
using nodo::test::VectorFile;

constexpr std::uint32_t kMembers = Codec::MAX_VALIDATORS;
const std::string kChain(64, 'a');

Digest filled(unsigned char value) {
  Digest digest{};
  digest.fill(value);
  return digest;
}

Bytes u32(std::uint32_t value) {
  Bytes bytes;
  for (int shift = 24; shift >= 0; shift -= 8) {
    bytes.push_back(static_cast<unsigned char>(value >> shift));
  }
  return bytes;
}

std::string sha256(const Bytes &bytes) {
  Digest digest{};
  unsigned int length = 0;
  require(EVP_Digest(bytes.data(), bytes.size(), digest.data(), &length,
                     EVP_sha256(), nullptr) == 1,
          "SHA-256 failed");
  return Primitives::hex(digest);
}

template <typename Action> bool rejects(Action &&action) {
  try {
    action();
    return false;
  } catch (const std::exception &) {
    return true;
  }
}

struct Signer {
  Codec::PrivateKeyBytes seed{};
  Codec::ValidatorEntry entry;
};

// Keys are sorted by ID before weights are assigned, heaviest first.
std::vector<Signer> makeSigners() {
  std::vector<Signer> signers(kMembers + 1U);
  for (std::uint32_t n = 0; n < signers.size(); ++n) {
    auto &signer = signers[n];
    signer.seed = Primitives::hash("TEST-LIMIT-KEY", u32(n));
    signer.entry.consensusKey = Codec::deriveEd25519PublicKey(signer.seed);
    signer.entry.validatorId =
        Codec::deriveValidatorId(signer.entry.consensusKey);
    signer.entry.owner = Codec::deriveAccountId(signer.entry.consensusKey);
    signer.entry.status = 2;
  }
  std::sort(signers.begin(), signers.end(), [](const auto &a, const auto &b) {
    return a.entry.validatorId < b.entry.validatorId;
  });
  const auto top =
      std::numeric_limits<std::uint64_t>::max() / signers.size() - 1U;
  for (std::size_t n = 0; n < signers.size(); ++n) {
    signers[n].entry.weight = top - n;
  }
  return signers;
}

class Limits {
public:
  explicit Limits(const VectorFile &file) : m_signers(makeSigners()) {
    for (const auto &v : file.section("limits", 17)) {
      m_rows[{v.text("name"), v.number("count")}] = v;
    }
  }

  const std::vector<Signer> &signers() const { return m_signers; }

  Codec::ValidatorSet set(std::size_t count) const {
    Codec::ValidatorSet result;
    for (std::size_t n = 0; n < count; ++n) {
      result.entries.push_back(m_signers[n].entry);
    }
    return result;
  }

  Codec::QuorumCertificate certificate(std::uint64_t height,
                                       std::uint64_t round, std::uint8_t step,
                                       const Digest &block, std::size_t members,
                                       std::size_t signerCount) const {
    Codec::QuorumCertificate qc;
    qc.chainId = kChain;
    qc.genesisHash = filled(0x70);
    qc.height = height;
    qc.round = round;
    qc.step = step;
    qc.blockId = block;
    qc.setRoot = Codec::hashValidatorSet(set(members));
    for (std::size_t n = 0; n < members; ++n) {
      qc.totalWeight += m_signers[n].entry.weight;
    }
    qc.requiredWeight = qc.totalWeight - (qc.totalWeight - 1U) / 3U;
    for (std::size_t n = 0; n < signerCount; ++n) {
      Codec::QcVote vote;
      vote.validatorId = m_signers[n].entry.validatorId;
      vote.voteTime = 1'700'000'000 + static_cast<std::int64_t>(n % 7U);
      vote.signature = Codec::signDomainPreimage(
          "SIGN/VOTE",
          Codec::encodeVoteUnsignedPreimage(Codec::certificateVote(qc, vote)),
          m_signers[n].seed);
      qc.signedWeight += m_signers[n].entry.weight;
      qc.votes.push_back(vote);
    }
    return qc;
  }

  // Both encoders must produce the same bytes and the decoder must accept.
  void matches(const std::string &name, std::uint64_t count, const Bytes &raw) {
    const auto &row = take(name, count);
    require(row.number("accepted") == 1 && raw.size() == row.number("size") &&
                sha256(raw) == row.text("sha256_hex"),
            name + " differs from the published object");
    require(Codec::encodeTopLevel(Codec::decodeTopLevel(raw)) == raw,
            name + " must round-trip at its limit");
  }

  void refused(const std::string &name, std::uint64_t count) {
    require(take(name, count).number("accepted") == 0,
            name + " must be published as a rejection");
  }

  void done() const { require(m_rows.empty(), "every limit must be rebuilt"); }

private:
  nodo::test::VectorRecord take(const std::string &name, std::uint64_t count) {
    const auto found = m_rows.find({name, count});
    require(found != m_rows.end(), "missing limit " + name);
    auto row = found->second;
    m_rows.erase(found);
    return row;
  }

  std::vector<Signer> m_signers;
  std::map<std::pair<std::string, std::uint64_t>, nodo::test::VectorRecord>
      m_rows;
};

void testMembershipAndQuorum(Limits &limits) {
  for (const std::size_t count : {1024U, 1025U, kMembers}) {
    limits.matches("validator_set", count,
                   Codec::encodeValidatorSet(limits.set(count)));
  }
  require(rejects([&] { (void)Codec::encodeValidatorSet(limits.set(kMembers + 1U)); }),
          "9,620 members must not encode");
  limits.refused("validator_set", kMembers + 1U);

  const auto block = filled(0x42);
  for (const std::size_t count : {1024U, 1025U}) {
    const auto qc = limits.certificate(1440, 1, 2, block, count, count);
    limits.matches("quorum_certificate", count,
                   Codec::encodeQuorumCertificate(qc));
  }
  const auto members = limits.set(kMembers);
  const auto all = limits.certificate(1440, 1, 2, block, kMembers, kMembers);
  limits.matches("quorum_certificate", kMembers,
                 Codec::encodeQuorumCertificate(all));
  require(Codec::verifyQuorumCertificate(all, members),
          "a certificate signed by every possible member must verify");

  // With nearly equal weights the smallest quorum still needs 6,413 signers.
  const auto smallest = limits.certificate(1440, 1, 2, block, kMembers, 6413);
  limits.matches("quorum_certificate", 6413,
                 Codec::encodeQuorumCertificate(smallest));
  require(Codec::verifyQuorumCertificate(smallest, members),
          "the smallest quorum of the largest set must verify");
  auto below = limits.certificate(1440, 1, 2, block, kMembers, 6412);
  require(below.signedWeight < below.requiredWeight &&
              rejects([&] { (void)Codec::encodeQuorumCertificate(below); }),
          "one signer fewer is below the strict quorum");

  auto over = all;
  over.votes.push_back({filled(0xff), 1, {}});
  require(rejects([&] { (void)Codec::encodeQuorumCertificate(over); }),
          "9,620 votes must not encode");
  limits.refused("quorum_certificate", kMembers + 1U);
}

Codec::BlockBody maximumBody(const Codec::PrivateKeyBytes &seed) {
  Codec::BlockBody body;
  for (std::uint64_t n = 0; n < 250U; ++n) {
    Codec::Transaction tx;
    tx.chainId = kChain;
    tx.genesisHash = filled(0x70);
    tx.type = 2;
    tx.senderKey = Codec::deriveEd25519PublicKey(seed);
    tx.nonce = n + 1U;
    tx.expiryHeight = 2;
    tx.amount = 1;
    tx.fee = 1;
    tx.decodedPayload = Codec::BurnPayload{};
    for (std::uint64_t j = 0; j < (n < 128U ? 124U : 123U); ++j) {
      Digest lot{};
      lot[30] = static_cast<unsigned char>(n + 1U);
      lot[31] = static_cast<unsigned char>(j + 1U);
      tx.inputLots.push_back(lot);
    }
    tx.signature = Codec::signDomainPreimage(
        "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), seed);
    body.transactions.push_back(std::move(tx));
  }
  for (const unsigned char tag : {10, 9}) {
    body.systemRecords.push_back({tag, {}, {}, Bytes(32, tag)});
  }
  require(Codec::encodeBlockBody(body).size() ==
              Primitives::maxObjectBytes(Kind::BLOCK_BODY),
          "the body must fill its cap");
  return body;
}

std::vector<Codec::Receipt> receiptsWith(std::size_t effects) {
  std::vector<Codec::Receipt> receipts;
  while (effects != 0) {
    Codec::Receipt receipt;
    receipt.txOrRecordId = filled(0x11);
    receipt.units = receipt.fee = 1;
    receipt.postStateRoot = filled(0x42);
    for (std::size_t n = 0; n < std::min<std::size_t>(effects, 256U); ++n) {
      Digest id{};
      id[30] = static_cast<unsigned char>(n >> 8U);
      id[31] = static_cast<unsigned char>(n);
      receipt.effectIds.push_back(id);
    }
    effects -= receipt.effectIds.size();
    receipts.push_back(std::move(receipt));
  }
  return receipts;
}

Codec::Header maximumHeader(const Limits &limits, const Codec::BlockBody &body,
                            const std::vector<Codec::Receipt> &receipts,
                            const Codec::QuorumCertificate &parent) {
  Codec::Header h;
  h.chainId = kChain;
  h.genesisHash = filled(0x70);
  h.height = 1441;
  h.ruleSetHash = h.nextRuleSetHash = filled(0x91);
  h.parentId = filled(0x42);
  h.time = 1;
  h.proposer = limits.signers().front().entry.validatorId;
  h.validatorSetRoot = h.nextValidatorSetRoot = parent.setRoot;
  h.parameterRoot = filled(0x46);
  h.baseFeePerUnit = 1;
  h.parentQcHash = Codec::hashQuorumCertificate(parent);
  h.bodyRoot = Codec::hashBlockBody(body);
  std::vector<Bytes> txs;
  std::vector<Bytes> rows;
  for (const auto &tx : body.transactions) {
    txs.push_back(Codec::encodeTransaction(tx));
  }
  for (const auto &receipt : receipts) {
    rows.push_back(Codec::encodeReceipt(receipt));
  }
  h.txRoot = Primitives::merkleRoot("tx", txs);
  h.receiptRoot = Primitives::merkleRoot("receipt", rows);
  h.evidenceRoot = Primitives::merkleRoot("evidence", {});
  h.stateRoot = filled(0x62);
  h.bodyBytes = Primitives::maxObjectBytes(Kind::BLOCK_BODY);
  h.resourceUnits = 1;
  return h;
}

Bytes envelope(const Codec::PrivateKeyBytes &seed, std::uint16_t type,
               Codec::NetworkMessageVariant payload) {
  Codec::NetworkEnvelope env;
  env.chainId = kChain;
  env.genesisHash = filled(0x70);
  env.type = type;
  env.senderId = Codec::derivePeerId(Codec::deriveEd25519PublicKey(seed));
  env.sequence = 1;
  env.createdAt = 1;
  env.ttlSeconds = 30;
  env.decodedPayload = std::move(payload);
  env.payloadBytes = Codec::encodeNetworkPayload(type, env.decodedPayload);
  env.payloadHash = Primitives::hash("NET-PAYLOAD", env.payloadBytes);
  env.signature = Codec::signDomainPreimage(
      "SIGN/ENVELOPE", Codec::encodeNetworkEnvelopeUnsignedPreimage(env), seed);
  const auto frame = Codec::encodeNetworkFrame(env);
  require(frame.size() <= Codec::MAX_NETWORK_FRAME_BYTES,
          "the frame must fit the transport");
  return Codec::encodeNetworkEnvelope(env);
}

void testContainers(Limits &limits) {
  for (const std::size_t count : {256U, 257U}) {
    const auto receipt = receiptsWith(256).front();
    if (count == 256U) {
      limits.matches("receipt_effects", count, Codec::encodeReceipt(receipt));
    } else {
      auto over = receipt;
      over.effectIds.push_back(filled(1));
      require(rejects([&] { (void)Codec::encodeReceipt(over); }),
              "257 effects must not encode");
      limits.refused("receipt_effects", count);
    }
  }

  const auto seed = filled(1);
  const auto body = maximumBody(seed);
  const auto parent =
      limits.certificate(1440, 1, 2, filled(0x42), kMembers, kMembers);
  constexpr std::size_t kEffects = 32'392;

  Codec::Proposal proposal;
  proposal.header =
      maximumHeader(limits, body, receiptsWith(kEffects), parent);
  proposal.body = body;
  proposal.round = 1;
  proposal.proposer = limits.signers()[1].entry.validatorId;
  proposal.parentQc = parent;
  proposal.validRound = 0;
  proposal.validPrevoteQc = limits.certificate(
      1441, 0, 1, Codec::hashHeader(proposal.header), kMembers, kMembers);
  proposal.signature = Codec::signDomainPreimage(
      "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(proposal),
      limits.signers()[1].seed);
  limits.matches("proposal", kMembers, Codec::encodeProposal(proposal));
  limits.matches("envelope_8", 1,
                 envelope(seed, 8, Codec::ProposalMessage{proposal}));

  const auto artifactWith = [&](std::size_t effects) {
    Codec::FinalizedArtifact artifact;
    artifact.body = body;
    artifact.receipts = receiptsWith(effects);
    artifact.header = maximumHeader(limits, body, artifact.receipts, parent);
    artifact.parentQc = parent;
    artifact.finalQc = limits.certificate(
        1441, 1, 2, Codec::hashHeader(artifact.header), kMembers, kMembers);
    return artifact;
  };
  const auto artifact = artifactWith(kEffects);
  limits.matches("finalized_artifact", kEffects,
                 Codec::encodeFinalizedArtifact(artifact));
  limits.matches("envelope_11", 1,
                 envelope(seed, 11, Codec::FinalizedMessage{artifact}));
  limits.matches("envelope_13", 1,
                 envelope(seed, 13, Codec::BlockRangeResponseMessage{1, {artifact}}));
  const auto over = artifactWith(kEffects + 1U);
  require(rejects([&] { (void)Codec::encodeFinalizedArtifact(over); }),
          "receipts must leave room for both maximal certificates");
  limits.refused("finalized_artifact", kEffects + 1U);
}

void testSnapshotOverFourMebibytes(const VectorFile &file,
                                   const Limits &limits) {
  const auto &summary = file.section("snapshot", 1).front();
  const auto header = Codec::decodeHeader(summary.bytes("header_hex"));
  const auto members = limits.set(kMembers);
  const auto owner =
      Codec::deriveAccountId(Codec::deriveEd25519PublicKey(filled(1)));

  std::vector<Codec::StateLeaf> leaves;
  for (std::uint32_t n = 0; n < summary.number("lots"); ++n) {
    const auto id = Primitives::hash("TEST-LIMIT-LOT", u32(n));
    leaves.push_back({2, {id.begin(), id.end()}, {},
                      Codec::CoinLotStateValue{filled(0x42), owner, n + 1U, 1, 5, 0}});
  }
  std::sort(leaves.begin(), leaves.end(),
            [](const auto &a, const auto &b) { return a.key < b.key; });
  Codec::ProposerScheduleStateValue schedule;
  Codec::LivenessWindowStateValue window;
  schedule.setRoot = window.setRoot = Codec::hashValidatorSet(members);
  schedule.lastFinalizedHeight = window.lastFinalizedHeight = 1441;
  window.epoch = 1;
  for (std::size_t n = 0; n < members.entries.size(); ++n) {
    const auto &entry = members.entries[n];
    schedule.totalWeight += entry.weight;
    schedule.entries.push_back(
        {entry.validatorId, static_cast<Codec::Int128>(n % 5U) - 2});
    window.entries.push_back({entry.validatorId, entry.weight, 0});
  }
  window.totalWeight = schedule.totalWeight;
  leaves.push_back({12, Bytes(32, 0), {}, schedule});
  leaves.push_back({13, Bytes(32, 0), {}, window});
  require(leaves.size() == summary.number("leaves") &&
              Primitives::hex(header.stateRoot) == summary.text("state_root_hex"),
          "state recipe");

  const auto pages = Reader::paginate(header, leaves);
  const auto &published = file.section("snapshot_pages", summary.number("pages"));
  require(pages.size() == published.size() && pages.size() > 2U,
          "the multi-page vector must include an interior page");
  std::size_t bytes = 0;
  Reader reader(header);
  require(!reader.complete(), "an empty reader is incomplete");
  for (std::size_t n = 0; n < pages.size(); ++n) {
    const auto raw = Codec::encodeStateSnapshot(pages[n]);
    require(raw.size() == published[n].number("size") &&
                sha256(raw) == published[n].text("sha256_hex") &&
                raw.size() <= Primitives::maxObjectBytes(Kind::STATE_SNAPSHOT),
            "page bytes differ from the published sequence");
    const auto page = Codec::decodeStateSnapshot(raw);
    if (n + 1U < pages.size()) {
      require(!reader.add(pages[n + 1U]), "a page cannot be skipped");
    }
    require(reader.add(page) && !reader.add(page),
            "the next page is accepted exactly once");
    require(reader.complete() == (n + 1U == pages.size()),
            "only the last page completes the state");
    for (const auto &leaf : page.leaves) {
      bytes += Codec::encodeStateLeaf(leaf).size() + 4U;
    }
  }
  require(bytes == summary.number("state_bytes") && bytes > 4U * 1024U * 1024U,
          "the state must exceed one envelope");

  std::vector<Digest> hashes;
  for (const auto &leaf : leaves) {
    hashes.push_back(Merkle::leafHash("state", hashes.size(),
                                      Codec::encodeStateLeaf(leaf)));
  }
  for (const auto &page : pages) {
    const auto size = static_cast<std::uint32_t>(page.leaves.size());
    require(page.rangeProof ==
                Merkle::proveRange("state", hashes, page.firstIndex, size),
            "batched snapshot proofs must equal the original range proofs");
  }

  // A valid proof does not make a noncanonical split acceptable.
  auto small = pages.front();
  small.leaves.pop_back();
  const auto count = static_cast<std::uint32_t>(small.leaves.size());
  small.rangeProof = Merkle::proveRange("state", hashes, 0, count);
  auto next = pages.front();
  next.leaves.erase(next.leaves.begin(), next.leaves.end() - 1);
  next.firstIndex = count;
  next.rangeProof = Merkle::proveRange("state", hashes, count, 1);
  Reader greedy(header);
  require(greedy.add(small) && !greedy.add(next) && !greedy.complete(),
          "a short page leaves a different sequence");
  auto other = header;
  ++other.resourceUnits;
  require(!Reader(other).add(pages.front()),
          "a page for another header must be rejected");
}

// Two pages can each be valid while one key backs two validators.
void testConsensusKeysAcrossPages() {
  Codec::Header header;
  header.chainId = "test";
  header.height = 1;
  header.time = 1;
  header.ruleSetHash = header.nextRuleSetHash = filled(0x91);
  const auto build = [&](bool duplicate) {
    std::vector<Codec::StateLeaf> leaves;
    std::vector<Bytes> encoded;
    for (std::uint32_t n = 0; n < 2000; ++n) {
      Digest id{};
      id[30] = static_cast<unsigned char>(n >> 8U);
      id[31] = static_cast<unsigned char>(n);
      id[0] = 1;
      auto consensusKey = id;
      if (duplicate && n == 1999) {
        consensusKey[30] = consensusKey[31] = 0;
      }
      leaves.push_back({4, {id.begin(), id.end()}, {},
                        Codec::ValidatorStateValue{id, consensusKey, 2, 0, 0, 0,
                                                   id, {}, 0}});
      encoded.push_back(Codec::encodeStateLeaf(leaves.back()));
    }
    header.stateRoot = Primitives::merkleRoot("state", encoded);
    return Reader::paginate(header, leaves);
  };
  for (const bool duplicate : {false, true}) {
    const auto pages = build(duplicate);
    require(pages.size() > 1, "the registry must span several pages");
    Reader reader(header);
    bool accepted = true;
    for (const auto &page : pages) {
      accepted = accepted && reader.add(page);
    }
    require(accepted == !duplicate && reader.complete() == !duplicate,
            "a consensus key belongs to one validator in the whole state");
  }
}

void testRangeProofs() {
  for (const std::uint32_t size : {1U, 2U, 3U, 7U, 8U, 13U}) {
    std::vector<Bytes> elements;
    std::vector<Digest> hashes;
    for (std::uint32_t n = 0; n < size; ++n) {
      elements.push_back(Bytes(1, static_cast<unsigned char>(n)));
      hashes.push_back(Merkle::leafHash("state", n, elements.back()));
    }
    const auto root = Merkle::root("state", elements);
    for (std::uint32_t first = 0; first < size; ++first) {
      for (std::uint32_t count = 1; first + count <= size; ++count) {
        const std::vector<Bytes> range(
            elements.begin() + static_cast<std::ptrdiff_t>(first),
            elements.begin() + static_cast<std::ptrdiff_t>(first + count));
        const auto proof = Merkle::proveRange("state", hashes, first, count);
        const auto rebuilt = [&](std::uint32_t at, const auto &values,
                                 const auto &siblings) {
          return Merkle::rootFromRange("state", size, at, values, siblings);
        };
        require(rebuilt(first, range, proof) == std::optional(root),
                "every range must prove the root");
        auto extra = proof;
        extra.push_back(root);
        require(!rebuilt(first, range, extra), "an extra hash must fail");
        if (!proof.empty()) {
          auto missing = proof;
          missing.pop_back();
          require(!rebuilt(first, range, missing), "a missing hash must fail");
        }
        auto changed = range;
        changed.back().push_back(0);
        require(rebuilt(first, changed, proof) != std::optional(root),
                "a changed leaf must fail");
      }
    }
    require(rejects([&] { (void)Merkle::proveRange("state", hashes, 0, size + 1U); }) &&
                rejects([&] { (void)Merkle::proveRange("state", hashes, 0, 0); }) &&
                !Merkle::rootFromRange("state", size, size, {elements[0]}, {}),
            "a range must lie inside the tree");
  }
  // The proof of one leaf in the largest tree is 32 hashes deep, not 2^32.
  const std::vector<Digest> path(32);
  require(Merkle::rootFromRange("state", 0xffffffffU, 0, {Bytes{0}}, path) &&
              !Merkle::rootFromRange("tx", 0xffffffffU, 0, {Bytes{0}}, path),
          "only the state tree may pass the wire list limit");
}

} // namespace

int main() {
  try {
    const VectorFile file(nodo::test::readSpecFile("v1-proposal-vectors.json"));
    testRangeProofs();
    testConsensusKeysAcrossPages();
    Limits limits(file);
    testMembershipAndQuorum(limits);
    testContainers(limits);
    testSnapshotOverFourMebibytes(file, limits);
    limits.done();
    std::cout << "V1 size limit tests passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 size limit tests failed: " << error.what() << "\n";
    return 1;
  }
}
