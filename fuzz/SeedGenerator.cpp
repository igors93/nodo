#include "EncryptedFrameFixture.hpp"
#include "FundingFixture.hpp"
#include "HandshakeFixture.hpp"
#include "JournalSeeds.hpp"
#include "LocalSeeds.hpp"
#include "ProposalFixture.hpp"
#include "ProtectionFixture.hpp"

#include "../tests/archive/ArchiveTestSupport.hpp"
#include "../tests/common/HistoryChainFixture.hpp"
#include "../tests/common/V1AuthenticatedPeer.hpp"
#include "../tests/common/TestnetCandidateGenesisFixture.hpp"

#include "config/GenesisDocumentCodec.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ProtocolEvidence.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorPenaltyRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/SlashingEvidenceMessages.hpp"
#include "node/history/CheckpointBootstrap.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/HistorySyncMessages.hpp"
#include "p2p/DiscoveryService.hpp"
#include "p2p/PeerReconnectionPolicy.hpp"
#include "p2p/TcpTransportFrameCodec.hpp"
#include "p2p/TransportFrameCodec.hpp"
#include "serialization/ProtocolMessageCodec.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "../tests/common/HashTestSupport.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using Bytes = std::vector<unsigned char>;
using Json = nlohmann::json;
using V1 = serialization::V1CanonicalCodec;

constexpr std::int64_t kTime = 1900000000;

// Seeds are files <output>/<target>/<name>. The first byte is the decoder
// number in the target's switch; the rest is the untrusted input.
class Corpus {
public:
  explicit Corpus(std::filesystem::path root) : m_root(std::move(root)) {}

  template <typename Content>
  void add(const std::string &target, int decoder, const std::string &name,
           const Content &content) {
    if (content.empty()) {
      throw std::runtime_error("empty seed: " + target + "/" + name);
    }
    const std::filesystem::path directory = m_root / target;
    if (m_targets.insert(target).second) {
      std::filesystem::remove_all(directory);
      std::filesystem::create_directories(directory);
    }
    if (std::filesystem::exists(directory / name)) {
      throw std::runtime_error("duplicate seed: " + target + "/" + name);
    }
    std::ofstream file(directory / name, std::ios::binary);
    file.put(static_cast<char>(decoder));
    file.write(reinterpret_cast<const char *>(content.data()),
               static_cast<std::streamsize>(content.size()));
    if (!file.flush()) {
      throw std::runtime_error("cannot write seed: " + target + "/" + name);
    }
    ++m_count;
  }

  std::size_t count() const { return m_count; }

private:
  std::filesystem::path m_root;
  std::set<std::string> m_targets;
  std::size_t m_count = 0;
};

Json readJson(const std::filesystem::path &path) {
  std::ifstream file(path, std::ios::binary);
  if (!file.is_open()) {
    throw std::runtime_error("cannot read " + path.string());
  }
  return Json::parse(file);
}

Bytes hexField(const Json &object, const char *name) {
  return crypto::hexDecode(object.at(name).get<std::string>());
}

Bytes prefixed(int first, const Bytes &bytes) {
  Bytes result{static_cast<unsigned char>(first)};
  result.insert(result.end(), bytes.begin(), bytes.end());
  return result;
}

std::string prefixed(int first, const std::string &text) {
  return std::string(1, static_cast<char>(first)) + text;
}

// Protocol v1 objects, from the published vectors.
void addV1Objects(Corpus &corpus, const std::filesystem::path &source) {
  const Json objects = readJson(source / "docs/spec/v1-object-vectors.json");
  for (const auto &[name, vector] : objects.at("vectors").items()) {
    const Bytes bytes = hexField(vector, "bytes_hex");
    if (name == "transaction") {
      corpus.add("transaction", 0, "v1-" + name, bytes);
    } else if (name == "vote") {
      corpus.add("vote", 0, "v1-" + name, bytes);
    } else if (name == "evidence") {
      corpus.add("vote", 1, "v1-" + name, bytes);
    } else if (name == "quorum_certificate") {
      corpus.add("quorum_certificate", 0, "v1-" + name, bytes);
    } else if (name == "genesis") {
      corpus.add("genesis", 1, "v1-" + name, bytes);
    } else if (name == "state_snapshot") {
      corpus.add("snapshot", 2, "v1-" + name, bytes);
    } else if (name == "network_envelope") {
      corpus.add("network_message", 0, "v1-" + name, bytes);
      corpus.add("network_message", 1, "v1-frame",
                 V1::encodeNetworkFrame(V1::decodeNetworkEnvelope(bytes)));
    } else {
      corpus.add("block", 0, "v1-" + name, bytes);
    }
  }
  const Json &handshake = objects.at("handshake_transcript");
  corpus.add("network_message", 0, "v1-hello",
             hexField(handshake, "initiator_hello_hex"));
  corpus.add("network_message", 0, "v1-challenge",
             hexField(handshake, "responder_challenge_hex"));
  corpus.add("network_message", 4, "v1-transcript",
             hexField(handshake, "preimage_hex"));
  corpus.add("network_message", 3, "v1-peer-record",
             hexField(objects.at("signed_peer_record"), "record_hex"));

  const Json vectors =
      readJson(source / "docs/spec/v1-conformance-vectors.json");
  for (const Json &vector : vectors.at("transactions")) {
    corpus.add("transaction", 0,
               "v1-type-" + std::to_string(vector.at("type").get<int>()) +
                   "-" + vector.at("name").get<std::string>(),
               hexField(vector, "transaction_hex"));
  }
  for (const Json &vector : vectors.at("state_leaves")) {
    corpus.add("snapshot", 3,
               "v1-domain-" + std::to_string(vector.at("domain").get<int>()),
               hexField(vector, "leaf_hex"));
  }
  for (const Json &vector : vectors.at("system_records")) {
    corpus.add("network_message", 5,
               "v1-record-" + std::to_string(vector.at("tag").get<int>()),
               hexField(vector, "record_hex"));
  }
  for (const Json &vector : vectors.at("double_proposal_evidence")) {
    corpus.add("vote", 1, "v1-double-proposal-evidence",
               hexField(vector, "bytes_hex"));
  }
  for (const auto &item : vectors.at("invalid")) {
    const auto &schema = item.at("schema");
    const auto name = "invalid-" + item.at("name").get<std::string>();
    const auto raw = hexField(item, "bytes_hex");
    if (schema == "top_level") {
      corpus.add("block", 0, name, raw);
    } else if (schema == "state_leaf") {
      corpus.add("snapshot", 3, name, raw);
    } else if (schema == "peer_record" || schema == "system_record") {
      corpus.add("network_message", schema == "peer_record" ? 3 : 5, name, raw);
    } else {
      throw std::runtime_error("unmapped conformance vector " + name);
    }
  }
  for (const Json &vector : vectors.at("state_pages")) {
    corpus.add("snapshot", 2, "v1-page-" + vector.at("name").get<std::string>(),
               hexField(vector, "bytes_hex"));
  }
  const Json proposals = readJson(source / "docs/spec/v1-proposal-vectors.json");
  for (const Json &vector : proposals.at("proposals")) {
    corpus.add("block", 0, "v1-proposal-" + vector.at("name").get<std::string>(),
               hexField(vector, "bytes_hex"));
  }
  for (const Json &vector : proposals.at("certificates")) {
    corpus.add("quorum_certificate", 0,
               "v1-parent-" + vector.at("name").get<std::string>(),
               hexField(vector, "bytes_hex"));
  }
  for (const Json &vector : proposals.at("round_trace")) {
    corpus.add(vector.at("kind").get<int>() == 9 ? "vote" : "block",
               vector.at("kind").get<int>() == 9 ? 1 : 0,
               "v1-round-" + vector.at("name").get<std::string>(),
               hexField(vector, "bytes_hex"));
  }
  for (const Json &vector : vectors.at("network_messages")) {
    const int type = vector.at("type").get<int>();
    corpus.add("network_message", 2, "v1-message-" + std::to_string(type),
               prefixed(type, hexField(vector, "payload_hex")));
  }
}

void addRuntimeSignatures(Corpus &corpus, const std::filesystem::path &source) {
  const Json data = readJson(source / "docs/spec/runtime-profile-vectors.json");
  const auto name = [](const Json &row) {
    return "bls-" + row.at("name").get<std::string>();
  };
  int signer = 0;
  for (const auto &vote : data.at("metered_bls_votes")) {
    const auto id = name(vote) + "-" + std::to_string(signer++);
    corpus.add("vote", 2, id, hexField(vote, "bytes_hex"));
    corpus.add("transaction", 2, id, hexField(vote, "bundle_hex"));
  }
  for (const auto &qc : data.at("metered_bls_certificates")) {
    corpus.add("quorum_certificate", qc.at("name") == "prevote" ? 3 : 1,
               name(qc), hexField(qc, "bytes_hex"));
  }
  // Live proposals include the three metering fields. Keep the older
  // headers as archival positives and their full proposals as live negatives.
  for (const bool historical : {false, true}) {
    const std::string prefix = historical ? "historical-" : "";
    for (const auto &p : data.at(historical ? "bls_proposals" : "metered_bls_proposals")) {
      corpus.add("block", 4, prefix + name(p), hexField(p, "bytes_hex"));
      corpus.add("block", 9, prefix + name(p) + "-header", hexField(p, "header_hex"));
    }
    for (const auto &row : data.at(historical ? "objects" : "metered_objects")) {
      if (row.at("kind") == 269) {
        corpus.add("vote", 4, prefix + "bls-conflict", hexField(row, "bytes_hex"));
      }
    }
  }
  corpus.add("record", 6, "bls-registry", hexField(data.at("bls_registry").at(0), "bytes_hex"));
  int index = 0;
  for (const auto &v : data.at("bls_validators")) {
    corpus.add("record", 8, "bls-registration-" + std::to_string(index++),
               hexField(v, "registration_hex"));
  }
}

Bytes frames(const std::vector<Bytes> &items) {
  Bytes result;
  for (const auto &item : items) {
    for (int shift : {24, 16, 8, 0}) {
      result.push_back(static_cast<unsigned char>(item.size() >> shift));
    }
    result.insert(result.end(), item.begin(), item.end());
  }
  return result;
}

void addNodeInputs(Corpus &corpus, const std::filesystem::path &source) {
  const Json data = readJson(source / "docs/spec/v1-node-vectors.json");
  const auto &genesis = data.at("genesis").at(0);
  const auto &one = data.at("blocks").at(0);
  const auto &two = data.at("blocks").at(1);
  const auto first = hexField(one, "artifact_hex");
  corpus.add("v1_node", 0, "genesis", hexField(genesis, "genesis_hex"));
  corpus.add("v1_node", 1, "proposal", hexField(two, "proposal_hex"));
  corpus.add("v1_node", 2, "artifact", hexField(two, "artifact_hex"));
  corpus.add("v1_node", 3, "ledger", frames({first, hexField(two, "artifact_hex")}));
  corpus.add("v1_node", 4, "snapshot", hexField(one, "snapshot_hex"));
  corpus.add("v1_node", 5, "evidence", hexField(two, "evidence_hex"));
  corpus.add("v1_node", 6, "transaction", hexField(two, "transaction_hex"));
  test::v1::Peer peer{genesis.at("chain").get<std::string>(),
                      V1::hashGenesis(V1::decodeGenesis(hexField(genesis, "genesis_hex")))};
  test::v1::Connection session(peer);
  const auto transcript = V1::encodeHandshakeTranscript(session.transcript);
  const auto auth = peer.frame(session.auth);
  const auto frame = peer.frame(V1::FinalizedMessage{V1::decodeFinalizedArtifact(first)});
  const auto pin = serialization::V1EncodingPrimitives::hash("SIGN/HANDSHAKE", transcript);
  auto captured = frames({transcript, auth, frame});
  captured.insert(captured.begin(), pin.begin(), pin.end());
  corpus.add("v1_node", 7, "capture", captured);
  corpus.add("v1_node", 8, "peer", frame);
  corpus.add("v1_node", 9, "finalize",
             frames({hexField(two, "proposal_hex"), hexField(two, "certificate_hex")}));
  corpus.add("v1_node", 10, "reload", frames({first, hexField(two, "artifact_hex")}));
  auto truncated = frames({first, hexField(two, "artifact_hex")});
  truncated.pop_back();
  corpus.add("v1_node", 10, "reload-truncated", truncated);
  for (const auto &invalid : data.at("invalid")) {
    const auto name = invalid.at("name").get<std::string>();
    corpus.add("v1_node", 1, "proposal-" + name, hexField(invalid, "proposal_hex"));
    corpus.add("v1_node", 2, "artifact-" + name, hexField(invalid, "artifact_hex"));
  }
}

// Votes, evidence and proposals signed by real development keys.
void addConsensusObjects(Corpus &corpus, const core::Block &block) {
  const fuzz::ProposalFixture fixture;
  const auto &provider = fixture.provider;
  const auto &key = fixture.key;
  const auto &address = fixture.address;
  const auto vote = [&](const crypto::Hash256 &hash) {
    return consensus::ValidatorVoteRecord::createVote(
        address, key.publicKey(), key.privateKeyForSigningOnly(), 7, hash,
        crypto::sha256("previous"), 2,
        consensus::ValidatorVoteDecision::PRECOMMIT, kTime,
        provider);
  };
  const consensus::DoubleVoteEvidence evidence(
      vote(crypto::sha256("a")), vote(crypto::sha256("b")), kTime + 1);

  const auto proposal = [&](const core::Block &candidate) {
    return node::SignedBlockProposalMessage::sign(
        candidate, address, key.publicKey(), key.privateKeyForSigningOnly(), 1,
        kTime, provider, crypto::sha256("fuzz-genesis"));
  };
  const core::Block alternate(block.index(), block.parent(), block.records(),
                              block.timestamp() + 1, block.stateRoot(), block.receiptsRoot());
  const auto first = proposal(block);
  const auto second = proposal(alternate);
  const consensus::ProposerEquivocationEvidence equivocation(
      first.signedHeader(), second.signedHeader(), kTime + 2);

  corpus.add("vote", 2, "vote", vote(crypto::sha256("a")).encode());
  corpus.add("vote", 3, "double-vote", evidence.encode());
  corpus.add("vote", 4, "equivocation", equivocation.encode());
  corpus.add("vote", 5, "record", evidence.toRecord().encode());
  corpus.add("vote", 6, "announcement",
             node::SlashingEvidenceAnnouncement("localnet", "nodo-localnet-1",
                                                "node-a", evidence, kTime + 2)
                 .encode());
  corpus.add("vote", 7, "inventory",
             node::SlashingEvidenceInventory("localnet", "nodo-localnet-1",
                                             "node-a", {evidence.evidenceId()},
                                             kTime + 2)
                 .encode());
  corpus.add("vote", 8, "request",
             node::SlashingEvidenceRequest("localnet", "nodo-localnet-1",
                                           "node-a", evidence.evidenceId(),
                                           kTime + 2)
                 .encode());
  corpus.add("vote", 9, "response",
             node::SlashingEvidenceResponse("localnet", "nodo-localnet-1",
                                            "node-a", evidence, kTime + 2)
                 .encode());
  corpus.add("vote", 6, "equivocation-announcement",
             node::SlashingEvidenceAnnouncement("localnet", "nodo-localnet-1",
                                                "node-a", equivocation, kTime + 2)
                 .encode());
  corpus.add("block", 4, "proposal", first.encode());

  const auto prevote = [&](const core::Block &target) {
    constexpr auto step = consensus::ValidatorVoteDecision::PREVOTE;
    const auto ballot = consensus::ValidatorVoteRecord::createVote(
        address, key.publicKey(), key.privateKeyForSigningOnly(),
        target.index(), target.hash(), target.previousHash(), 1, step,
        kTime + 1, provider);
    const auto result = consensus::QuorumCertificateBuilder::buildFromVotes(
        target.index(), target.hash(), target.previousHash(), 1, {ballot},
        fixture.validators, fixture.policy, provider, 2, 3, step);
    if (!result.certified()) {
      throw std::runtime_error("Cannot create PREVOTE seed: " + result.reason());
    }
    return result.certificate();
  };
  const auto certified = [&](const consensus::QuorumCertificate &qc) {
    return node::SignedBlockProposalMessage::sign(
        block, address, key.publicKey(), key.privateKeyForSigningOnly(), 2,
        kTime + 2, provider, crypto::sha256("fuzz-genesis"),
        consensus::ProposalJustification::unlockQuorumCertificate(qc));
  };
  const auto valid = prevote(block);
  const auto wrong = prevote(alternate);
  const auto proposalWithQc = certified(valid);
  const auto bytes = proposalWithQc.encode();
  const auto header = proposalWithQc.signedHeader().encode();
  constexpr std::size_t prefix = 8;
  corpus.add("block", 9, "proposal-signed-header", header);
  corpus.add("block", 4, "proposal-header-only",
             bytes.substr(0, prefix + header.size()));
  corpus.add("block", 4, "proposal-header-truncated",
             bytes.substr(0, prefix + header.size() - 1));
  corpus.add("block", 4, "proposal-body-truncated",
             bytes.substr(0, bytes.size() - 1));
  corpus.add("block", 6, "unlock-prevote", proposalWithQc.justification().encode());
  corpus.add("block", 4, "proposal-pre-vote", bytes);

  // Distinguish substitution after signing from a correctly signed header
  // committing to a QC for another value or an invalid aggregate.
  auto other = certified(wrong).encode();
  corpus.add("block", 4, "proposal-qc-wrong-value", other);
  other.replace(prefix, header.size(), header);
  corpus.add("block", 4, "proposal-qc-substitution", other);
  const consensus::QuorumCertificate stale(
      valid.blockIndex(), valid.blockHash(), valid.previousHash(),
      valid.round(), valid.requiredVotingWeight(), valid.totalVotingWeight(),
      valid.signedVotingWeight(), valid.validatorSetRoot(), valid.signerBitmap(),
      valid.voteTimestamps(), valid.voteReason(),
      wrong.aggregateSignature(), valid.decision());
  corpus.add("block", 4, "proposal-qc-bad-signature", certified(stale).encode());
}

void addTransactionPayloads(Corpus &corpus) {
  const auto key =
      crypto::KeyPair::createDeterministicBls12381KeyPair("fuzz-payload");
  const std::string address =
      crypto::AddressDerivation::deriveFromPublicKey(
          crypto::KeyPair::createDeterministicBls12381KeyPair("fuzz-old-key")
              .publicKey())
          .value();
  const std::string proof =
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          key.publicKey(), key.privateKeyForSigningOnly());
  corpus.add("transaction", 4, "registration",
             core::ValidatorRegistrationPayload(key.publicKey(), nodo::core::ValidatorMetadataId{"fuzz-meta"},
                                                proof)
                 .encode());
  corpus.add("transaction", 5, "rotation",
             core::ValidatorKeyRotationPayload(address, key.publicKey(),
                                               nodo::core::ValidatorMetadataId{"fuzz-meta"}, 5, nodo::core::RotationReasonId{"fuzz-reason"},
                                               proof)
                 .encode());
  corpus.add("transaction", 6, "proposal",
             core::GovernanceProposalPayload::parameterChange(
                 nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 100, 50)
                 .encode());
  corpus.add("transaction", 7, "vote",
             core::GovernanceVotePayload(crypto::sha256("fuzz-proposal"), address,
                                         core::GovernanceVoteChoice::YES)
                 .encode());
}

// The payload of every economic ledger record type.
void addLedgerPayloads(Corpus &corpus) {
  const utils::Amount amount = utils::Amount::fromRawUnits(500);
  const auto hash = [](const char *label) { return crypto::sha256(label); };
  const auto add = [&](int decoder, const std::string &name,
                       const std::string &text) {
    corpus.add("block", 8, "payload-" + name, prefixed(decoder, text));
  };
  add(0, "work",
      economics::ValidationWorkRecord(
          "validator-a", 1, economics::ValidationWorkType::VALIDATE_BLOCK,
          economics::ValidationWorkResult::ACCEPTED, hash("target"),
          hash("evidence"), 1,
          kTime)
          .encode());
  add(1, "score",
      economics::ValidatorScoreRecord(
          "validator-a", 1, 50, 60,
          economics::ValidatorScoreReason::CONSISTENT_VALIDATION,
          hash("evidence"),
          kTime)
          .encode());
  add(2, "epoch",
      economics::ProtectionEpoch(1, 1, 10, amount, amount, 10000).encode());
  add(3, "reward",
      economics::GenesisRewardRecord(
          4, "validator-a", amount,
          economics::GenesisRewardReason::NETWORK_PROTECTION, hash("summary"),
          "NODO_EPOCH_EMISSION_POLICY_V1", hash("block"), kTime)
          .encode());
  add(4, "penalty",
      economics::ValidatorPenaltyRecord(
          "validator-a", 1, 2, 60, 50,
          economics::ValidatorPenaltyReason::DOUBLE_SIGN,
          economics::ValidatorPenaltyAction::SCORE_REDUCTION, hash("evidence"),
          crypto::sha256("a"), crypto::sha256("b"), nodo::test::testHash("signature-a"),
          nodo::test::testHash("signature-b"), kTime)
          .encode());
  add(5, "mint",
      economics::MintRecord(hash("mint-1"), hash("auth-1"), "recipient", amount,
                            economics::MintReason::GENESIS_ALLOCATION, 1, 10,
                            hash("block"), kTime)
          .encode());
  add(6, "evidence",
      economics::ProtocolEvidence(
          hash("evidence-1"), economics::ProtocolEvidenceType::P2P_INVALID_MESSAGE,
          "peer-a", "node-a", 100, 1, "p2p.invalid_message", hash("payload"),
          "Message failed validation.", kTime)
          .encode());
}

// Blocks, certificates, checkpoints and snapshots of a chain finalized by the
// production pipeline.
void addChainObjects(Corpus &corpus) {
  test::HistoryChainFixture chain("fuzz-seeds-" + std::to_string(kTime));
  chain.produce(8);
  nodo::fuzz::addLocalSeeds(corpus, chain);
  const node::HistoryStore store(chain.directory());

  for (const std::uint64_t height : {1, 8}) {
    const std::string name = "height-" + std::to_string(height);
    const node::FinalizedBlockArtifact artifact = chain.artifact(height);
    const core::Block &block = artifact.block();
    corpus.add("block", 1, name + "-block", block.encode());
    corpus.add("block", 2, name + "-header", block.header().encode());
    corpus.add("block", 3, name + "-record", block.records().front().encode());
    corpus.add("block", 5, name + "-list",
               serialization::ProtocolMessageCodec::encodeBlockList({block}));
    std::ifstream file(node::FinalizedBlockStore::blockFilePath(
                           chain.directory(), height),
                       std::ios::binary);
    corpus.add("block", 7, name + "-artifact",
               std::string((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>()));
    corpus.add("quorum_certificate", 1, name + "-certificate",
               artifact.quorumCertificate().encode());
    corpus.add("quorum_certificate", 2, name + "-finalized",
               artifact.finalizedRecord().encode());

    const core::Transaction transaction =
        core::Transaction::decode(block.records().front().payload());
    corpus.add("transaction", 1, name + "-transaction",
               transaction.encode());
    corpus.add("transaction", 2, name + "-signatures",
               transaction.signatureBundle().encode());
    corpus.add(
        "transaction", 3, name + "-gossip",
        node::PersistentMempoolStore::encodeForGossip(transaction, kTime));
    corpus.add("network_message", 14, name + "-batch",
               node::PersistentBlockStateSyncCodec::encodeBlockSyncBatch(
                   node::PersistentBlockSyncBatch(
                       "node-a", height, height,
                       {node::PersistentBlockSyncItem(
                           height, block.hash(), block.previousHash(),
                           block.encode(), artifact.postStateRoot(), kTime,
                           artifact.finalizedRecord().encode())},
                       kTime)));
  }
  addConsensusObjects(corpus, chain.artifact(1).block());
  corpus.add("block", 6, "none",
             consensus::ProposalJustification::none().encode());
  corpus.add("block", 6, "unlock",
             consensus::ProposalJustification::unlockQuorumCertificate(
                 chain.artifact(1).quorumCertificate())
                 .encode());

  const auto checkpoint = store.latestCheckpoint();
  if (!checkpoint.has_value()) {
    throw std::runtime_error("the seed chain produced no checkpoint");
  }
  const auto snapshot = store.loadSnapshot(checkpoint->height(), 1U << 24U);
  const auto segment = store.loadSegmentCommitment(0);
  if (!snapshot.has_value() || !segment.has_value()) {
    throw std::runtime_error("the seed chain produced no snapshot or segment");
  }
  const node::FastSyncSnapshot &state = snapshot->state();
  corpus.add("snapshot", 0, "state", state.encode());
  corpus.add("snapshot", 1, "full", snapshot->encode());
  auto participation = snapshot->epoch().encode();
  auto frontier = snapshot->archive().encode();
  corpus.add("snapshot", 9, "epoch", participation);
  corpus.add("snapshot", 10, "frontier", frontier);
  participation.pop_back();
  frontier.pop_back();
  corpus.add("snapshot", 9, "epoch-truncated", participation);
  corpus.add("snapshot", 10, "frontier-truncated", frontier);
  const node::PersistentSnapshotSyncManifest manifest(
      "node-a", state.blockHeight(), state.blockHash(), state.stateRoot(),
      state.digest(), state.createdAt());
  corpus.add("snapshot", 4, "manifest", manifest.serialize());
  corpus.add(
      "snapshot", 5, "manifest-binary",
      node::PersistentBlockStateSyncCodec::encodeSnapshotManifest(manifest));
  const std::vector<std::string> domains{"supply",     "burns",
                                         "staking",    "governance",
                                         "validators", "slashing"};
  for (std::size_t index = 0; index < domains.size(); ++index) {
    corpus.add("snapshot", 6, "domain-" + domains[index],
               prefixed(static_cast<int>(index),
                        state.protocolDomains().at(domains[index])));
  }
  auto lots = state.protocolDomains().at("coin_lots");
  corpus.add("snapshot", 6, "domain-coin_lots", prefixed(6, lots));
  lots.pop_back();
  corpus.add("snapshot", 6, "domain-coin_lots-truncated", prefixed(6, lots));
  corpus.add("snapshot", 7, "checkpoint", checkpoint->encode());
  corpus.add("snapshot", 8, "anchor",
             node::TrustedCheckpointAnchor{checkpoint->height(),
                                           checkpoint->checkpointId()}
                 .serialize());
  corpus.add("history", 1, "segment", segment->encode());
}

void addGovernanceProfiles(Corpus &corpus, const std::filesystem::path &source) {
  const auto profiles = readJson(source / "docs/spec/governance-profile-vectors.json");
  for (const auto &row : profiles.at("states")) {
    const auto version = row.at("profile").get<int>();
    const auto name = "governance-" + std::to_string(version) + "-" +
                      std::to_string(row.at("outcome").get<int>());
    corpus.add("record", version == 13 ? 15 : 5, name, hexField(row, "governance"));
    corpus.add("transaction", version == 13 ? 8 : 6, name, hexField(row, "payload"));
  }
  int index = 0;
  for (const auto &row : profiles.at("rejected")) {
    corpus.add("record", 5, "invalid-governance-" + std::to_string(index++),
               hexField(row, "governance"));
  }
  std::ifstream genesis(source / "tests/fixtures/storage/schema-4/genesis.nodo",
                        std::ios::binary);
  corpus.add("genesis", 3, "schema-4",
             std::string(std::istreambuf_iterator<char>(genesis), {}));
}

void addNetworkMessages(Corpus &corpus) {
  using Messages = serialization::ProtocolMessageCodec;
  const crypto::Hash256 hash = crypto::sha256("fuzz-tip");
  const p2p::NetworkEnvelope envelope(
      "nodo-localnet", "nodo-localnet-1", config::kProtocolVersion,
      p2p::NetworkMessageType::PING, "node-a", kTime, 60, "fuzz-payload");
  const node::ChainStatusMessage status("nodo-localnet", "nodo-localnet-1",
                                        config::kProtocolVersion, 12, hash, 10,
                                        hash);
  const node::BlockLocator locator(5, 100, {hash});

  corpus.add("network_message", 6, "envelope",
             Messages::encodeNetworkEnvelope(envelope));
  corpus.add("network_message", 7, "status",
             Messages::encodeChainStatusMessage(status));
  corpus.add("network_message", 8, "locator",
             Messages::encodeBlockLocator(locator));
  corpus.add("network_message", 9, "sync-request",
             Messages::encodeNetworkBlockSyncRequest(
                 node::NetworkBlockSyncRequest("node-a", locator, kTime)));
  corpus.add("network_message", 10, "round-advance",
             Messages::encodeRoundAdvanceMessage(
                 node::RoundAdvanceMessage(13, 2, "validator-a", kTime)));
  corpus.add("network_message", 11, "tcp-frame",
             p2p::TcpTransportFrameCodec::encodeTransportMessage(
                 p2p::TransportMessage("node-a", "node-b", envelope, kTime)));
  corpus.add("network_message", 12, "frame",
             p2p::TransportFrameCodec::encodeFrame(envelope));
  corpus.add("network_message", 13, "gossip-status",
             node::ChainStatusGossipCodec::encode(status));
  corpus.add("network_message", 15, "sync-checkpoint",
             node::PersistentBlockStateSyncCodec::encodeCheckpoint(
                 node::PersistentSyncCheckpoint::genesis(hash, hash, kTime)));
  corpus.add("network_message", 16, "peer-exchange",
             p2p::PeerExchangeService::encodePayload(
                 {{"node-a", p2p::PeerEndpoint("127.0.0.1", 19001).serialize(),
                   crypto::sha256("fingerprint-a")},
                  {"node-b", p2p::PeerEndpoint("127.0.0.1", 19002).serialize(),
                   crypto::sha256("fingerprint-b")}}));
  p2p::DiscoveryDatagram datagram;
  datagram.senderId = "node-a";
  datagram.senderUdpPort = 19001;
  datagram.senderTcpPort = 19002;
  corpus.add("network_message", 17, "ping", datagram.encode());
  datagram.type = p2p::DiscoveryDatagram::Type::FIND_NODE;
  datagram.targetId = "node-b";
  corpus.add("network_message", 17, "find-node", datagram.encode());
  datagram.type = p2p::DiscoveryDatagram::Type::NEIGHBORS;
  datagram.targetId.clear();
  datagram.neighbors = {{"node-b", "127.0.0.1", 1, 2, 0},
                        {"node-c", "127.0.0.1", 3, 4, 0}};
  corpus.add("network_message", 17, "neighbors", datagram.encode());
  corpus.add("network_message", 18, "challenge", fuzz::genuineChallenge());
  corpus.add("network_message", 18, "hello", fuzz::genuineHello());

  using Frames = p2p::EncryptedPeerChannelCodec;
  const auto frame = fuzz::sealedFrame("fuzz");
  corpus.add("encrypted_frame", 0, "frame", Frames::encodeFrame(frame));
  corpus.add("encrypted_frame", 1, "frame-hex",
             Frames::encodeFrameToString(frame));
  corpus.add("encrypted_frame", 2, "untouched", Bytes{0, 0, 0});
  corpus.add("encrypted_frame", 2, "tampered", Bytes{1, 44, 1});
  corpus.add("encrypted_frame", 3, "payload", std::string("fuzz"));
}

void addHistoryMessages(Corpus &corpus) {
  const crypto::Hash256 id = crypto::sha256("fuzz-id");
  const std::vector<node::HistorySyncMessage> messages{
      node::CheckpointRequest{1, 0},
      node::CheckpointResponse{2, {1, 2, 3}},
      node::SnapshotManifestRequest{3, id},
      node::SnapshotManifestResponse{4, id, 16, id, 4096, 1024},
      node::SnapshotChunkRequest{5, id, 0},
      node::SnapshotChunkResponse{6, 0, 4, {9, 9}, {id, id}},
      node::HistoryRangeRequest{7, 9, 4},
      node::ArchiveIndexRequest{8, 0, 16},
      node::ArchiveIndexResponse{9, {{1}, {2}}},
      node::ArchiveProviderAnnouncement{{7, 7}},
      node::ArchiveSegmentsAnnouncement{
          "nodo1provider", {{0, 3}, {5, 9}}, kTime, {1, 2}},
      node::ArchivalChallengeMessage{{4}},
      node::ArchivalProofMessage{{5}},
      node::ReplicationStatusRequest{10, 0, 8},
      node::ReplicationStatusResponse{11, {{0, 3, 2}, {1, 3, 3}}}};
  for (const node::HistorySyncMessage &message : messages) {
    corpus.add("history", 0,
               "message-" + std::to_string(message.index() + 1),
               node::HistorySyncCodec::encode(message));
  }

  const test::SyntheticHistory history(40);
  archive::ArchiveProviderRegistry registry(test::SyntheticHistory::kChainId);
  const std::string provider = history.addProvider(registry, "a", "operator-a");
  const archive::ArchivalChallenge challenge =
      history.challenge(provider, 1, history.firstRoundFor(1));
  corpus.add("history", 2, "challenge", challenge.encode());
  corpus.add("history", 3, "proof",
             archive::ArchivalProof::build(
                 challenge, history.segment(1), history.source(),
                 challenge.fields().issueHeight,
                 test::SyntheticHistory::key("a"))
                 .encode());
  archive::ArchiveProviderRegistrationFields fields;
  fields.chainId = test::SyntheticHistory::kChainId;
  fields.operatorId = "operator-a";
  fields.bondRawUnits = history.parameters().archiveMinBondPerSlotRawUnits();
  fields.declaredCapacityBytes = 1ULL << 40U;
  fields.registeredHeight = 1;
  corpus.add("history", 4, "provider",
             archive::ArchiveProviderRegistration::sign(
                 fields, test::SyntheticHistory::key("a"))
                 .encode());
}

void addJsonRpc(Corpus &corpus) {
  const std::string request =
      R"({"jsonrpc":"2.0","method":"nodo_getBlockByHeight","params":{"height":7},"id":1})";
  corpus.add("json_rpc", 0, "request", request);
  corpus.add("json_rpc", 1, "dispatch", request);
  corpus.add("json_rpc", 1, "dispatch-text",
             std::string(R"({"jsonrpc":"2.0","method":"nodo_sendTransaction",)"
                         R"("params":{"tx":"a\u0000\ud83d\ude00"},"id":"x"})"));
  corpus.add("json_rpc", 2, "params", std::string(R"({"height":7,"a":[{}]})"));
  corpus.add("json_rpc", 3, "post",
             "POST /rpc HTTP/1.1\r\nHost: a\r\nContent-Length: " +
                 std::to_string(request.size()) + "\r\n\r\n" + request);
  corpus.add("json_rpc", 3, "upgrade",
             std::string("GET /events?after=5 HTTP/1.1\r\nUpgrade: websocket\r\n"
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"));
  corpus.add("json_rpc", 4, "ping", Bytes{0x89, 0x82, 1, 2, 3, 4, 5, 6});
  corpus.add("json_rpc", 4, "extended",
             Bytes{0x81, 0xfe, 0, 2, 1, 2, 3, 4, 5, 6});
  corpus.add("json_rpc", 5, "text", Bytes{'a', 0, '"', 0xff, 0xc3, 0xa9});
}

// Successor protection evidence (roadmap 2.14): every published record and
// public input, fixture snapshots and admission after a started session.
void addProtectionEvidence(Corpus &corpus, const std::filesystem::path &source) {
  namespace fixture = nodo::fuzz::protection;
  const Json vectors = readJson(source / "docs/spec/protection-evidence-vectors.json");
  for (const auto &vector : vectors.at("codec")) {
    corpus.add("protection_evidence", 0, "record-" + vector.at("name").get<std::string>(),
               hexField(vector, "hex"));
  }
  for (const auto &vector : vectors.at("inputs")) {
    corpus.add("protection_evidence", 1, "inputs-" + vector.at("name").get<std::string>(),
               hexField(vector, "hex"));
  }
  const fixture::Chain chain;
  const auto records = fixture::records();
  const nodo::protection::ProtectionEvidenceGate empty(fixture::context(), chain);
  corpus.add("protection_evidence", 2, "snapshot-empty", empty.snapshot());
  corpus.add("protection_evidence", 2, "snapshot-session",
             fixture::session(chain, records).snapshot());
  corpus.add("protection_evidence", 3, "assignment", records.assignment);
  corpus.add("protection_evidence", 3, "stop", records.stop);
  corpus.add("protection_evidence", 3, "duplicate-enrollment", records.enrollment);
  corpus.add("protection_evidence", 3, "foreign-record",
             hexField(vectors.at("codec").at(0), "hex"));
}

void addPaymentDocuments(Corpus &corpus, const std::filesystem::path &source) {
  const Json vectors = readJson(source / "docs/spec/payment-request-vectors.json");
  for (const auto &entry : vectors.at("carriers")) {
    if (entry.at("carrier") == "LINK" && !entry.at("hex").get<std::string>().empty()) {
      corpus.add("payment_documents", 0, "link-" + entry.at("name").get<std::string>(),
                 hexField(entry, "hex"));
    }
  }
  for (const auto &entry : vectors.at("documents")) {
    corpus.add("payment_documents", 1, "document-" + entry.at("name").get<std::string>(),
               hexField(entry, "hex"));
  }
  for (const auto &entry : vectors.at("evidence")) {
    corpus.add("payment_documents", 2, "evidence-" + entry.at("name").get<std::string>(),
               hexField(entry, "hex"));
  }
}

void addFundingEvidence(Corpus &corpus, const std::filesystem::path &source) {
  namespace fixture = nodo::fuzz::funding;
  const Json vectors = readJson(source / "docs/spec/funding-evidence-vectors.json");
  for (const auto &vector : vectors.at("codec")) {
    corpus.add("funding_evidence", 0, "record-" + vector.at("name").get<std::string>(),
               hexField(vector, "hex"));
  }
  const auto control = crypto::hexDecode(
      vectors.at("pins").at("creator_control").get<std::string>());
  for (const auto &entry : vectors.at("genesis")) {
    const std::string name = entry.at("name").get<std::string>();
    if (name == "approved" || name == "bad-owner-signature" || name == "shared-control") {
      Bytes seed = control;
      const Bytes genesis = hexField(entry, "hex");
      seed.insert(seed.end(), genesis.begin(), genesis.end());
      corpus.add("funding_evidence", 1, "genesis-" + name, seed);
    }
  }
  const Json &books = vectors.at("books").at(0);
  const Bytes genesis = hexField(books.at("context"), "genesis");
  const auto controlHash = *fixture::Bytes32::fromBytes(control);
  const auto &steps = books.at("steps");
  corpus.add("funding_evidence", 2, "books-clock",
             fixture::join(controlHash, genesis, hexField(steps.at(0), "hex")));
  corpus.add("funding_evidence", 2, "books-second-genesis",
             fixture::join(controlHash, genesis, genesis));
  corpus.add("funding_evidence", 2, "books-other-rules",
             fixture::join(controlHash, genesis, hexField(steps.at(11), "hex")));
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::cerr << "usage: nodo_fuzz_seeds <source-directory> <output>\n";
    return 2;
  }
  try {
    Corpus corpus(argv[2]);
    addV1Objects(corpus, argv[1]);
    addRuntimeSignatures(corpus, argv[1]);
    addGovernanceProfiles(corpus, argv[1]);
    addNodeInputs(corpus, argv[1]);
    nodo::fuzz::addJournalSeeds(corpus);
    addTransactionPayloads(corpus);
    addLedgerPayloads(corpus);
    addChainObjects(corpus);
    addNetworkMessages(corpus);
    addHistoryMessages(corpus);
    addJsonRpc(corpus);
    addProtectionEvidence(corpus, argv[1]);
    addFundingEvidence(corpus, argv[1]);
    addPaymentDocuments(corpus, argv[1]);
    corpus.add("genesis", 0, "localnet",
               config::GenesisDocumentCodec::encode(
                   test::HistoryChainFixture::genesis()));
    corpus.add("genesis", 0, "testnet-candidate",
               config::GenesisDocumentCodec::encode(
                   tests::testnetCandidateTestGenesis()));
    corpus.add("genesis", 2, "document", std::string("V\na=1\nb=2\n"));
    std::cout << "Wrote " << corpus.count() << " fuzz seeds.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Seed generation failed: " << error.what() << "\n";
    return 1;
  }
}
