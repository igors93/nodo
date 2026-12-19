#include "../common/V1AuthenticatedPeer.hpp"

#include <exception>
#include <iostream>
#include <limits>

namespace {

using nodo::test::require;
using nodo::test::VectorFile;
using nodo::test::VectorRecord;
using nodo::test::v1::Codec;
using nodo::test::v1::Connection;
using nodo::test::v1::Encoding;
using nodo::test::v1::localSeed;
using nodo::test::v1::now;
using nodo::test::v1::Peer;
using nodo::test::v1::Receiver;
using nodo::test::v1::remoteSeed;

void testSession(const VectorRecord &g) {
  Receiver r(g);
  auto &[chain, peer, wire] = r;
  require(!r.admit(Codec::PingMessage{1}) && !wire.expectPong(1),
          "no traffic or requests before authentication");
  Connection c(peer);
  auto bad = c.auth;
  bad.transcriptSignature[1] ^= 1;
  require(!wire.authenticate(c.guard, c.local, c.remote, c.transcript,
                             peer.frame(bad), now),
          "a valid envelope cannot authenticate a bad transcript signature");
  auto changed = c.transcript;
  changed.sessionKeysHash[0] ^= 1;
  require(!wire.authenticate(c.guard, c.local, c.remote, changed,
                             peer.frame(c.auth), now),
          "bind the negotiated directional keys");
  changed = c.transcript;
  changed.role = 1;
  require(!wire.authenticate(c.guard, c.local, c.remote, changed,
                             peer.frame(c.auth), now),
          "bind the role");
  nodo::p2p::PeerHandshakeReplayGuard other;
  require(other.issueChallenge(Encoding::hex(Codec::derivePeerId(c.remote)), now, 60) &&
              !wire.authenticate(other, c.local, c.remote, c.transcript,
                                 peer.frame(c.auth), now),
          "a signed handshake must match the outstanding challenge");
  r.authenticate(true);
  require(!r.admit(c.auth), "no AUTH replay as application traffic");
  const auto ping = peer.frame(Codec::PingMessage{1});
  require(wire.admit(ping, now) && !wire.admit(ping, now),
          "sequence replay rejected");
  auto wrong = peer.envelope(Codec::PingMessage{1}, localSeed);
  require(!wire.admit(Codec::encodeNetworkFrame(wrong), now),
          "session sender must match even with a valid signature");
  auto invalid = peer.frame(Codec::PingMessage{1});
  invalid.back() ^= 1;
  require(!wire.admit(invalid, now), "invalid envelope signature");
  for (const auto time : {now - 60, now + 1, std::numeric_limits<std::int64_t>::max()}) {
    const auto stale = peer.envelope(Codec::PingMessage{1}, remoteSeed, time);
    require(!wire.admit(Codec::encodeNetworkFrame(stale), now), "envelope TTL");
  }
  require(!r.admit(Codec::PongMessage{1}) && wire.expectPong(1) &&
              !r.admit(Codec::PongMessage{2}) && r.admit(Codec::PongMessage{1}) &&
              !r.admit(Codec::PongMessage{1}),
          "PONG is bound to one outstanding nonce");
  Peer foreign = peer;
  foreign.genesis[0] ^= 1;
  require(!wire.admit(foreign.frame(Codec::PingMessage{2}), now) &&
              !r.admit(Codec::PingMessage{3}),
          "wrong network closes the session");

  Receiver incompatible(g);
  incompatible.authenticate();
  auto future = incompatible.peer.frame(Codec::PingMessage{1});
  future.at(9) = 2; // u32 frame length, NODO, u16 version.
  require(!incompatible.wire.admit(future, now) &&
              !incompatible.admit(Codec::PingMessage{1}),
          "unknown envelope version closes the session");
}

Codec::CheckpointMessage checkpoint(const VectorRecord &row) {
  return {Codec::decodeHeader(row.bytes("header_hex")),
          Codec::decodeValidatorSet(row.bytes("set_hex")),
          Codec::decodeQuorumCertificate(row.bytes("certificate_hex"))};
}

Codec::FinalizedArtifact artifact(const VectorRecord &row) {
  return Codec::decodeFinalizedArtifact(row.bytes("artifact_hex"));
}

void testSync(const VectorFile &file) {
  const auto &blocks = file.section("blocks", 3);
  const auto &forged = file.section("invalid", 12).front();
  require(forged.text("name") == "forged_state", "self-consistent state fixture");
  Receiver r(file.section("genesis", 1).front());
  r.authenticate();
  auto &wire = r.wire;
  auto &chain = r.chain;
  const auto one = artifact(blocks[0]), two = artifact(blocks[1]);
  const auto tx = one.body.transactions.at(0);
  const auto other = two.body.transactions.at(0);
  const auto id = Codec::hashTransaction(tx);
  require(!chain.verifyTransaction(other),
          "a valid signature cannot spend a future lot or skip a nonce");

  require(r.admit(Codec::TxInvMessage{{id}}) &&
              r.admit(Codec::TxRequestMessage{1, {id}}) &&
              !r.admit(Codec::TxBodyMessage{1, {tx}}) &&
              !wire.expectTransactions({1, {id, id}}) &&
              wire.expectTransactions({1, {id}}) &&
              !r.admit(Codec::TxBodyMessage{2, {tx}}) &&
              !r.admit(Codec::TxBodyMessage{1, {other}}) &&
              r.admit(Codec::TxBodyMessage{1, {tx}}) &&
              !r.admit(Codec::TxBodyMessage{1, {tx}}),
          "transaction response bound to exact session request and IDs");
  auto tampered = tx;
  tampered.signature[0] ^= 1;
  require(wire.expectTransactions({2, {Codec::hashTransaction(tampered)}}) &&
              !r.admit(Codec::TxBodyMessage{2, {tampered}}),
          "revalidate transactions even when requested by ID");
  const auto proposal = Codec::decodeProposal(blocks[0].bytes("proposal_hex"));
  auto vote = Codec::decodeVote(blocks[0].bytes("prevote_hex"));
  auto qc = one.finalQc;
  require(r.admit(Codec::ProposalMessage{proposal}) &&
              r.admit(Codec::VoteMessage{vote}) && r.admit(Codec::QcMessage{qc}),
          "authenticated proposal, vote and QC");
  vote.signature[0] ^= 1;
  qc.votes.front().signature[0] ^= 1;
  require(!r.admit(Codec::VoteMessage{vote}) && !r.admit(Codec::QcMessage{qc}) &&
              !r.admit(checkpoint(blocks[0])) && !wire.expectSnapshot(11, 1) &&
              chain.nextHeight() == 1,
          "signed gossip never establishes history or snapshot authority");

  require(!r.admit(Codec::BlockRangeResponseMessage{3, {one, two}}) &&
              !wire.expectRange({3, 2, 2}) && wire.expectRange({3, 1, 2}) &&
              !r.admit(Codec::BlockRangeResponseMessage{4, {one, two}}) &&
              !r.admit(Codec::BlockRangeResponseMessage{3, {two}}) &&
              !r.admit(Codec::BlockRangeResponseMessage{3, {one, two, artifact(blocks[2])}}) &&
              !r.admit(Codec::BlockRangeResponseMessage{3, {one, artifact(forged)}}) &&
              chain.nextHeight() == 1,
          "failed range replay must not commit even a valid first block");
  require(r.admit(Codec::BlockRangeResponseMessage{3, {one}}) &&
              chain.nextHeight() == 2,
          "a requested contiguous prefix commits only its verified block");
  require(!chain.verifyTransaction(tx) && chain.verifyTransaction(other),
          "transaction admission follows the authenticated account and lot state");
  require(!r.admit(Codec::ProposalMessage{Codec::decodeProposal(forged.bytes("proposal_hex"))}) &&
              !r.admit(Codec::FinalizedMessage{artifact(forged)}) &&
              chain.nextHeight() == 2,
          "valid signatures cannot replace execution of nested objects");

  const auto ev = Codec::decodeEvidence(blocks[1].bytes("evidence_hex"));
  const auto proof = Codec::hashEvidence(ev);
  require(r.admit(Codec::EvidenceInvMessage{{proof}}) &&
              wire.expectEvidence(4, {proof}) &&
              !r.admit(Codec::EvidenceBodyMessage{5, {ev}}) &&
              r.admit(Codec::EvidenceBodyMessage{4, {ev}}) &&
              !r.admit(Codec::EvidenceBodyMessage{4, {ev}}),
          "evidence checked against the historical signers and the request");
  require(r.admit(Codec::BlockRangeRequestMessage{8, 2, 2}) &&
              !r.admit(Codec::BlockRangeRequestMessage{
                  8, std::numeric_limits<std::uint64_t>::max(), 2}) &&
              wire.expectRange({5, 2, 2}) &&
              r.admit(Codec::BlockRangeResponseMessage{5, {two, artifact(blocks[2])}}) &&
              chain.nextHeight() == 4,
          "range sync replays a re-proposal followed by a rotation request");

  auto checkpoint2 = checkpoint(blocks[1]);
  require(r.admit(checkpoint2) && !r.admit(checkpoint(forged)),
          "only independently finalized headers anchor checkpoints");
  checkpoint2.qc.votes.front().signature[0] ^= 1;
  require(!r.admit(checkpoint2), "verify the checkpoint proof itself");
  const auto page = Codec::decodeStateSnapshot(blocks[1].bytes("snapshot_hex"));
  const auto selfProven = Codec::decodeStateSnapshot(forged.bytes("snapshot_hex"));
  require(!r.admit(Codec::SnapshotManifestMessage{6, page.header, page.leafCount, 1}) &&
              wire.expectSnapshot(6, 2) &&
              !r.admit(Codec::SnapshotManifestMessage{
                  6, selfProven.header, selfProven.leafCount, 1}) &&
              r.admit(Codec::SnapshotManifestMessage{6, page.header, page.leafCount, 1}) &&
              !r.admit(Codec::SnapshotChunkMessage{6, 0, selfProven}) &&
              !r.admit(Codec::SnapshotChunkMessage{6, 1, page}) &&
              !r.admit(Codec::SnapshotChunkMessage{7, 0, page}) &&
              !wire.snapshotComplete() &&
              r.admit(Codec::SnapshotChunkMessage{6, 0, page}) &&
              wire.snapshotComplete() &&
              !r.admit(Codec::SnapshotChunkMessage{6, 0, page}),
          "a self-proven page or wrong request/index must not advance the reader");
  require(wire.expectSnapshot(7, 2) &&
              r.admit(Codec::SnapshotManifestMessage{7, page.header, page.leafCount, 2}) &&
              !r.admit(Codec::SnapshotChunkMessage{7, 0, page}) &&
              !wire.snapshotComplete() && chain.nextHeight() == 4,
          "dishonest page counts cannot manufacture a complete snapshot");
}

void testAdvisory(const VectorFile &file) {
  Receiver r(file.section("genesis", 1).front());
  r.authenticate();
  const auto one = artifact(file.section("blocks", 3).front());
  require(r.admit(Codec::FinalizedMessage{one}), "single finalized block replay");
  Codec::StatusMessage status;
  status.height = 1;
  status.blockId = Codec::hashHeader(one.header);
  status.qcHash = Codec::hashQuorumCertificate(one.finalQc);
  status.setRoot = one.header.validatorSetRoot;
  status.ruleSetHash = status.nextRuleSetHash = one.header.ruleSetHash;
  status.supportedVersions = {1};
  require(r.admit(status), "status agrees with local history");
  status.ruleSetHash[0] ^= 1;
  status.nextRuleSetHash = status.ruleSetHash;
  require(!r.admit(status) && r.chain.nextHeight() == 2,
          "a peer cannot override the active rules");
  Codec::SignedPeerRecord record;
  record.chainId = r.chain.chainId();
  record.genesisHash = r.chain.genesisHash();
  record.publicKey = Codec::deriveEd25519PublicKey(remoteSeed);
  record.peerId = Codec::derivePeerId(record.publicKey);
  record.endpoint = "127.0.0.1:7820";
  auto advertise = [&](std::int64_t expiry) {
    record.expiresAt = expiry;
    record.signature = Codec::signDomainPreimage(
        "SIGN/PEER", Codec::encodeSignedPeerRecordUnsignedPreimage(record), remoteSeed);
    return r.admit(Codec::PeerExchangeMessage{{record}});
  };
  require(advertise(now + 1) && !advertise(now), "reject expired peer records");
  record.genesisHash[0] ^= 1;
  require(!advertise(now + 1), "reject wrong-network peer records");
  status.supportedVersions = {2};
  require(!r.admit(status) && !r.admit(Codec::PingMessage{1}),
          "unsupported peer protocol closes session");
}

} // namespace

int main() {
  try {
    const VectorFile file(nodo::test::readSpecFile("v1-node-vectors.json"));
    testSession(file.section("genesis", 1).front());
    testSync(file);
    testAdvisory(file);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "V1 network admission: " << e.what() << '\n';
    return 1;
  }
}
