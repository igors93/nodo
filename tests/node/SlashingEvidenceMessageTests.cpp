#include "../common/ProposerEquivocationFixtures.hpp"
#include "../common/HashTestSupport.hpp"
#include "node/SlashingEvidenceMessages.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

nodo::consensus::ValidatorVoteRecord vote(const std::string& blockHash) {
    const auto key = nodo::crypto::KeyPair::createDeterministicBls12381KeyPair("vote-evidence");
    const nodo::crypto::Bls12381SignatureProvider provider;
    return nodo::crypto::Signer(key, provider).signValidatorVote(
        7, nodo::test::testHash(blockHash), nodo::test::testHash("previous-hash"),
        2, nodo::consensus::ValidatorVoteDecision::PRECOMMIT, 100);
}

} // namespace

int main() {
    const nodo::consensus::DoubleVoteEvidence evidence(
        vote("block-hash-a"), vote("block-hash-b"), 200
    );
    const nodo::node::SlashingEvidenceAnnouncement announcement(
        "localnet",
        "chain-alpha",
        "node-alpha",
        evidence,
        201
    );

    assert(announcement.isValid());
    assert(announcement.evidence().encode() == evidence.encode());
    assert(announcement.record().evidenceId() == evidence.evidenceId());

    const auto restored =
        nodo::node::SlashingEvidenceAnnouncement::decode(
            announcement.encode()
        );
    assert(restored.encode() == announcement.encode());
    const auto firstHash = restored.evidence().firstVote().blockHash();
    const auto secondHash = restored.evidence().secondVote().blockHash();
    assert(
        (firstHash == nodo::test::testHash("block-hash-a") &&
         secondHash == nodo::test::testHash("block-hash-b")) ||
        (firstHash == nodo::test::testHash("block-hash-b") &&
         secondHash == nodo::test::testHash("block-hash-a"))
    );

    const auto policy = nodo::crypto::CryptoPolicy::developmentPolicy();
    const nodo::crypto::Bls12381SignatureProvider provider;
    assert(restored.evidence().firstVote().verify(policy, provider));
    assert(restored.evidence().secondVote().verify(policy, provider));

    // A duplicate target is structurally invalid, independent of the ordering
    // of the two vote IDs. A third target can form a well-ordered pair, so
    // separately require cryptographic rejection even after canonical sorting.
    const std::string signedBlockHash = nodo::test::testHash("block-hash-b").toBytes();
    auto replaceTarget = [&](std::string bytes, const std::string& target) {
        const auto position = bytes.find(signedBlockHash);
        assert(position != std::string::npos);
        bytes.replace(position, signedBlockHash.size(), nodo::test::testHash(target).toBytes());
        return bytes;
    };
    bool duplicateRejected = false;
    try {
        (void)nodo::node::SlashingEvidenceAnnouncement::decode(
            replaceTarget(announcement.encode(), "block-hash-a"));
    } catch (const std::invalid_argument&) {
        duplicateRejected = true;
    }
    assert(duplicateRejected);

    const auto forged = nodo::consensus::ValidatorVoteRecord::decode(
        replaceTarget(vote("block-hash-b").encode(), "block-hash-c"));
    const nodo::node::SlashingEvidenceAnnouncement reordered(
        "localnet", "chain-alpha", "node-alpha",
        nodo::consensus::DoubleVoteEvidence(vote("block-hash-a"), forged, 200), 201);
    const auto altered = nodo::node::SlashingEvidenceAnnouncement::decode(reordered.encode());
    assert(altered.evidence().firstVote().verify(policy, provider) !=
           altered.evidence().secondVote().verify(policy, provider));
    assert(!forged.verify(policy, provider));

    const nodo::node::SlashingEvidenceInventory inventory(
        "localnet",
        "chain-alpha",
        "node-alpha",
        {nodo::test::repeatedHash('b'), evidence.evidenceId()},
        202
    );
    assert(inventory.isValid());
    const auto restoredInventory =
        nodo::node::SlashingEvidenceInventory::decode(
            inventory.encode()
        );
    assert(restoredInventory.encode() == inventory.encode());
    assert(restoredInventory.evidenceIds().size() == 2);

    const nodo::node::SlashingEvidenceRequest request(
        "localnet",
        "chain-alpha",
        "node-beta",
        evidence.evidenceId(),
        203
    );
    assert(request.isValid());
    assert(request.evidenceId() == evidence.evidenceId());
    assert(
        nodo::node::SlashingEvidenceRequest::decode(
            request.encode()
        ).encode() == request.encode()
    );

    const nodo::node::SlashingEvidenceResponse response(
        "localnet", "chain-alpha", "node-alpha", evidence, 204
    );
    assert(response.isValid());
    assert(
        nodo::node::SlashingEvidenceResponse::decode(
            response.encode()
        ).encode() == response.encode()
    );



    const auto proposerEvidence = nodo::test::makeProposerEquivocation(
        "block-a", "block-b", 205);
    const nodo::node::SlashingEvidenceAnnouncement proposerAnnouncement(
        "localnet",
        "chain-alpha",
        "node-alpha",
        proposerEvidence,
        206
    );
    assert(proposerAnnouncement.isValid());
    assert(
        proposerAnnouncement.evidenceType() ==
        nodo::consensus::SlashingEvidenceType::EQUIVOCATION
    );
    assert(proposerAnnouncement.record().evidenceId() == proposerEvidence.evidenceId());
    const auto restoredProposerAnnouncement =
        nodo::node::SlashingEvidenceAnnouncement::decode(
            proposerAnnouncement.encode()
        );
    assert(restoredProposerAnnouncement.encode() == proposerAnnouncement.encode());
    assert(
        restoredProposerAnnouncement.proposerEquivocationEvidence().encode() ==
        proposerEvidence.encode()
    );

    const nodo::node::SlashingEvidenceResponse proposerResponse(
        "localnet", "chain-alpha", "node-alpha", proposerEvidence, 207
    );
    assert(proposerResponse.isValid());
    assert(
        nodo::node::SlashingEvidenceResponse::decode(
            proposerResponse.encode()
        ).encode() == proposerResponse.encode()
    );

    std::cout << "slashing evidence messages tests passed\n";
    return 0;
}
