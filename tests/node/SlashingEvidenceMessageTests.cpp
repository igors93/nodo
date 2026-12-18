#include "../common/HashTestSupport.hpp"
#include "node/SlashingEvidenceMessages.hpp"

#include "crypto/AddressDerivation.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoSuiteId.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SigningDomain.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

nodo::crypto::PublicKey publicKey() {
    return nodo::crypto::PublicKey(
        nodo::crypto::CryptoAlgorithm::BLS12_381,
        std::string(96, 'a')
    );
}

nodo::crypto::SignatureBundle signatureBundle() {
    nodo::crypto::SignatureBundle bundle;
    bundle.addSignature(
        nodo::crypto::Signature(
            nodo::crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
            nodo::crypto::SigningDomain::VALIDATOR_VOTE,
            nodo::crypto::CryptoAlgorithm::BLS12_381,
            publicKey(),
            std::string(192, 'b'))
    );
    return bundle;
}

nodo::consensus::ValidatorVoteRecord vote(const std::string& blockHash) {
    return nodo::consensus::ValidatorVoteRecord(
        nodo::crypto::AddressDerivation::deriveFromPublicKey(publicKey()).value(),
        publicKey(),
        7,
        nodo::test::testHash(blockHash),
        nodo::test::testHash("previous-hash"),
        2,
        nodo::consensus::ValidatorVoteDecision::PRECOMMIT,
        "reason-hash-alpha",
        100,
        signatureBundle()
    );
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

    std::string tampered = announcement.encode();
    const std::string signedBlockHash = nodo::test::testHash("block-hash-b").toBytes();
    const std::size_t position = tampered.find(signedBlockHash);
    assert(position != std::string::npos);
    tampered.replace(position, signedBlockHash.size(),
                     nodo::test::testHash("block-hash-c").toBytes());
    bool tamperRejected = false;
    try {
        (void)nodo::node::SlashingEvidenceAnnouncement::decode(tampered);
    } catch (const std::invalid_argument&) {
        tamperRejected = true;
    }
    assert(tamperRejected);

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



    const nodo::consensus::ProposerEquivocationEvidence proposerEvidence(
        "SignedBlockProposalMessage{schema=NODO_BLOCK_PROPOSAL_V1;blockHash=proposal-hash-a}\nBlock{hash=proposal-hash-a}",
        "SignedBlockProposalMessage{schema=NODO_BLOCK_PROPOSAL_V1;blockHash=proposal-hash-b}\nBlock{hash=proposal-hash-b}",
        "validator-alpha",
        7,
        2,
        nodo::test::testHash("proposal-hash-a"),
        nodo::test::testHash("proposal-hash-b"),
        205
    );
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
