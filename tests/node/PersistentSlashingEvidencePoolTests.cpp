#include "../common/HashTestSupport.hpp"
#include "node/PersistentSlashingEvidencePool.hpp"

#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/CryptoSuiteId.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SignatureProvider.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/SlashingEvidenceStore.hpp"
#include "../common/RetainedTestKeys.hpp"

#include <cassert>
#include <filesystem>
#include <string>

namespace {

using namespace nodo;

constexpr std::int64_t kNow = 1900000000LL;

class TestBlsSignatureProvider final : public crypto::SignatureProvider {
public:
    crypto::CryptoAlgorithm algorithm() const override {
        return crypto::CryptoAlgorithm::BLS12_381;
    }

    crypto::Signature sign(
        const std::string&,
        const crypto::PublicKey& publicKey,
        const crypto::PrivateKey&,
        crypto::SigningDomain domain
    ) const override {
        return crypto::Signature(
            crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
            domain,
            algorithm(),
            publicKey,
            std::string(192, 'c')
        );
    }

    crypto::SignatureVerificationResult verify(
        const std::string& message,
        const crypto::Signature& signature
    ) const override {
        return !message.empty() && signature.isValid() &&
               signature.algorithm() == algorithm()
            ? crypto::SignatureVerificationResult::valid()
            : crypto::SignatureVerificationResult::invalid(
                "Invalid deterministic test signature."
            );
    }
};

struct TestKey {
    crypto::PublicKey publicKey;
    // PrivateKey is non-copyable (roadmap 2.9): lend the retained key.
    const crypto::PrivateKey& privateKey;

    std::string address() const {
        return crypto::AddressDerivation::deriveFromPublicKey(publicKey).value();
    }
};

TestKey key(char marker) {
    const auto pair = crypto::KeyPair::createDeterministicBls12381KeyPair(
        std::string("persistent-evidence-") + marker);
    return {pair.publicKey(), nodo::test::retainedPrivateKey(pair)};
}

consensus::DoubleVoteEvidence evidenceFor(
    const TestKey& validator,
    const TestBlsSignatureProvider& provider
) {
    const auto vote = [&](const std::string& blockHash) {
        return consensus::ValidatorVoteRecord::createVote(
            validator.address(),
            validator.publicKey,
            validator.privateKey,
            1,
            nodo::test::testHash(blockHash),
            nodo::test::testHash("previous-block"),
            1,
            consensus::ValidatorVoteDecision::PRECOMMIT,
            kNow - 2,
            provider
        );
    };
    return consensus::DoubleVoteEvidence(
        vote("block-a"), vote("block-b"), kNow - 1
    );
}

core::ValidatorSetHistory historyFor(const TestKey& validator) {
    core::ValidatorRegistry registry;
    assert(registry.registerValidator(
        core::ValidatorRegistrationRecord(
            validator.address(),
            validator.publicKey,
            1,
            "persistent-evidence-validator",
            kNow - 10,
            crypto::Bls12381SignatureProvider::createProofOfPossession(
                validator.publicKey, validator.privateKey)
        )
    ).success());

    core::ValidatorSetHistory history;
    assert(history.recordSet(1, registry));
    return history;
}

std::filesystem::path testDirectory(const std::string& suffix) {
    return std::filesystem::temp_directory_path() /
        ("nodo-persistent-slashing-evidence-" + suffix);
}

void clean(const std::filesystem::path& directory) {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
}

void testRestoresVerifiedEvidenceAfterRestart() {
    const std::filesystem::path directory = testDirectory("restart");
    clean(directory);

    const TestBlsSignatureProvider provider;
    const TestKey validator = key('a');
    const consensus::DoubleVoteEvidence evidence =
        evidenceFor(validator, provider);
    const core::ValidatorSetHistory history = historyFor(validator);
    consensus::ValidatorPenaltyLedger penalties;
    storage::SlashingEvidenceStore store(directory);
    store.persist(evidence);

    consensus::EvidencePool firstProcessPool;
    const auto firstRestore = node::PersistentSlashingEvidencePool::restore(
        firstProcessPool,
        store,
        2,
        kNow,
        history,
        "test-chain",
        nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(),
        provider,
        penalties
    );
    assert(firstRestore.success());
    assert(firstRestore.loadedEvidenceCount() == 1);
    assert(firstProcessPool.hasPersistence());
    assert(firstProcessPool.contains(evidence.evidenceId()));

    consensus::EvidencePool restartedPool;
    const auto restarted = node::PersistentSlashingEvidencePool::restore(
        restartedPool,
        store,
        2,
        kNow,
        history,
        "test-chain",
        nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(),
        provider,
        penalties
    );
    assert(restarted.success());
    assert(restartedPool.contains(evidence.evidenceId()));
    assert(restartedPool.removeEvidence(evidence.evidenceId()));
    assert(store.count() == 0);

    clean(directory);
}

consensus::ProposerEquivocationEvidence proposalEvidenceFor(
    const TestKey& validator,
    const TestBlsSignatureProvider& provider
) {
    const auto sign = [&](const std::string& label) {
        consensus::SignedProposalHeader header;
        header.header = {1, nodo::test::testHash("previous-block"), kNow - 2, 1,
                         nodo::test::testHash(label), std::nullopt, std::nullopt};
        header.genesisId = nodo::test::testHash("genesis");
        header.proposerAddress = validator.address();
        header.round = 1;
        header.proposedAt = kNow - 2;
        header.signature = crypto::SignatureBundle::createSignature(
            header.signingPayload(), validator.publicKey, validator.privateKey,
            provider, crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL);
        return header;
    };
    return {sign("block-a"), sign("block-b"), kNow - 1};
}

// A node restarts later than it detected the offense. Its pending proof must
// neither block the start nor lose the recorded detection time.
void testRestartKeepsStoredProposerEvidence() {
    const std::filesystem::path directory = testDirectory("proposer-restart");
    clean(directory);

    const TestBlsSignatureProvider provider;
    const TestKey validator = key('a');
    const auto evidence = proposalEvidenceFor(validator, provider);
    const core::ValidatorSetHistory history = historyFor(validator);
    const consensus::ValidatorPenaltyLedger penalties;
    storage::SlashingEvidenceStore store(directory);
    store.persist(evidence);

    const auto restore = [&](consensus::EvidencePool& pool, std::int64_t now) {
        return node::PersistentSlashingEvidencePool::restore(
            pool, store, 2, now, history, "test-chain",
            nodo::test::testHash("genesis"),
            crypto::CryptoPolicy::developmentPolicy(), provider, penalties);
    };
    for (const std::int64_t now : {kNow, kNow + 1, kNow + 86'400}) {
        consensus::EvidencePool pool;
        assert(restore(pool, now).success());
        const auto* restored =
            pool.proposerEquivocationEvidenceById(evidence.evidenceId());
        assert(restored != nullptr && restored->encode() == evidence.encode());
        assert(store.count() == 1 &&
               store.loadProposerEquivocation(evidence.evidenceId()).encode() ==
                   evidence.encode());
    }

    // Restoring still applies every admission check.
    consensus::EvidencePool early;
    assert(restore(early, kNow - 3'600).status() ==
           node::PersistentSlashingEvidencePoolLoadStatus::INVALID_EVIDENCE);
    assert(early.size() == 0 && store.count() == 1);

    clean(directory);
}

void testReconcilesEvidenceFinalizedBeforeCleanup() {
    const std::filesystem::path directory = testDirectory("finalized");
    clean(directory);

    const TestBlsSignatureProvider provider;
    const TestKey validator = key('a');
    const consensus::DoubleVoteEvidence evidence =
        evidenceFor(validator, provider);
    const core::ValidatorSetHistory history = historyFor(validator);
    storage::SlashingEvidenceStore store(directory);
    store.persist(evidence);

    consensus::ValidatorPenaltyLedger penalties;
    assert(penalties.applyEvidence(
        evidence.toRecord(),
        consensus::ValidatorPenaltyPolicy::conservativeTestnetPolicy(),
        kNow
    ).applied());

    consensus::EvidencePool pool;
    const auto restored = node::PersistentSlashingEvidencePool::restore(
        pool,
        store,
        2,
        kNow,
        history,
        "test-chain",
        nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(),
        provider,
        penalties
    );
    assert(restored.success());
    assert(restored.loadedEvidenceCount() == 0);
    assert(restored.removedFinalizedEvidenceCount() == 1);
    assert(pool.size() == 0);
    assert(store.count() == 0);

    clean(directory);
}

void testRejectsCorruptedAndUnauthorizedEvidence() {
    const TestBlsSignatureProvider provider;
    const TestKey validator = key('a');
    const core::ValidatorSetHistory history = historyFor(validator);
    consensus::ValidatorPenaltyLedger penalties;

    const std::filesystem::path corruptedDirectory =
        testDirectory("corrupted");
    clean(corruptedDirectory);
    storage::AtomicFile::writeTextFile(
        corruptedDirectory / (std::string(64, 'f') + ".evidence"),
        "corrupted"
    );
    storage::SlashingEvidenceStore corruptedStore(corruptedDirectory);
    consensus::EvidencePool corruptedPool;
    const auto corrupted = node::PersistentSlashingEvidencePool::restore(
        corruptedPool,
        corruptedStore,
        2,
        kNow,
        history,
        "test-chain",
        nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(),
        provider,
        penalties
    );
    assert(!corrupted.success());
    assert(
        corrupted.status() ==
        node::PersistentSlashingEvidencePoolLoadStatus::IO_ERROR
    );
    clean(corruptedDirectory);

    const std::filesystem::path unauthorizedDirectory =
        testDirectory("unauthorized");
    clean(unauthorizedDirectory);
    storage::SlashingEvidenceStore unauthorizedStore(unauthorizedDirectory);
    unauthorizedStore.persist(evidenceFor(key('d'), provider));
    consensus::EvidencePool unauthorizedPool;
    const auto unauthorized = node::PersistentSlashingEvidencePool::restore(
        unauthorizedPool,
        unauthorizedStore,
        2,
        kNow,
        history,
        "test-chain",
        nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(),
        provider,
        penalties
    );
    assert(!unauthorized.success());
    assert(
        unauthorized.status() ==
        node::PersistentSlashingEvidencePoolLoadStatus::INVALID_EVIDENCE
    );
    clean(unauthorizedDirectory);
}

} // namespace

int main() {
    testRestoresVerifiedEvidenceAfterRestart();
    testRestartKeepsStoredProposerEvidence();
    testReconcilesEvidenceFinalizedBeforeCleanup();
    testRejectsCorruptedAndUnauthorizedEvidence();
    return 0;
}
