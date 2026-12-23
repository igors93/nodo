#ifndef NODO_CRYPTO_OUT_OF_PROCESS_SIGNER_HPP
#define NODO_CRYPTO_OUT_OF_PROCESS_SIGNER_HPP

#include "consensus/ValidatorVoteRecord.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SigningGuard.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::consensus {
struct SignedProposalHeader;
}

namespace nodo::crypto {

// The signer derives the domain, vote reason, preimage and target from one
// typed request. A nil target still has a specific PREVOTE or PRECOMMIT step.
struct ValidatorVoteRequest {
    std::uint64_t height;
    consensus::VoteBlockHash blockHash;
    consensus::VoteBlockHash previousHash;
    std::uint64_t round;
    consensus::ValidatorVoteDecision decision;
    std::int64_t createdAt;

    std::string signingPayload(const PublicKey& key) const;
};

// The external signer keeps its fences in a SigningGuard. Every instance,
// and every local Signer, that opens the same state file shares them.
class OutofProcessSigner {
public:
    OutofProcessSigner(
        const std::string& keyId,
        const std::string& encryptedKeyEnvelope,
        std::string_view password,
        std::filesystem::path stateFile = {},
        bool inMemoryTestMode = false,
        std::optional<SigningNetwork> network = std::nullopt
    );

    bool signBlockProposal(const consensus::SignedProposalHeader& proposal,
                           SignatureBundle& signatureOut);
    bool signVote(const ValidatorVoteRequest& vote, SignatureBundle& signatureOut);

    const std::string& validatorAddress() const;
    const PublicKey& validatorPublicKey() const;
    SigningGuard& guard();

private:
    std::string m_keyId;
    PrivateKey m_privateKey;
    std::string m_validatorAddress;
    PublicKey m_validatorPublicKey;
    std::filesystem::path m_stateFile;
    std::unique_ptr<SigningGuard> m_guard;

    bool decryptKey(const std::string& envelope, std::string_view password);
    bool signGuarded(const SigningRequest& request, const std::string& payload,
                     SigningDomain domain, SignatureBundle& signatureOut);
};

} // namespace nodo::crypto

#endif
