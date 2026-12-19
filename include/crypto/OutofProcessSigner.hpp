#ifndef NODO_CRYPTO_OUT_OF_PROCESS_SIGNER_HPP
#define NODO_CRYPTO_OUT_OF_PROCESS_SIGNER_HPP

#include "consensus/ValidatorVoteRecord.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"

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

struct SigningWatermark {
    std::uint64_t height = 0;
    std::uint64_t round = 0;
    std::optional<Hash256> target;
    // Non-empty V1 slots lack a signed digest. Only a higher coordinate
    // can advance such a slot, even if the block ID has not changed.
    std::optional<Hash256> digest;
    bool operator==(const SigningWatermark&) const = default;
};

// Persistent metadata only. Decoding never opens a key or requests a signature.
struct SignerWatermarks {
    std::optional<Hash256> validatorKeyId;
    SigningWatermark proposal;
    SigningWatermark prevote;
    SigningWatermark precommit;

    static SignerWatermarks fromFileContents(const std::string& contents);
    std::string toFileContents() const;
    bool operator==(const SignerWatermarks&) const = default;
};

class OutofProcessSigner {
public:
    OutofProcessSigner(
        const std::string& keyId,
        const std::string& encryptedKeyEnvelope,
        std::string_view password,
        std::filesystem::path stateFile = {},
        bool inMemoryTestMode = false
    );

    bool signBlockProposal(const consensus::SignedProposalHeader& proposal,
                           SignatureBundle& signatureOut);
    bool signVote(const ValidatorVoteRequest& vote, SignatureBundle& signatureOut);

    const std::string& validatorAddress() const;
    const PublicKey& validatorPublicKey() const;

private:
    std::string m_keyId;
    PrivateKey m_privateKey;
    std::string m_validatorAddress;
    PublicKey m_validatorPublicKey;
    std::filesystem::path m_stateFile;
    mutable std::mutex m_mutex;
    SignerWatermarks m_state;
    bool m_storageFailed = false;

    bool decryptKey(const std::string& envelope, std::string_view password);
    void loadSigningState();
    bool signAndPersist(SigningWatermark& slot, SigningWatermark next,
                        const std::string& payload, SigningDomain domain,
                        SignatureBundle& signatureOut);
};

} // namespace nodo::crypto

#endif
