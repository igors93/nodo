#include "crypto/OutofProcessSigner.hpp"

#include "consensus/SignedProposalHeader.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SigningDomain.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "serialization/ObjectCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <blst.h>

#include <array>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::crypto {

namespace {

constexpr auto kLegacyState = "NODO_OUT_OF_PROCESS_SIGNER_STATE_V1";
constexpr std::string_view kState = "NODO_OUT_OF_PROCESS_SIGNER_STATE_V2\n";
constexpr std::size_t kMaxStateBytes = 1024;
constexpr std::size_t BLS_PRIVATE_KEY_SIZE = 32;
constexpr std::size_t BLS_PUBLIC_KEY_SIZE = 48;

auto coordinate(const SigningWatermark& mark) {
    return std::pair{mark.height, mark.round};
}

void validateSlot(const SigningWatermark& slot, bool proposal, bool keyBound) {
    if (slot.height == 0 && slot == SigningWatermark{}) {
        return;
    }
    if (!slot.height || !slot.round || (proposal && !slot.target) ||
        (slot.target && slot.target->isZero()) ||
        (slot.digest && (!keyBound || slot.digest->isZero()))) {
        throw std::invalid_argument("Invalid signer watermark.");
    }
}

void writeSlot(serialization::CanonicalWriter& writer, const SigningWatermark& slot) {
    writer.writeUInt64(slot.height);
    writer.writeUInt64(slot.round);
    serialization::writeOptionalHash(writer, slot.target);
    serialization::writeOptionalHash(writer, slot.digest);
}

SigningWatermark readSlot(serialization::CanonicalReader& reader) {
    return {reader.readUInt64(), reader.readUInt64(),
            serialization::readOptionalHash(reader),
            serialization::readOptionalHash(reader)};
}

std::uint64_t legacyNumber(const std::string& text) {
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end ||
        (text.size() > 1 && text.front() == '0')) {
        throw std::invalid_argument("Invalid legacy signer coordinate.");
    }
    return value;
}

SigningWatermark readLegacySlot(const serialization::KeyValueFileDocument& document,
                                const std::string& prefix) {
    const auto height = legacyNumber(document.requireField(prefix + "Height"));
    const auto round = legacyNumber(document.requireField(prefix + "Round"));
    const auto hash = document.requireField(prefix + "Hash");
    if (height == 0 && round == 0 && hash == "NONE") {
        return {};
    }
    if (round > std::numeric_limits<std::uint32_t>::max() ||
        !height || !round || hash == "NONE") {
        throw std::invalid_argument("Invalid legacy signer watermark.");
    }
    const auto target = consensus::voteBlockHashFromText(hash, prefix + "Hash");
    SigningWatermark slot{height, round, target, std::nullopt};
    validateSlot(slot, prefix == "proposal", false);
    return slot;
}

PublicKey publicKeyFromBlsPrivateKey(
    const PrivateKey& privateKey
) {
    const SecureBuffer& privateBytes = privateKey.keyBytesForSigningOnly();
    if (privateKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
        privateBytes.size() != BLS_PRIVATE_KEY_SIZE) {
        throw std::invalid_argument("Out-of-process signer requires a BLS12-381 private key.");
    }

    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    blst_scalar_from_bendian(&scalar, privateBytes.data());

    if (!blst_sk_check(&scalar)) {
        throw std::invalid_argument("Out-of-process signer private key is not a valid BLS scalar.");
    }

    blst_p1 publicPoint;
    blst_sk_to_pk_in_g1(&publicPoint, &scalar);

    std::array<unsigned char, BLS_PUBLIC_KEY_SIZE> publicBytes = {};
    blst_p1_compress(publicBytes.data(), &publicPoint);

    return PublicKey(
        CryptoAlgorithm::BLS12_381,
        hexEncode(publicBytes.data(), publicBytes.size())
    );
}

} // namespace

std::string ValidatorVoteRequest::signingPayload(const PublicKey& key) const {
    if (key.algorithm() != CryptoAlgorithm::BLS12_381 ||
        blockHash.has_value() != previousHash.has_value() ||
        (blockHash && (blockHash->isZero() || previousHash->isZero()))) {
        throw std::invalid_argument("Invalid vote key or target.");
    }
    return consensus::ValidatorVoteRecord::buildSigningPayload(
        AddressDerivation::deriveFromPublicKey(key).value(), key,
        height, blockHash, previousHash, round, decision,
        consensus::VoteReason::forDecision(decision, !blockHash), createdAt);
}

OutofProcessSigner::OutofProcessSigner(
    const std::string& keyId,
    const std::string& encryptedKeyEnvelope,
    std::string_view password,
    std::filesystem::path stateFile,
    bool inMemoryTestMode
) : m_keyId(keyId),
    m_stateFile(std::move(stateFile)) {
    if (m_stateFile.empty() && !inMemoryTestMode) {
        throw std::invalid_argument("OutofProcessSigner requires a persistent state file for real use.");
    }

    if (!decryptKey(encryptedKeyEnvelope, password)) {
        throw std::runtime_error("Failed to decrypt validator private key: incorrect password or corrupted key envelope");
    }

    m_validatorPublicKey =
        publicKeyFromBlsPrivateKey(m_privateKey);
    m_validatorAddress =
        AddressDerivation::deriveFromPublicKey(m_validatorPublicKey).value();

    loadSigningState();
}

bool OutofProcessSigner::decryptKey(const std::string& envelope, std::string_view password) {
    // The envelope holds the key's hex text; it is decoded inside secure
    // memory and the decrypted text is wiped on return.
    const SecureBuffer decryptedHex =
        KeyEncryptionService::decrypt(m_keyId, envelope, password);
    if (decryptedHex.empty()) {
        return false;
    }
    m_privateKey = PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, decryptedHex.view());
    return !m_privateKey.keyBytesForSigningOnly().empty();
}

bool OutofProcessSigner::signAndPersist(
    SigningWatermark& slot, SigningWatermark next,
    const std::string& payload, SigningDomain domain,
    SignatureBundle& signatureOut) {
    next.digest = signingDigest(domain, payload);
    if (m_storageFailed || coordinate(next) < coordinate(slot) ||
        (coordinate(next) == coordinate(slot) && next != slot)) {
        return false;
    }

    const Bls12381SignatureProvider provider;
    auto bundle = SignatureBundle::createSignature(
        payload, m_validatorPublicKey, m_privateKey, provider, domain);
    if (bundle.signatures().size() != 1 ||
        !provider.verify(payload, bundle.signatures().front()).success()) {
        return false;
    }

    // Never expose a signature until the whole updated state is durable.
    // A sync error can happen after rename. Do not roll back the in-memory
    // fence or attempt another signature until the file is reopened.
    slot = next;
    if (!m_stateFile.empty()) {
        m_storageFailed = true;
        storage::AtomicFile::writeTextFile(m_stateFile, m_state.toFileContents());
        m_storageFailed = false;
    }
    signatureOut = std::move(bundle);
    return true;
}

bool OutofProcessSigner::signBlockProposal(
    const consensus::SignedProposalHeader& proposal, SignatureBundle& signatureOut) {
    std::lock_guard<std::mutex> lock(m_mutex);
    const bool alreadySigned = !proposal.signature.empty();
    signatureOut = {};
    try {
        if (alreadySigned || !proposal.hasValidSigningFields() ||
            proposal.proposerAddress != m_validatorAddress) {
            return false;
        }
        return signAndPersist(
            m_state.proposal,
            {proposal.header.height, proposal.round, proposal.header.blockId(), std::nullopt},
            proposal.signingPayload(), SigningDomain::VALIDATOR_BLOCK_PROPOSAL, signatureOut);
    } catch (const std::exception&) {
        return false;
    }
}

bool OutofProcessSigner::signVote(
    const ValidatorVoteRequest& vote, SignatureBundle& signatureOut) {
    std::lock_guard<std::mutex> lock(m_mutex);
    signatureOut = {};
    try {
        const auto payload = vote.signingPayload(m_validatorPublicKey);
        const bool prevote = vote.decision == consensus::ValidatorVoteDecision::PREVOTE;
        const SigningWatermark next{vote.height, vote.round, vote.blockHash, std::nullopt};
        auto& slot = prevote ? m_state.prevote : m_state.precommit;
        // Maintain the old cross-step high-water mark. A retry must also
        // match its own phase's full signed digest.
        if (coordinate(next) < coordinate(m_state.prevote) ||
            coordinate(next) < coordinate(m_state.precommit) ||
            (prevote && coordinate(next) == coordinate(m_state.precommit) &&
             coordinate(next) != coordinate(m_state.prevote))) {
            return false;
        }
        return signAndPersist(slot, next, payload, SigningDomain::VALIDATOR_VOTE, signatureOut);
    } catch (const std::exception&) {
        return false;
    }
}

const std::string& OutofProcessSigner::validatorAddress() const {
    return m_validatorAddress;
}

const PublicKey& OutofProcessSigner::validatorPublicKey() const {
    return m_validatorPublicKey;
}

SignerWatermarks SignerWatermarks::fromFileContents(const std::string& contents) {
    if (contents.size() > kMaxStateBytes) {
        throw std::invalid_argument("Oversized signer state.");
    }
    if (!contents.starts_with(kState)) {
        const auto document =
            serialization::KeyValueFileCodec::parse(contents, kLegacyState);
        document.requireOnlyFields({
            "proposalHeight", "proposalRound", "proposalHash",
            "voteHeight", "voteRound", "voteHash"
        });
        const auto proposal = readLegacySlot(document, "proposal");
        const auto vote = readLegacySlot(document, "vote");
        // V1 does not identify the step. Fence both and never guess that
        // a new payload at the old coordinate was previously authorized.
        return {std::nullopt, proposal, vote, vote};
    }

    serialization::CanonicalReader reader(contents.substr(kState.size()));
    SignerWatermarks result;
    result.validatorKeyId = serialization::readOptionalHash(reader);
    result.proposal = readSlot(reader);
    result.prevote = readSlot(reader);
    result.precommit = readSlot(reader);
    if (reader.readHash() != sha256(std::string_view(contents).substr(
            0, contents.size() - Hash256::SIZE))) {
        throw std::invalid_argument("Signer metadata checksum mismatch.");
    }
    reader.requireFullyConsumed();
    if (result.toFileContents() != contents) {
        throw std::invalid_argument("Noncanonical signer metadata.");
    }
    return result;
}

std::string SignerWatermarks::toFileContents() const {
    if (validatorKeyId && validatorKeyId->isZero()) {
        throw std::invalid_argument("Invalid signer key ID.");
    }
    validateSlot(proposal, true, validatorKeyId.has_value());
    validateSlot(prevote, false, validatorKeyId.has_value());
    validateSlot(precommit, false, validatorKeyId.has_value());
    serialization::CanonicalWriter writer;
    writer.writeRaw(kState);
    serialization::writeOptionalHash(writer, validatorKeyId);
    writeSlot(writer, proposal);
    writeSlot(writer, prevote);
    writeSlot(writer, precommit);
    writer.writeHash(sha256(writer.byteString()));
    return writer.byteString();
}

void OutofProcessSigner::loadSigningState() {
    const auto keyId = m_validatorPublicKey.fingerprint();
    if (!m_stateFile.empty() && std::filesystem::exists(m_stateFile)) {
        if (std::filesystem::file_size(m_stateFile) > kMaxStateBytes) {
            throw std::runtime_error("Oversized signer state file.");
        }
        m_state = SignerWatermarks::fromFileContents(
            storage::AtomicFile::readTextFile(m_stateFile));
        if (m_state.validatorKeyId && *m_state.validatorKeyId != keyId) {
            throw std::runtime_error("Signer metadata belongs to another validator key.");
        }
    }
    m_state.validatorKeyId = keyId;
}

} // namespace nodo::crypto
