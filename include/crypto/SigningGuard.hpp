#ifndef NODO_CRYPTO_SIGNING_GUARD_HPP
#define NODO_CRYPTO_SIGNING_GUARD_HPP

#include "crypto/Hash256.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>

namespace nodo::crypto {

struct SigningWatermark {
    std::uint64_t height = 0;
    std::uint64_t round = 0;
    std::optional<Hash256> target;
    // Non-empty V1 slots lack a signed digest. Only a higher coordinate
    // can advance such a slot, even if the block ID has not changed.
    std::optional<Hash256> digest;
    bool operator==(const SigningWatermark&) const = default;
};

// The chain a guard signs for. Proposal headers name their genesis, so the
// guard checks it. Votes carry no network field, so the guard binds them by
// configuration: one guard file never serves two networks.
struct SigningNetwork {
    std::string chainId;
    Hash256 genesisId;
    bool operator==(const SigningNetwork&) const = default;
};

// Persistent metadata only. Decoding never opens a key or requests a signature.
struct SignerWatermarks {
    std::optional<Hash256> validatorKeyId;
    SigningWatermark proposal;
    SigningWatermark prevote;
    SigningWatermark precommit;
    std::optional<SigningNetwork> network;

    // Reads V1 key-value, V2 and V3 files. Writes V3 when a network is
    // bound and the earlier V2 bytes otherwise.
    static SignerWatermarks fromFileContents(const std::string& contents);
    std::string toFileContents() const;
    bool operator==(const SignerWatermarks&) const = default;
};

enum class SigningStep { PROPOSAL, PREVOTE, PRECOMMIT };

// What one signature authorizes. The digest is signingDigest(domain,
// payload) of the exact bytes to be signed.
struct SigningRequest {
    SigningStep step = SigningStep::PREVOTE;
    std::uint64_t height = 0;
    std::uint64_t round = 0;
    std::optional<Hash256> target;
    Hash256 digest;
    // The genesis the payload names, when it names one (proposals).
    std::optional<Hash256> genesisId;
};

// A refused request, or a guard that cannot decide safely. No signature is
// released and the caller must not sign by other means.
class SigningGuardRefusal : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/*
 * SigningGuard is the double-sign guard shared by every signer of one
 * validator key: the local Signer, the external signer adapter and the
 * remote signer of roadmap 8.1. Each request runs under an exclusive OS
 * lock on `<file>.lock`, re-reads the file, checks the request, signs and
 * writes the new watermark before the signature is returned. Nothing is
 * trusted from memory, so separate instances, threads or processes that
 * open the same file cannot release conflicting signatures.
 *
 * Rules: proposals advance by (height, round). Votes never fall below the
 * latest vote coordinate of either step, and a PREVOTE cannot follow a
 * PRECOMMIT in its round. Within one step and coordinate only the exact
 * same digest is signed again, which reproduces the same signature.
 *
 * Any doubt fences the instance until it is reopened: a failed or
 * uncertain write, an unreadable or altered file, a file that disappeared
 * after it was seen, or another key or network. A lock held by another
 * signer beyond a short wait refuses the request.
 */
class SigningGuard {
public:
    // An empty path keeps the watermarks in memory only (tests and the
    // in-memory external signer mode). A missing file starts empty and is
    // created by the first signature. An existing file must belong to
    // `key`, and to `network` when both name one.
    SigningGuard(std::filesystem::path path, PublicKey key,
                 std::optional<SigningNetwork> network = std::nullopt);

    SigningGuard(const SigningGuard&) = delete;
    SigningGuard& operator=(const SigningGuard&) = delete;

    // Throws SigningGuardRefusal and releases nothing unless the request
    // is allowed and its watermark is durable. `sign` must not publish.
    SignatureBundle authorize(const SigningRequest& request,
                              const std::function<SignatureBundle()>& sign);

    const std::filesystem::path& path() const;
    const PublicKey& key() const;
    std::optional<SigningNetwork> network() const;
    bool fenced() const;

    // The current durable watermarks, read under the lock.
    SignerWatermarks watermarks();

private:
    SignerWatermarks readLocked();

    std::filesystem::path m_path;
    PublicKey m_key;
    Hash256 m_keyId;
    std::optional<SigningNetwork> m_network;
    mutable std::mutex m_mutex;
    SignerWatermarks m_memory;
    bool m_seen = false;
    bool m_fenced = false;
};

} // namespace nodo::crypto

#endif
