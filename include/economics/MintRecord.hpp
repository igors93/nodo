#ifndef NODO_ECONOMICS_MINT_RECORD_HPP
#define NODO_ECONOMICS_MINT_RECORD_HPP

#include "crypto/Hash256.hpp"
#include "utils/Amount.hpp"

#include <string_view>
#include <cstdint>
#include <string>

namespace nodo::economics {

/*
 * MintReason explains why new coins were created.
 *
 * Nodo rule:
 * No coin can be created without an explicit reason.
 */
enum class MintReason {
    GENESIS_ALLOCATION,
    NETWORK_DEFENSE_REWARD,
    LOCKED_RESERVE_REWARD,
    TREASURY_REWARD
};

std::string mintReasonToString(MintReason reason);
MintReason mintReasonFromString(const std::string& value);

/*
 * MintRecord records the origin of newly created coins.
 *
 * Core principle:
 * Every NODO coin must be born from a MintRecord with:
 *   - an explicit mint id;
 *   - an explicit authorizationId that links to a MintAuthorization;
 *   - a recipient;
 *   - a positive amount;
 *   - a valid reason;
 *   - source/origin metadata.
 *
 * Security principle:
 * sourceBlockHash is origin metadata, not authorization.
 * authorizationId is the authorization reference that must be matched to a
 * MintAuthorization when the record is validated by the MonetaryFirewall.
 * A mint without authorizationId is unconditionally invalid.
 */
class MintRecord {
public:
    MintRecord(
        crypto::Hash256 id,
        crypto::Hash256 authorizationId,
        std::string recipientAddress,
        utils::Amount amount,
        MintReason reason,
        std::uint64_t epoch,
        std::uint64_t sourceBlockIndex,
        crypto::Hash256 sourceBlockHash,
        std::int64_t timestamp
    );

    const crypto::Hash256& id() const;
    const crypto::Hash256& authorizationId() const;
    const std::string& recipientAddress() const;
    utils::Amount amount() const;
    MintReason reason() const;
    std::uint64_t epoch() const;
    std::uint64_t sourceBlockIndex() const;
    const crypto::Hash256& sourceBlockHash() const;
    std::int64_t timestamp() const;

    bool isValid() const;
    std::string rejectionReason() const;


    // Canonical bytes of the runtime binary profile (ADR 0016).
    std::string encode() const;
    // Throws for anything but the canonical bytes of one valid object.
    static MintRecord decode(std::string_view bytes);


private:
    crypto::Hash256 m_id;
    crypto::Hash256 m_authorizationId;
    std::string m_recipientAddress;
    utils::Amount m_amount;
    MintReason m_reason;
    std::uint64_t m_epoch;
    std::uint64_t m_sourceBlockIndex;
    crypto::Hash256 m_sourceBlockHash;
    std::int64_t m_timestamp;
};

} // namespace nodo::economics

#endif
