#ifndef NODO_ECONOMICS_GENESIS_REWARD_RECORD_HPP
#define NODO_ECONOMICS_GENESIS_REWARD_RECORD_HPP

#include "crypto/Hash256.hpp"
#include "core/CoinLot.hpp"
#include "utils/Amount.hpp"

#include <string_view>
#include <cstdint>
#include <string>

namespace nodo::economics {

/*
 * GenesisRewardRecord creates new coins as a controlled reward for protection
 * work accepted by the blockchain.
 *
 * It replaces the long-term idea of arbitrary premine with:
 *
 * useful work -> epoch reward -> auditable coin lot birth
 */
enum class GenesisRewardReason {
    UNKNOWN,
    NETWORK_PROTECTION,
    BOOTSTRAP_PROTECTION,
    STORAGE_PROTECTION,
    CHALLENGE_RESPONSE
};

std::string genesisRewardReasonToString(
    GenesisRewardReason reason
);

GenesisRewardReason genesisRewardReasonFromString(
    const std::string& value
);

class GenesisRewardRecord {
public:
    GenesisRewardRecord();

    GenesisRewardRecord(
        std::uint64_t epoch,
        std::string validatorAddress,
        utils::Amount amount,
        GenesisRewardReason reason,
        crypto::Hash256 workSummaryHash,
        std::string policyVersion,
        crypto::Hash256 acceptedBlockHash,
        std::int64_t timestamp
    );

    std::uint64_t epoch() const;
    const std::string& validatorAddress() const;
    utils::Amount amount() const;
    GenesisRewardReason reason() const;
    const crypto::Hash256& workSummaryHash() const;
    const std::string& policyVersion() const;
    const crypto::Hash256& acceptedBlockHash() const;
    std::int64_t timestamp() const;

    bool isValid() const;


    // The ID of the one lot a reward creates: H("COIN-LOT/REWARD", reward ID).
    static crypto::Hash256 rewardCoinLotId(const crypto::Hash256& rewardId);

    core::CoinLot createRewardCoinLot(
        std::uint64_t createdAtBlock
    ) const;


    // Canonical bytes of the runtime binary profile (ADR 0016).
    std::string encode() const;
    // Throws for anything but the canonical bytes of one valid object.
    static GenesisRewardRecord decode(std::string_view bytes);
    // H("GENESIS-REWARD", encode()).
    crypto::Hash256 deterministicId() const;


private:
    std::uint64_t m_epoch;
    std::string m_validatorAddress;
    utils::Amount m_amount;
    GenesisRewardReason m_reason;
    crypto::Hash256 m_workSummaryHash;
    std::string m_policyVersion;
    crypto::Hash256 m_acceptedBlockHash;
    std::int64_t m_timestamp;
};

} // namespace nodo::economics

#endif
