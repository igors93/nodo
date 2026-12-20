#include "node/ControlledIssuance.hpp"
#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

std::uint64_t epochStartForBlock(
    std::uint64_t blockHeight
) {
    if (blockHeight == 0) {
        throw std::invalid_argument("Controlled issuance cannot evaluate genesis height.");
    }

    return ((blockHeight - 1) / NODO_CONTROLLED_ISSUANCE_EPOCH_BLOCKS) *
               NODO_CONTROLLED_ISSUANCE_EPOCH_BLOCKS +
           1;
}

} // namespace

InflationEpochSnapshot::InflationEpochSnapshot()
    : m_status("NOT_EVALUATED"),
      m_blockHeight(0),
      m_epochStartBlock(0),
      m_epochEndBlock(0),
      m_maxAnnualInflationBasisPoints(0),
      m_baseSupply(),
      m_annualMintLimit(),
      m_mintedThisEpoch(),
      m_remainingMintCapacity(),
      m_policyId(),
      m_reason("") {}

InflationEpochSnapshot::InflationEpochSnapshot(
    std::string status,
    std::uint64_t blockHeight,
    std::uint64_t epochStartBlock,
    std::uint64_t epochEndBlock,
    std::uint32_t maxAnnualInflationBasisPoints,
    utils::Amount baseSupply,
    utils::Amount annualMintLimit,
    utils::Amount mintedThisEpoch,
    utils::Amount remainingMintCapacity,
    crypto::Hash256 policyId,
    std::string reason
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_epochStartBlock(epochStartBlock),
      m_epochEndBlock(epochEndBlock),
      m_maxAnnualInflationBasisPoints(maxAnnualInflationBasisPoints),
      m_baseSupply(baseSupply),
      m_annualMintLimit(annualMintLimit),
      m_mintedThisEpoch(mintedThisEpoch),
      m_remainingMintCapacity(remainingMintCapacity),
      m_policyId(std::move(policyId)),
      m_reason(std::move(reason)) {}

InflationEpochSnapshot InflationEpochSnapshot::notEvaluated() {
    return InflationEpochSnapshot();
}

const std::string& InflationEpochSnapshot::status() const {
    return m_status;
}

std::uint64_t InflationEpochSnapshot::blockHeight() const {
    return m_blockHeight;
}

std::uint64_t InflationEpochSnapshot::epochStartBlock() const {
    return m_epochStartBlock;
}

std::uint64_t InflationEpochSnapshot::epochEndBlock() const {
    return m_epochEndBlock;
}

std::uint32_t InflationEpochSnapshot::maxAnnualInflationBasisPoints() const {
    return m_maxAnnualInflationBasisPoints;
}

utils::Amount InflationEpochSnapshot::baseSupply() const {
    return m_baseSupply;
}

utils::Amount InflationEpochSnapshot::annualMintLimit() const {
    return m_annualMintLimit;
}

utils::Amount InflationEpochSnapshot::mintedThisEpoch() const {
    return m_mintedThisEpoch;
}

utils::Amount InflationEpochSnapshot::remainingMintCapacity() const {
    return m_remainingMintCapacity;
}

const crypto::Hash256& InflationEpochSnapshot::policyId() const {
    return m_policyId;
}

const std::string& InflationEpochSnapshot::reason() const {
    return m_reason;
}

bool InflationEpochSnapshot::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool InflationEpochSnapshot::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_blockHeight == 0 &&
               m_epochStartBlock == 0 &&
               m_epochEndBlock == 0 &&
               m_policyId.isZero() &&
               m_reason.empty();
    }

    if (m_status != "ACTIVE" ||
        m_blockHeight == 0 ||
        m_epochStartBlock == 0 ||
        m_epochEndBlock < m_epochStartBlock ||
        m_blockHeight < m_epochStartBlock ||
        m_blockHeight > m_epochEndBlock ||
        m_maxAnnualInflationBasisPoints > NODO_MAX_ANNUAL_INFLATION_BASIS_POINTS ||
        m_annualMintLimit != m_baseSupply.mulDiv(m_maxAnnualInflationBasisPoints, 10000) ||
        m_mintedThisEpoch > m_annualMintLimit ||
        m_remainingMintCapacity != m_annualMintLimit - m_mintedThisEpoch ||
        m_policyId.isZero() ||
        m_reason != ControlledIssuance::INFLATION_EPOCH_REASON) {
        return false;
    }

    return true;
}

std::string InflationEpochSnapshot::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_epochStartBlock);
  writer.writeUInt64(m_epochEndBlock);
  writer.writeUInt32(m_maxAnnualInflationBasisPoints);
  writer.writeAmount(m_baseSupply);
  writer.writeAmount(m_annualMintLimit);
  writer.writeAmount(m_mintedThisEpoch);
  writer.writeAmount(m_remainingMintCapacity);
  writer.writeHash(m_policyId);
  writer.writeString(m_reason);
  return writer.byteString();
}

crypto::Hash256 InflationEpochSnapshot::digest() const {
  return crypto::taggedHash("AUDIT/InflationEpochSnapshot", encode());
}

MintAuthorizationRecord::MintAuthorizationRecord()
    : m_status("NONE"),
      m_blockHeight(0),
      m_authorizationId(),
      m_authorizedAmount(),
      m_activationBlock(0),
      m_expirationBlock(0),
      m_requiredApprovalBasisPoints(0),
      m_timelockBlocks(0),
      m_governanceDigest(),
      m_reason(""),
      m_sourceEpochDigest() {}

MintAuthorizationRecord::MintAuthorizationRecord(
    std::string status,
    std::uint64_t blockHeight,
    std::optional<crypto::Hash256> authorizationId,
    utils::Amount authorizedAmount,
    std::uint64_t activationBlock,
    std::uint64_t expirationBlock,
    std::uint32_t requiredApprovalBasisPoints,
    std::uint64_t timelockBlocks,
    std::optional<crypto::Hash256> governanceDigest,
    std::string reason,
    crypto::Hash256 sourceEpochDigest
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_authorizationId(std::move(authorizationId)),
      m_authorizedAmount(authorizedAmount),
      m_activationBlock(activationBlock),
      m_expirationBlock(expirationBlock),
      m_requiredApprovalBasisPoints(requiredApprovalBasisPoints),
      m_timelockBlocks(timelockBlocks),
      m_governanceDigest(std::move(governanceDigest)),
      m_reason(std::move(reason)),
      m_sourceEpochDigest(std::move(sourceEpochDigest)) {}

MintAuthorizationRecord MintAuthorizationRecord::none(
    const InflationEpochSnapshot& epoch
) {
    if (!epoch.active()) {
        throw std::invalid_argument("Cannot build empty mint authorization from inactive inflation epoch.");
    }

    if (epoch.blockHeight() > std::numeric_limits<std::uint64_t>::max() -
                                  NODO_CONTROLLED_ISSUANCE_TIMELOCK_BLOCKS) {
        throw std::overflow_error("Mint authorization activation height overflow.");
    }
    return MintAuthorizationRecord(
        "NONE",
        epoch.blockHeight(),
        std::nullopt,
        utils::Amount(),
        epoch.blockHeight() + NODO_CONTROLLED_ISSUANCE_TIMELOCK_BLOCKS,
        epoch.epochEndBlock(),
        ControlledIssuance::REQUIRED_APPROVAL_BASIS_POINTS,
        NODO_CONTROLLED_ISSUANCE_TIMELOCK_BLOCKS,
        std::nullopt,
        ControlledIssuance::NO_AUTHORIZATION_REASON,
        epoch.digest()
    );
}

const std::string& MintAuthorizationRecord::status() const {
    return m_status;
}

std::uint64_t MintAuthorizationRecord::blockHeight() const {
    return m_blockHeight;
}

const std::optional<crypto::Hash256>& MintAuthorizationRecord::authorizationId() const {
    return m_authorizationId;
}

utils::Amount MintAuthorizationRecord::authorizedAmount() const {
    return m_authorizedAmount;
}

std::uint64_t MintAuthorizationRecord::activationBlock() const {
    return m_activationBlock;
}

std::uint64_t MintAuthorizationRecord::expirationBlock() const {
    return m_expirationBlock;
}

std::uint32_t MintAuthorizationRecord::requiredApprovalBasisPoints() const {
    return m_requiredApprovalBasisPoints;
}

std::uint64_t MintAuthorizationRecord::timelockBlocks() const {
    return m_timelockBlocks;
}

const std::optional<crypto::Hash256>& MintAuthorizationRecord::governanceDigest() const {
    return m_governanceDigest;
}

const std::string& MintAuthorizationRecord::reason() const {
    return m_reason;
}

const crypto::Hash256& MintAuthorizationRecord::sourceEpochDigest() const {
    return m_sourceEpochDigest;
}

bool MintAuthorizationRecord::isValid() const {
    if (m_status == "ACTIVE") {
        return m_blockHeight > 0 &&
               m_authorizationId.has_value() &&
               m_authorizedAmount.isPositive() &&
               m_activationBlock == m_blockHeight &&
               m_expirationBlock == m_blockHeight &&
               m_requiredApprovalBasisPoints == 10000 &&
               m_timelockBlocks == 0 &&
               m_governanceDigest.has_value() &&
               m_reason == ControlledIssuance::EPOCH_REWARD_AUTHORIZATION_REASON &&
               !m_sourceEpochDigest.isZero();
    }
    if (m_status != "NONE" ||
        m_blockHeight == 0 ||
        m_authorizationId.has_value() ||
        !m_authorizedAmount.isZero() ||
        m_activationBlock <= m_blockHeight ||
        m_expirationBlock < m_blockHeight ||
        m_requiredApprovalBasisPoints < ControlledIssuance::REQUIRED_APPROVAL_BASIS_POINTS ||
        m_requiredApprovalBasisPoints > 10000 ||
        m_timelockBlocks < NODO_CONTROLLED_ISSUANCE_TIMELOCK_BLOCKS ||
        m_governanceDigest.has_value() ||
        m_reason != ControlledIssuance::NO_AUTHORIZATION_REASON ||
        m_sourceEpochDigest.isZero()) {
        return false;
    }

    return true;
}

std::string MintAuthorizationRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  serialization::writeOptionalHash(writer, m_authorizationId);
  writer.writeAmount(m_authorizedAmount);
  writer.writeUInt64(m_activationBlock);
  writer.writeUInt64(m_expirationBlock);
  writer.writeUInt32(m_requiredApprovalBasisPoints);
  writer.writeUInt64(m_timelockBlocks);
  serialization::writeOptionalHash(writer, m_governanceDigest);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceEpochDigest);
  return writer.byteString();
}

crypto::Hash256 MintAuthorizationRecord::digest() const {
  return crypto::taggedHash("AUDIT/MintAuthorizationRecord", encode());
}

SupplyExpansionRecord::SupplyExpansionRecord()
    : m_status("NONE"),
      m_blockHeight(0),
      m_mintedAmount(),
      m_recipientAddress(""),
      m_authorizationId(),
      m_policyId(),
      m_reason(""),
      m_sourceAuthorizationDigest() {}

SupplyExpansionRecord::SupplyExpansionRecord(
    std::string status,
    std::uint64_t blockHeight,
    utils::Amount mintedAmount,
    std::string recipientAddress,
    std::optional<crypto::Hash256> authorizationId,
    crypto::Hash256 policyId,
    std::string reason,
    crypto::Hash256 sourceAuthorizationDigest
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_mintedAmount(mintedAmount),
      m_recipientAddress(std::move(recipientAddress)),
      m_authorizationId(std::move(authorizationId)),
      m_policyId(std::move(policyId)),
      m_reason(std::move(reason)),
      m_sourceAuthorizationDigest(std::move(sourceAuthorizationDigest)) {}

SupplyExpansionRecord SupplyExpansionRecord::none(
    const MintAuthorizationRecord& authorization,
    const InflationEpochSnapshot& epoch
) {
    if (!authorization.isValid() || !epoch.active()) {
        throw std::invalid_argument("Cannot build empty supply expansion from invalid issuance context.");
    }

    return SupplyExpansionRecord(
        "NONE",
        epoch.blockHeight(),
        utils::Amount(),
        ControlledIssuance::NO_RECIPIENT_ADDRESS,
        authorization.authorizationId(),
        epoch.policyId(),
        ControlledIssuance::NO_SUPPLY_EXPANSION_REASON,
        authorization.digest()
    );
}

const std::string& SupplyExpansionRecord::status() const {
    return m_status;
}

std::uint64_t SupplyExpansionRecord::blockHeight() const {
    return m_blockHeight;
}

utils::Amount SupplyExpansionRecord::mintedAmount() const {
    return m_mintedAmount;
}

const std::string& SupplyExpansionRecord::recipientAddress() const {
    return m_recipientAddress;
}

const std::optional<crypto::Hash256>& SupplyExpansionRecord::authorizationId() const {
    return m_authorizationId;
}

const crypto::Hash256& SupplyExpansionRecord::policyId() const {
    return m_policyId;
}

const std::string& SupplyExpansionRecord::reason() const {
    return m_reason;
}

const crypto::Hash256& SupplyExpansionRecord::sourceAuthorizationDigest() const {
    return m_sourceAuthorizationDigest;
}

bool SupplyExpansionRecord::isValid() const {
    if (m_status == "EXECUTED") {
        return m_blockHeight > 0 &&
               m_mintedAmount.isPositive() &&
               m_recipientAddress == "MULTIPLE_VALIDATORS" &&
               m_authorizationId.has_value() &&
               !m_policyId.isZero() &&
               m_reason == ControlledIssuance::EPOCH_REWARD_EXPANSION_REASON &&
               !m_sourceAuthorizationDigest.isZero();
    }
    return m_status == "NONE" &&
           m_blockHeight > 0 &&
           m_mintedAmount.isZero() &&
           m_recipientAddress == ControlledIssuance::NO_RECIPIENT_ADDRESS &&
           !m_authorizationId.has_value() &&
           !m_policyId.isZero() &&
           m_reason == ControlledIssuance::NO_SUPPLY_EXPANSION_REASON &&
           !m_sourceAuthorizationDigest.isZero();
}

std::string SupplyExpansionRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeAmount(m_mintedAmount);
  writer.writeString(m_recipientAddress);
  serialization::writeOptionalHash(writer, m_authorizationId);
  writer.writeHash(m_policyId);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceAuthorizationDigest);
  return writer.byteString();
}

crypto::Hash256 SupplyExpansionRecord::digest() const {
  return crypto::taggedHash("AUDIT/SupplyExpansionRecord", encode());
}

InflationEpochSnapshot ControlledIssuance::buildInflationEpochSnapshot(
    const config::GenesisConfig& genesisConfig,
    std::uint64_t blockHeight,
    utils::Amount mintedThisEpoch
) {
    if (blockHeight == 0) {
        throw std::invalid_argument("Cannot build controlled issuance epoch at genesis height.");
    }

    const MonetaryFirewallRule policy =
        MonetaryFirewallRule::protocolDefault();

    const utils::Amount baseSupply =
        MonetaryFirewall::genesisSupply(
            genesisConfig
        );

    const utils::Amount annualLimit =
        MonetaryFirewall::annualMintLimit(
            baseSupply,
            policy
        );

    if (mintedThisEpoch > annualLimit) {
        throw std::invalid_argument("Controlled issuance rejected epoch: minted amount exceeds annual cap.");
    }

    const std::uint64_t epochStart =
        epochStartForBlock(
            blockHeight
        );

    constexpr auto lastOffset = NODO_CONTROLLED_ISSUANCE_EPOCH_BLOCKS - 1;
    if (epochStart > std::numeric_limits<std::uint64_t>::max() - lastOffset) {
        throw std::overflow_error("Controlled issuance epoch end overflow.");
    }
    return InflationEpochSnapshot(
        "ACTIVE",
        blockHeight,
        epochStart,
        epochStart + lastOffset,
        policy.maxAnnualInflationBasisPoints(),
        baseSupply,
        annualLimit,
        mintedThisEpoch,
        annualLimit - mintedThisEpoch,
        policy.digest(),
        INFLATION_EPOCH_REASON
    );
}

MintAuthorizationRecord ControlledIssuance::buildNoMintAuthorization(
    const InflationEpochSnapshot& epoch
) {
    return MintAuthorizationRecord::none(
        epoch
    );
}

SupplyExpansionRecord ControlledIssuance::buildNoSupplyExpansion(
    const MintAuthorizationRecord& authorization,
    const InflationEpochSnapshot& epoch
) {
    return SupplyExpansionRecord::none(
        authorization,
        epoch
    );
}

MintAuthorizationRecord ControlledIssuance::buildEpochRewardAuthorization(
    const InflationEpochSnapshot& epoch,
    utils::Amount authorizedAmount,
    const std::optional<crypto::Hash256>& authorizationId,
    const std::optional<crypto::Hash256>& rewardEvidenceDigest
) {
    if (!epoch.active() || !authorizedAmount.isPositive() ||
        authorizedAmount > epoch.mintedThisEpoch() || !authorizationId.has_value() ||
        !rewardEvidenceDigest.has_value()) {
        throw std::invalid_argument("Cannot authorize invalid canonical epoch rewards.");
    }
    MintAuthorizationRecord record(
        "ACTIVE", epoch.blockHeight(), authorizationId, authorizedAmount,
        epoch.blockHeight(), epoch.blockHeight(), 10000, 0,
        rewardEvidenceDigest, EPOCH_REWARD_AUTHORIZATION_REASON, epoch.digest()
    );
    if (!record.isValid()) throw std::logic_error("Invalid epoch reward authorization produced.");
    return record;
}

SupplyExpansionRecord ControlledIssuance::buildEpochRewardExpansion(
    const MintAuthorizationRecord& authorization,
    const InflationEpochSnapshot& epoch
) {
    if (!authorization.isValid() || authorization.status() != "ACTIVE" || !epoch.active() ||
        authorization.blockHeight() != epoch.blockHeight() ||
        authorization.sourceEpochDigest() != epoch.digest() ||
        authorization.authorizedAmount() > epoch.mintedThisEpoch()) {
        throw std::invalid_argument("Cannot expand supply from invalid epoch reward authorization.");
    }
    SupplyExpansionRecord record(
        "EXECUTED", epoch.blockHeight(), authorization.authorizedAmount(),
        "MULTIPLE_VALIDATORS", authorization.authorizationId(), epoch.policyId(),
        EPOCH_REWARD_EXPANSION_REASON, authorization.digest()
    );
    if (!record.isValid()) throw std::logic_error("Invalid epoch reward expansion produced.");
    return record;
}

bool ControlledIssuance::sameEpoch(
    const InflationEpochSnapshot& left,
    const InflationEpochSnapshot& right
) {
    return left.encode() == right.encode();
}

bool ControlledIssuance::sameAuthorization(
    const MintAuthorizationRecord& left,
    const MintAuthorizationRecord& right
) {
    return left.encode() == right.encode();
}

bool ControlledIssuance::sameExpansion(
    const SupplyExpansionRecord& left,
    const SupplyExpansionRecord& right
) {
    return left.encode() == right.encode();
}

} // namespace nodo::node
