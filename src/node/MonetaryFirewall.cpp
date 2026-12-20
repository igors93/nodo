#include "node/MonetaryFirewall.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

utils::Amount calculateSupplyAfter(
    utils::Amount supplyBefore,
    utils::Amount minted,
    utils::Amount burned
) {
    return supplyBefore + minted - burned;
}

} // namespace

MonetaryFirewallRule::MonetaryFirewallRule()
    : m_maxAnnualInflationBasisPoints(0),
      m_ruleId(""),
      m_reason("") {}

MonetaryFirewallRule::MonetaryFirewallRule(
    std::uint32_t maxAnnualInflationBasisPoints,
    std::string ruleId,
    std::string reason
)
    : m_maxAnnualInflationBasisPoints(maxAnnualInflationBasisPoints),
      m_ruleId(std::move(ruleId)),
      m_reason(std::move(reason)) {}

std::uint32_t MonetaryFirewallRule::maxAnnualInflationBasisPoints() const {
    return m_maxAnnualInflationBasisPoints;
}

const std::string& MonetaryFirewallRule::ruleId() const {
    return m_ruleId;
}

const std::string& MonetaryFirewallRule::reason() const {
    return m_reason;
}

bool MonetaryFirewallRule::isValid() const {
    return !m_ruleId.empty() &&
           !m_reason.empty() &&
           m_maxAnnualInflationBasisPoints <= NODO_MAX_ANNUAL_INFLATION_BASIS_POINTS;
}

std::string MonetaryFirewallRule::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt32(m_maxAnnualInflationBasisPoints);
  writer.writeString(m_ruleId);
  writer.writeString(m_reason);
  return writer.byteString();
}

crypto::Hash256 MonetaryFirewallRule::digest() const {
  return crypto::taggedHash("AUDIT/MonetaryFirewallRule", encode());
}

MonetaryFirewallRule MonetaryFirewallRule::protocolDefault() {
    return MonetaryFirewallRule(
        NODO_MAX_ANNUAL_INFLATION_BASIS_POINTS,
        "NODO_MONETARY_POLICY_V1",
        "MAX_4_PERCENT_ANNUAL_INFLATION"
    );
}

SupplyLedgerSnapshot::SupplyLedgerSnapshot()
    : m_blockHeight(0),
      m_supplyBefore(),
      m_minted(),
      m_burned(),
      m_treasuryDelta(),
      m_supplyAfter() {}

SupplyLedgerSnapshot::SupplyLedgerSnapshot(
    std::uint64_t blockHeight,
    utils::Amount supplyBefore,
    utils::Amount minted,
    utils::Amount burned,
    utils::Amount treasuryDelta,
    utils::Amount supplyAfter
)
    : m_blockHeight(blockHeight),
      m_supplyBefore(supplyBefore),
      m_minted(minted),
      m_burned(burned),
      m_treasuryDelta(treasuryDelta),
      m_supplyAfter(supplyAfter) {}

std::uint64_t SupplyLedgerSnapshot::blockHeight() const {
    return m_blockHeight;
}

utils::Amount SupplyLedgerSnapshot::supplyBefore() const {
    return m_supplyBefore;
}

utils::Amount SupplyLedgerSnapshot::minted() const {
    return m_minted;
}

utils::Amount SupplyLedgerSnapshot::burned() const {
    return m_burned;
}

utils::Amount SupplyLedgerSnapshot::treasuryDelta() const {
    return m_treasuryDelta;
}

utils::Amount SupplyLedgerSnapshot::supplyAfter() const {
    return m_supplyAfter;
}

bool SupplyLedgerSnapshot::isValid() const {
    const auto gross = m_supplyBefore.tryAdd(m_minted);
    return m_blockHeight != 0 && gross && gross->trySubtract(m_burned) == m_supplyAfter;
}

std::string SupplyLedgerSnapshot::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_blockHeight);
  writer.writeAmount(m_supplyBefore);
  writer.writeAmount(m_minted);
  writer.writeAmount(m_burned);
  writer.writeAmount(m_treasuryDelta);
  writer.writeAmount(m_supplyAfter);
  return writer.byteString();
}

crypto::Hash256 SupplyLedgerSnapshot::digest() const {
  return crypto::taggedHash("AUDIT/SupplyLedgerSnapshot", encode());
}

MonetaryFirewallAudit::MonetaryFirewallAudit()
    : m_status("NOT_EVALUATED"),
      m_supplyLedger(),
      m_annualMintLimit(),
      m_annualMintUsedBefore(),
      m_annualMintUsedAfter(),
      m_policyId(),
      m_reason(MonetaryFirewall::NOT_EVALUATED_REASON) {}

MonetaryFirewallAudit::MonetaryFirewallAudit(
    std::string status,
    SupplyLedgerSnapshot supplyLedger,
    utils::Amount annualMintLimit,
    utils::Amount annualMintUsedBefore,
    utils::Amount annualMintUsedAfter,
    crypto::Hash256 policyId,
    std::string reason
)
    : m_status(std::move(status)),
      m_supplyLedger(std::move(supplyLedger)),
      m_annualMintLimit(annualMintLimit),
      m_annualMintUsedBefore(annualMintUsedBefore),
      m_annualMintUsedAfter(annualMintUsedAfter),
      m_policyId(std::move(policyId)),
      m_reason(std::move(reason)) {}

MonetaryFirewallAudit MonetaryFirewallAudit::notEvaluated() {
    return MonetaryFirewallAudit();
}

const std::string& MonetaryFirewallAudit::status() const {
    return m_status;
}

const SupplyLedgerSnapshot& MonetaryFirewallAudit::supplyLedger() const {
    return m_supplyLedger;
}

utils::Amount MonetaryFirewallAudit::annualMintLimit() const {
    return m_annualMintLimit;
}

utils::Amount MonetaryFirewallAudit::annualMintUsedBefore() const {
    return m_annualMintUsedBefore;
}

utils::Amount MonetaryFirewallAudit::annualMintUsedAfter() const {
    return m_annualMintUsedAfter;
}

const crypto::Hash256& MonetaryFirewallAudit::policyId() const {
    return m_policyId;
}

const std::string& MonetaryFirewallAudit::reason() const {
    return m_reason;
}

bool MonetaryFirewallAudit::passed() const {
    return m_status == "PASS" && isValid();
}

bool MonetaryFirewallAudit::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_reason == MonetaryFirewall::NOT_EVALUATED_REASON;
    }

    if (m_status != "PASS" ||
        !m_supplyLedger.isValid() ||
        m_policyId != MonetaryFirewallRule::protocolDefault().digest() ||
        (m_reason != MonetaryFirewall::ZERO_MINT_REASON &&
         m_reason != MonetaryFirewall::EPOCH_REWARD_MINT_REASON)) {
        return false;
    }

    if (m_annualMintUsedBefore.tryAdd(m_supplyLedger.minted()) != m_annualMintUsedAfter) {
        return false;
    }

    return m_annualMintUsedAfter <= m_annualMintLimit &&
           m_annualMintLimit == MonetaryFirewall::annualMintLimit(
               m_supplyLedger.supplyBefore(), MonetaryFirewallRule::protocolDefault()) &&
           (m_reason == MonetaryFirewall::EPOCH_REWARD_MINT_REASON) ==
               m_supplyLedger.minted().isPositive();
}

std::string MonetaryFirewallAudit::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeString(m_supplyLedger.encode());
  writer.writeAmount(m_annualMintLimit);
  writer.writeAmount(m_annualMintUsedBefore);
  writer.writeAmount(m_annualMintUsedAfter);
  writer.writeHash(m_policyId);
  writer.writeString(m_reason);
  return writer.byteString();
}

crypto::Hash256 MonetaryFirewallAudit::digest() const {
  return crypto::taggedHash("AUDIT/MonetaryFirewallAudit", encode());
}

utils::Amount MonetaryFirewall::genesisSupply(
    const config::GenesisConfig& genesisConfig
) {
    return genesisConfig.initialSupply();
}

utils::Amount MonetaryFirewall::annualMintLimit(
    utils::Amount baseSupply,
    const MonetaryFirewallRule& policy
) {
    if (!policy.isValid()) {
        throw std::invalid_argument("Cannot calculate annual mint limit from invalid monetary inputs.");
    }

    return baseSupply.mulDiv(policy.maxAnnualInflationBasisPoints(), 10000);
}

MonetaryFirewallAudit MonetaryFirewall::buildZeroMintAudit(
    const config::GenesisConfig& genesisConfig,
    std::uint64_t blockHeight
) {
    return buildAudit(
        genesisConfig,
        blockHeight,
        utils::Amount(),
        utils::Amount(),
        utils::Amount(),
        utils::Amount()
    );
}

MonetaryFirewallAudit MonetaryFirewall::buildAudit(
    const config::GenesisConfig& genesisConfig,
    std::uint64_t blockHeight,
    utils::Amount minted,
    utils::Amount burned,
    utils::Amount treasuryDelta,
    utils::Amount annualMintUsedBefore
) {
    return buildAuditWithSupplyBefore(
        blockHeight,
        genesisSupply(genesisConfig),
        minted,
        burned,
        treasuryDelta,
        annualMintUsedBefore
    );
}

MonetaryFirewallAudit MonetaryFirewall::buildAuditWithSupplyBefore(
    std::uint64_t blockHeight,
    utils::Amount supplyBefore,
    utils::Amount minted,
    utils::Amount burned,
    utils::Amount treasuryDelta,
    utils::Amount annualMintUsedBefore
) {
    if (blockHeight == 0) {
        throw std::invalid_argument("Cannot build monetary firewall audit at genesis height.");
    }

    if (minted.isPositive()) {
        throw std::invalid_argument("Monetary firewall rejected block: minting requires an explicit monetary authorization record.");
    }

    const MonetaryFirewallRule policy =
        MonetaryFirewallRule::protocolDefault();

    const utils::Amount supplyAfter =
        calculateSupplyAfter(
            supplyBefore,
            minted,
            burned
        );

    const utils::Amount annualLimit =
        annualMintLimit(
            supplyBefore,
            policy
        );

    const utils::Amount annualMintUsedAfter =
        annualMintUsedBefore + minted;

    if (annualMintUsedAfter > annualLimit) {
        throw std::invalid_argument("Monetary firewall rejected block: annual mint limit exceeded.");
    }

    return MonetaryFirewallAudit(
        "PASS",
        SupplyLedgerSnapshot(
            blockHeight,
            supplyBefore,
            minted,
            burned,
            treasuryDelta,
            supplyAfter
        ),
        annualLimit,
        annualMintUsedBefore,
        annualMintUsedAfter,
        policy.digest(),
        ZERO_MINT_REASON
    );
}

MonetaryFirewallAudit MonetaryFirewall::buildEpochRewardAuditWithSupplyBefore(
    std::uint64_t blockHeight,
    utils::Amount supplyBefore,
    utils::Amount minted,
    utils::Amount burned,
    utils::Amount treasuryDelta,
    utils::Amount annualMintUsedBefore
) {
    if (blockHeight == 0 || !minted.isPositive()) {
        throw std::invalid_argument("Invalid canonical epoch reward audit inputs.");
    }
    const MonetaryFirewallRule policy = MonetaryFirewallRule::protocolDefault();
    const utils::Amount annualLimit = annualMintLimit(supplyBefore, policy);
    const utils::Amount annualMintUsedAfter = annualMintUsedBefore + minted;
    if (annualMintUsedAfter > annualLimit) {
        throw std::invalid_argument("Canonical epoch rewards exceed the annual mint limit.");
    }
    const utils::Amount supplyAfter = calculateSupplyAfter(supplyBefore, minted, burned);
    return MonetaryFirewallAudit(
        "PASS",
        SupplyLedgerSnapshot(
            blockHeight, supplyBefore, minted, burned, treasuryDelta, supplyAfter
        ),
        annualLimit,
        annualMintUsedBefore,
        annualMintUsedAfter,
        policy.digest(),
        EPOCH_REWARD_MINT_REASON
    );
}

bool MonetaryFirewall::sameAudit(
    const MonetaryFirewallAudit& left,
    const MonetaryFirewallAudit& right
) {
    return left.encode() == right.encode();
}

} // namespace nodo::node
