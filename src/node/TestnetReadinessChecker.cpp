#include "node/TestnetReadinessChecker.hpp"

#include "crypto/KeyEncryptionPolicy.hpp"

#include <sstream>

namespace nodo::node {

std::string readinessStatusToString(ReadinessStatus status) {
    switch (status) {
        case ReadinessStatus::READY:     return "READY";
        case ReadinessStatus::NOT_READY: return "NOT_READY";
        default:                         return "UNKNOWN";
    }
}

ReadinessDiagnostic::ReadinessDiagnostic()
    : m_checkName(""),
      m_passed(false),
      m_detail("") {}

ReadinessDiagnostic::ReadinessDiagnostic(
    std::string checkName,
    bool passed,
    std::string detail
)
    : m_checkName(std::move(checkName)),
      m_passed(passed),
      m_detail(std::move(detail)) {}

const std::string& ReadinessDiagnostic::checkName() const { return m_checkName; }
bool ReadinessDiagnostic::passed() const { return m_passed; }
const std::string& ReadinessDiagnostic::detail() const { return m_detail; }

std::string ReadinessDiagnostic::serialize() const {
    return "[" + std::string(m_passed ? "PASS" : "FAIL") +
           "] " + m_checkName + ": " + m_detail;
}

TestnetReadinessCheckerConfig::TestnetReadinessCheckerConfig()
    : m_connectedPeers(0),
      m_genesisVerified(false),
      m_finalizedHeight(std::nullopt),
      m_governanceLifecycleVerifierWired(false),
      m_defenseModeInactive(true),
      m_legacyPathsBlockedOnOfficialNetworks(false),
      m_treasuryReportConsistencyVerified(false),
      m_evidenceCaptureHealthy(true),
      m_chainAuditCompleted(false),
      m_genesisRegistered(false),
      m_networkClass(""),
      m_registeredGenesisId(""),
      m_manifestGenesisId(""),
      m_finalityVerificationActive(false),
      m_peerCompatibilityPassed(true),
      m_latestImportSucceeded(true),
      m_latestImportRejectionReason(""),
      m_defenseRestrictionsActive(false) {}

TestnetReadinessCheckerConfig::TestnetReadinessCheckerConfig(
    std::size_t connectedPeers,
    bool genesisVerified,
    std::optional<std::uint64_t> finalizedHeight,
    bool governanceLifecycleVerifierWired,
    bool defenseModeInactive,
    bool legacyPathsBlockedOnOfficialNetworks,
    bool treasuryReportConsistencyVerified,
    bool evidenceCaptureHealthy,
    bool chainAuditCompleted,
    bool genesisRegistered,
    std::string networkClass,
    std::string registeredGenesisId,
    std::string manifestGenesisId,
    bool finalityVerificationActive,
    bool peerCompatibilityPassed,
    bool latestImportSucceeded,
    std::string latestImportRejectionReason,
    bool defenseRestrictionsActive
)
    : m_connectedPeers(connectedPeers),
      m_genesisVerified(genesisVerified),
      m_finalizedHeight(finalizedHeight),
      m_governanceLifecycleVerifierWired(governanceLifecycleVerifierWired),
      m_defenseModeInactive(defenseModeInactive),
      m_legacyPathsBlockedOnOfficialNetworks(legacyPathsBlockedOnOfficialNetworks),
      m_treasuryReportConsistencyVerified(treasuryReportConsistencyVerified),
      m_evidenceCaptureHealthy(evidenceCaptureHealthy),
      m_chainAuditCompleted(chainAuditCompleted),
      m_genesisRegistered(genesisRegistered),
      m_networkClass(std::move(networkClass)),
      m_registeredGenesisId(std::move(registeredGenesisId)),
      m_manifestGenesisId(std::move(manifestGenesisId)),
      m_finalityVerificationActive(finalityVerificationActive),
      m_peerCompatibilityPassed(peerCompatibilityPassed),
      m_latestImportSucceeded(latestImportSucceeded),
      m_latestImportRejectionReason(std::move(latestImportRejectionReason)),
      m_defenseRestrictionsActive(defenseRestrictionsActive) {}

std::size_t TestnetReadinessCheckerConfig::connectedPeers() const { return m_connectedPeers; }
bool TestnetReadinessCheckerConfig::genesisVerified() const { return m_genesisVerified; }
std::optional<std::uint64_t> TestnetReadinessCheckerConfig::finalizedHeight() const { return m_finalizedHeight; }
bool TestnetReadinessCheckerConfig::governanceLifecycleVerifierWired() const { return m_governanceLifecycleVerifierWired; }
bool TestnetReadinessCheckerConfig::defenseModeInactive() const { return m_defenseModeInactive; }
bool TestnetReadinessCheckerConfig::legacyPathsBlockedOnOfficialNetworks() const { return m_legacyPathsBlockedOnOfficialNetworks; }
bool TestnetReadinessCheckerConfig::treasuryReportConsistencyVerified() const { return m_treasuryReportConsistencyVerified; }
bool TestnetReadinessCheckerConfig::evidenceCaptureHealthy() const { return m_evidenceCaptureHealthy; }
bool TestnetReadinessCheckerConfig::chainAuditCompleted() const { return m_chainAuditCompleted; }
bool TestnetReadinessCheckerConfig::genesisRegistered() const { return m_genesisRegistered; }
const std::string& TestnetReadinessCheckerConfig::networkClass() const { return m_networkClass; }
const std::string& TestnetReadinessCheckerConfig::registeredGenesisId() const { return m_registeredGenesisId; }
const std::string& TestnetReadinessCheckerConfig::manifestGenesisId() const { return m_manifestGenesisId; }
bool TestnetReadinessCheckerConfig::finalityVerificationActive() const { return m_finalityVerificationActive; }
bool TestnetReadinessCheckerConfig::peerCompatibilityPassed() const { return m_peerCompatibilityPassed; }
bool TestnetReadinessCheckerConfig::latestImportSucceeded() const { return m_latestImportSucceeded; }
const std::string& TestnetReadinessCheckerConfig::latestImportRejectionReason() const { return m_latestImportRejectionReason; }
bool TestnetReadinessCheckerConfig::defenseRestrictionsActive() const { return m_defenseRestrictionsActive; }

namespace {

void addBaseChecks(
    std::vector<ReadinessDiagnostic>& checks,
    const config::NetworkParameters& params,
    const crypto::StoredKeyMetadata& validatorKey,
    std::size_t connectedPeers,
    bool genesisVerified,
    std::optional<std::uint64_t> finalizedHeight
) {
    {
        const bool ok = params.isValid();
        checks.emplace_back(
            "network_parameters_valid",
            ok,
            ok ? "Network parameters are valid for " + params.networkName()
               : "Network parameters are invalid. Check chainId and quorum settings."
        );
    }

    if (validatorKey.keyId().empty()) {
        checks.emplace_back("key_policy", false, "Validator key metadata is unavailable.");
    } else {
        const bool isOfficial = crypto::KeyEncryptionPolicy::isOfficialNetwork(params.networkName());
        const bool keyOk = !isOfficial || !validatorKey.isLocalnetOnly();
        checks.emplace_back(
            "key_policy",
            keyOk,
            keyOk ? "Key '" + validatorKey.keyId() + "' is acceptable for " + params.networkName()
                  : "Key '" + validatorKey.keyId() + "' is a localnet-only key and cannot "
                    "be used on official network '" + params.networkName() + "'."
        );
    }

    {
        const bool notMainnet = !crypto::KeyEncryptionPolicy::isMainnetBlocked(params.networkName());
        checks.emplace_back(
            "mainnet_not_blocked",
            notMainnet,
            notMainnet ? "Network is not mainnet."
                       : "mainnet is blocked until an audited key provider is available."
        );
    }

    {
        checks.emplace_back(
            "genesis_verified",
            genesisVerified,
            genesisVerified ? "Genesis has been verified."
                            : "Genesis has not been verified. Run GenesisVerifier before starting."
        );
    }

    {
        const bool hasPeers = connectedPeers > 0;
        std::ostringstream detail;
        detail << connectedPeers << " peer(s) connected. "
               << (hasPeers ? "Meets minimum requirement."
                             : "At least one peer is required.");
        checks.emplace_back("peers_connected", hasPeers, detail.str());
    }

    checks.emplace_back(
        "chain_initialized", finalizedHeight.has_value(),
        finalizedHeight ? "Finalized height is " + std::to_string(*finalizedHeight) + "."
                        : "Cannot confirm the finalized height without a readable manifest."
    );
}

void addProtocolSafetyGates(
    std::vector<ReadinessDiagnostic>& checks,
    const config::NetworkParameters& params,
    const TestnetReadinessCheckerConfig& config
) {
    // Every network that runs a runtime must have an explicitly registered genesis.
    // A missing or placeholder genesis is a hard failure, not a warning.
    {
        const bool ok = config.genesisRegistered();
        checks.emplace_back(
            "genesis_registered",
            ok,
            ok ? "Network has a registered genesis configuration."
               : "Network does not have a registered genesis. "
                 "Only networks with an explicit registered genesis can start a runtime. "
                 "Check the GenesisRegistry for this network profile."
        );
    }

    // Official networks must not use development-local network class.
    // A DEVELOPMENT_LOCAL node must not join a staging or production network.
    {
        const bool isOfficial = crypto::KeyEncryptionPolicy::isOfficialNetwork(params.networkName());
        const bool isDev = config.networkClass() == "DEVELOPMENT_LOCAL";
        const bool ok = !isOfficial || !isDev;
        checks.emplace_back(
            "network_class_appropriate",
            ok,
            ok ? "Network class '" + config.networkClass() + "' is appropriate for " + params.networkName() + "."
               : "Network class DEVELOPMENT_LOCAL cannot be used on official network '" +
                 params.networkName() + "'. "
                 "Development-only profiles must not join official networks."
        );
    }

    // Governance lifecycle verifier must be integrated in critical paths.
    // This gate exists so that if the integration is ever removed, readiness fails.
    {
        const bool ok = config.governanceLifecycleVerifierWired();
        checks.emplace_back(
            "governance_lifecycle_verifier_wired",
            ok,
            ok ? "Governance lifecycle verifier is integrated in treasury approval path."
               : "Governance lifecycle verifier is NOT integrated. Treasury approvals "
                 "cannot be produced without verified transition history."
        );
    }

    // Defense mode must be INACTIVE to start on official networks.
    {
        const bool isOfficial = crypto::KeyEncryptionPolicy::isOfficialNetwork(params.networkName());
        const bool ok = !isOfficial || config.defenseModeInactive();
        checks.emplace_back(
            "defense_mode_inactive",
            ok,
            ok ? "Defense mode is INACTIVE."
               : "Defense mode is ACTIVE. A chain audit is required before this node "
                 "can participate in '" + params.networkName() + "'."
        );
    }

    // Legacy and demo paths must not produce blocks on official networks.
    {
        const bool isOfficial = crypto::KeyEncryptionPolicy::isOfficialNetwork(params.networkName());
        const bool ok = !isOfficial || config.legacyPathsBlockedOnOfficialNetworks();
        checks.emplace_back(
            "legacy_paths_blocked_on_official_network",
            ok,
            ok ? "Legacy and demo CLI paths are blocked on official networks."
               : "Legacy or demo paths can produce blocks on this official network. "
                 "Block the 'demo' command and any bypass routes before starting."
        );
    }

    // Treasury report consistency must be verified when finalized blocks exist.
    if (!config.finalizedHeight()) {
        checks.emplace_back("treasury_report_consistent", false,
                            "Treasury report verification unavailable without a readable manifest.");
    } else {
        const bool hasBlocks = *config.finalizedHeight() > 0;
        const bool ok = !hasBlocks || config.treasuryReportConsistencyVerified();
        checks.emplace_back(
            "treasury_report_consistent",
            ok,
            ok ? (hasBlocks ? "Treasury report is consistent with finalized artifacts."
                            : "No finalized blocks; treasury report check skipped.")
               : "Treasury report has NOT been verified against finalized artifacts. "
                 "Run chain audit before starting."
        );
    }

    // Protocol evidence capture must be healthy or intentionally disabled.
    // A node whose evidence store is unavailable or has persistent failures
    // must be visible to the operator before the node participates.
    {
        const bool ok = config.evidenceCaptureHealthy();
        checks.emplace_back(
            "evidence_capture_available",
            ok,
            ok ? "Protocol evidence capture is healthy or intentionally disabled."
               : "Protocol evidence capture is unhealthy: the evidence store is "
                 "unavailable or has recent persistence failures. Repair the store "
                 "before starting."
        );
    }

    // Chain audit must be completed on official networks when finalized blocks exist.
    // Without a successful audit, supply continuity, monetary reports, reward evidence,
    // and treasury integrity are unverified. A node that skipped audit may carry
    // corrupted or inconsistent state into the network.
    if (!config.finalizedHeight()) {
        checks.emplace_back("chain_audit_completed", false,
                            "Chain audit unavailable without a readable manifest.");
    } else {
        const bool isOfficial = crypto::KeyEncryptionPolicy::isOfficialNetwork(params.networkName());
        const bool hasBlocks  = *config.finalizedHeight() > 0;
        const bool ok         = !isOfficial || !hasBlocks || config.chainAuditCompleted();
        checks.emplace_back(
            "chain_audit_completed",
            ok,
            ok ? (!hasBlocks ? "No finalized blocks. Chain audit check skipped."
                             : config.chainAuditCompleted()
                                   ? "Chain audit has been completed and all integrity checks passed."
                                   : "Chain audit has not passed. It is optional on this network.")
               : "Chain audit has NOT been completed for this official network with finalized blocks. "
                 "Run 'nodo chain audit' before starting. An unaudited node must not "
                 "join '" + params.networkName() + "'."
        );
    }

    // Genesis compatibility: manifest genesis id must match the registered genesis id.
    // A data directory from a different genesis cannot be used for this network.
    {
        const bool hasIds = !config.registeredGenesisId().empty() &&
                            !config.manifestGenesisId().empty();
        const bool match  = !hasIds ||
                            config.manifestGenesisId() == config.registeredGenesisId();
        checks.emplace_back(
            "genesis_compatibility",
            match,
            match ? (hasIds
                        ? "Manifest genesis id matches registered genesis id."
                        : "Genesis id comparison skipped (ids not provided).")
                  : "Data directory genesis id '" + config.manifestGenesisId() +
                    "' does not match registered genesis id '" +
                    config.registeredGenesisId() + "'. "
                    "This data directory belongs to a different genesis and cannot "
                    "be used for '" + params.networkName() + "'."
        );
    }

    // Peer compatibility: recent peer handshakes must have passed genesis and
    // network checks. A node that cannot establish compatible peers is not ready.
    {
        const bool hasPeers = config.connectedPeers() > 0;
        const bool ok       = !hasPeers || config.peerCompatibilityPassed();
        checks.emplace_back(
            "peer_compatibility",
            ok,
            ok ? (hasPeers
                     ? "Connected peers passed genesis and network compatibility checks."
                     : "No connected peers; peer compatibility check skipped.")
               : "One or more connected peers failed genesis or network compatibility. "
                 "Ensure peers are on the same chain and genesis before participating."
        );
    }

    // Latest artifact import: the most recent sync import must have succeeded
    // if it was attempted. A node whose last import failed may be in an
    // inconsistent state relative to the network.
    {
        const bool ok = config.latestImportSucceeded();
        const std::string& reason = config.latestImportRejectionReason();
        checks.emplace_back(
            "latest_import_succeeded",
            ok,
            ok ? "Latest artifact import succeeded."
               : "Latest artifact import failed: " +
                 (reason.empty() ? "unknown reason" : reason) +
                 ". Resolve the import failure before participating in sync."
        );
    }

    // Defense-mode economic restrictions: if active, extraordinary economic
    // actions are blocked. The node must expose this clearly so operators can
    // decide whether the restriction is acceptable before network participation.
    {
        const bool ok = !config.defenseRestrictionsActive();
        checks.emplace_back(
            "defense_mode_economic_restrictions",
            ok,
            ok ? "No active defense-mode economic restrictions."
               : "Defense-mode economic restrictions are active. Extraordinary rewards, "
                 "mint, and treasury spend are blocked. Confirm chain audit before "
                 "participating in '" + params.networkName() + "'."
        );
    }
}

} // namespace

std::vector<ReadinessDiagnostic> TestnetReadinessChecker::check(
    const config::NetworkParameters& params,
    const crypto::StoredKeyMetadata& validatorKey,
    std::size_t connectedPeers,
    bool genesisVerified,
    std::optional<std::uint64_t> finalizedHeight
) {
    std::vector<ReadinessDiagnostic> checks;
    addBaseChecks(checks, params, validatorKey, connectedPeers, genesisVerified, finalizedHeight);
    return checks;
}

std::vector<ReadinessDiagnostic> TestnetReadinessChecker::checkWithProtocolSafetyGates(
    const config::NetworkParameters& params,
    const crypto::StoredKeyMetadata& validatorKey,
    const TestnetReadinessCheckerConfig& config
) {
    std::vector<ReadinessDiagnostic> checks;
    addBaseChecks(
        checks,
        params,
        validatorKey,
        config.connectedPeers(),
        config.genesisVerified(),
        config.finalizedHeight()
    );
    addProtocolSafetyGates(checks, params, config);
    return checks;
}

ReadinessStatus TestnetReadinessChecker::summarize(
    const std::vector<ReadinessDiagnostic>& checks
) {
    for (const auto& check : checks) {
        if (!check.passed()) {
            return ReadinessStatus::NOT_READY;
        }
    }
    return ReadinessStatus::READY;
}

} // namespace nodo::node
