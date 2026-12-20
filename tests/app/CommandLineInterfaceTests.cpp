#include "app/CommandLineInterface.hpp"

#include "crypto/Hash256.hpp"
#include "crypto/KeyStore.hpp"

#include "../common/TestnetCandidateGenesisFixture.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::app::CommandLineInterface;
using nodo::app::CommandLineStatus;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& message
) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::filesystem::path tempPath(
    const std::string& suffix
) {
    return std::filesystem::temp_directory_path()
        / ("nodo-cli-tests-" + suffix);
}

void clean(
    const std::filesystem::path& path
) {
    std::error_code error;
    std::filesystem::remove_all(
        path,
        error
    );
}

void setTestEnvVar(
    const char* name,
    const char* value
) {
#ifdef _WIN32
    _putenv_s(name, value);
#else
    setenv(name, value, 1);
#endif
}

void unsetTestEnvVar(
    const char* name
) {
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

void testMonetaryOptions() {
    requireCondition(!CommandLineInterface::parse({"tx", "submit"}).feeProvided &&
                     CommandLineInterface::parse({"tx", "submit", "--fee", "0"}).feeProvided,
                     "An explicit fee of zero must not trigger automatic pricing.");
    for (const auto flag : {"--amount", "--fee", "--stake"}) {
        const auto options = CommandLineInterface::parse({"tx", "submit", flag, "9223372036854775807"});
        requireCondition((std::string(flag) == "--fee" ? options.feeRaw : options.amountRaw) == INT64_MAX,
                         "Command line lost a maximum amount.");
        for (const auto value : {"-1", "-0", "+1", "01", " 1", "1.0", "9223372036854775808",
                                 "18446744073709551616"}) {
            bool rejected = false;
            try { (void)CommandLineInterface::parse({"tx", "submit", flag, value}); }
            catch (const std::invalid_argument &) { rejected = true; }
            requireCondition(rejected, "Invalid monetary option was normalized.");
        }
    }
}

void testHelpCommand() {
    const auto result =
        CommandLineInterface::execute(
            {"help"}
        );

    requireCondition(
        result.success() &&
        result.message().find("nodo tx submit") != std::string::npos &&
        result.message().find("nodo chain audit") != std::string::npos &&
        result.message().find("nodo governance propose") != std::string::npos &&
        result.message().find("nodo governance vote") != std::string::npos &&
        result.message().find("--network") != std::string::npos &&
        result.message().find("nodo testnet readiness") != std::string::npos &&
        result.message().find("nodo diagnostics") != std::string::npos,
        "Help command should succeed and include protocol command usage."
    );
}

void testGovernancePresentation() {
    const auto emptyMotion = CommandLineInterface::execute(
        {"governance", "propose", "--proposal-type", "text", "--title", "a label"});
    requireCondition(!emptyMotion.success() &&
                     emptyMotion.message().find("--body") != std::string::npos,
                     "A title must never stand in for the motion.");
    for (const std::string& body : {std::string(1025, 'm'), std::string("invalid\nmotion")}) {
        const auto invalid = CommandLineInterface::execute(
            {"governance", "propose", "--proposal-type", "text", "--body", body});
        requireCondition(!invalid.success() && invalid.message().find("--body") != std::string::npos,
                         "Invalid motion bytes must be rejected before signing.");
    }
    const auto submit = [](const std::string& type, bool decorate) {
        const auto dir = tempPath(decorate ? "decorated" : "plain");
        clean(dir);
        const auto run = [&](std::vector<std::string> args) {
            args.insert(args.end(), {"--data-dir", dir.string(),
                                     "--timestamp", std::to_string(kTimestamp)});
            const auto result = CommandLineInterface::execute(args);
            requireCondition(result.success(), result.message());
            return result.message();
        };
        run({"init"});
        run({"keys", "create", "--type", "both"});
        std::vector<std::string> args = {"governance", "propose", "--proposal-type", type};
        std::string expected;
        if (type == "parameter-change") {
            args.insert(args.end(), {"--target", "MINIMUM_FEE_RAW", "--value", "220",
                                     "--effective-height", "20"});
            expected = "parameterValue=220";
        } else if (type == "treasury-spend") {
            args.insert(args.end(), {"--to", "recipient", "--amount", "20"});
            expected = "treasuryRecipient=recipient";
        } else {
            args.insert(args.end(), {"--body", "actual motion"});
            expected = "motionId=" + nodo::crypto::taggedHash("GOVERNANCE-MOTION", "actual motion").toHex();
        }
        if (decorate) {
            args.insert(args.end(), {"--title", "display-only"});
            if (type != "text") args.insert(args.end(), {"--body", "display-only"});
        }
        const auto message = run(args);
        const std::string prefix = "Proposal id: ";
        const auto start = message.find(prefix);
        requireCondition(start != std::string::npos, "Missing proposal ID.");
        const auto id = message.substr(start + prefix.size(), 64);
        run({"block", "produce"});
        const auto rendered = run({"governance", "show", "--proposal-id", id});
        requireCondition(rendered.find("display-only") == std::string::npos &&
                         rendered.find("actual motion") == std::string::npos &&
                         rendered.find("outcomeCode=0") != std::string::npos &&
                         rendered.find(expected) != std::string::npos,
                         "Reloaded CLI detail must come from the typed proposal.");
        clean(dir);
        return id;
    };
    for (const auto* type : {"parameter-change", "treasury-spend", "text"}) {
        requireCondition(submit(type, false) == submit(type, true),
                         "CLI annotations must not change the signed proposal ID.");
    }
}

void testInitStatusInspectFlow() {
    const std::filesystem::path path =
        tempPath("flow");

    clean(path);

    const std::string dataDir =
        path.string();

    const auto init =
        CommandLineInterface::execute(
            {
                "init",
                "--data-dir",
                dataDir,
                "--peer-id",
                "cli-test-peer",
                "--endpoint",
                "127.0.0.1:9200",
                "--timestamp",
                std::to_string(kTimestamp)
            }
        );

    requireCondition(
        init.success(),
        "CLI init should succeed."
    );

    const auto status =
        CommandLineInterface::execute(
            {
                "status",
                "--data-dir",
                dataDir
            }
        );

    requireCondition(
        status.success() &&
        status.message().find("Chain id:") != std::string::npos,
        "CLI status should succeed."
    );

    const auto inspect =
        CommandLineInterface::execute(
            {
                "inspect",
                "--data-dir",
                dataDir
            }
        );

    requireCondition(
        inspect.success() &&
        inspect.message().find("NodeRuntimeManifest") != std::string::npos,
        "CLI inspect should print manifest."
    );

    clean(path);
}

void testUnknownCommandFails() {
    const auto result =
        CommandLineInterface::execute(
            {"unknown-command"}
        );

    requireCondition(
        !result.success() &&
        result.status() == CommandLineStatus::INVALID_ARGUMENTS,
        "Unknown command should fail with INVALID_ARGUMENTS."
    );
}

void testNetworkProfileSelectionAndMainnetLock() {
    const std::filesystem::path localPath =
        tempPath("network-localnet");

    const std::filesystem::path testnetPath =
        tempPath("network-testnet");

    clean(localPath);
    clean(testnetPath);

    const auto localInit =
        CommandLineInterface::execute(
            {
                "init",
                "--network",
                "localnet",
                "--data-dir",
                localPath.string(),
                "--timestamp",
                std::to_string(kTimestamp)
            }
        );

    requireCondition(
        localInit.success() &&
        localInit.message().find("Network: localnet") != std::string::npos,
        "Localnet network profile should initialize explicitly."
    );

    const auto localStatus =
        CommandLineInterface::execute(
            {
                "status",
                "--network",
                "localnet",
                "--data-dir",
                localPath.string()
            }
        );

    requireCondition(
        localStatus.success(),
        "Status should accept matching localnet profile."
    );

    const std::filesystem::path testnetGenesis =
        nodo::tests::writeTestnetCandidateTestGenesis(
            testnetPath / "operator-genesis.nodo"
        );

    const auto testnetInit =
        CommandLineInterface::execute(
            {
                "init",
                "--network",
                "testnet-candidate",
                "--data-dir",
                testnetPath.string(),
                "--genesis-file",
                testnetGenesis.string(),
                "--timestamp",
                std::to_string(kTimestamp)
            }
        );

    requireCondition(
        testnetInit.success() &&
        testnetInit.message().find("Network: testnet-candidate") != std::string::npos,
        "Testnet-candidate network profile should initialize with its canonical profile."
    );

    const auto mismatchStatus =
        CommandLineInterface::execute(
            {
                "status",
                "--network",
                "localnet",
                "--data-dir",
                testnetPath.string()
            }
        );

    requireCondition(
        !mismatchStatus.success() &&
        mismatchStatus.message().find("selected network") != std::string::npos,
        "CLI should reject data directory and selected network mismatch."
    );

    const auto unknown =
        CommandLineInterface::execute(
            {
                "status",
                "--network",
                "unknown-network",
                "--data-dir",
                localPath.string()
            }
        );

    requireCondition(
        !unknown.success() &&
        unknown.status() == CommandLineStatus::INVALID_ARGUMENTS &&
        unknown.message().find("Unknown network profile") != std::string::npos,
        "Unknown network profile should fail clearly."
    );

    const auto mainnet =
        CommandLineInterface::execute(
            {
                "init",
                "--network",
                "mainnet",
                "--data-dir",
                tempPath("mainnet-lock").string(),
                "--timestamp",
                std::to_string(kTimestamp)
            }
        );

    requireCondition(
        !mainnet.success() &&
        mainnet.message().find("mainnet") != std::string::npos &&
        mainnet.message().find("blocked") != std::string::npos,
        "Mainnet profile should remain explicitly blocked."
    );

    clean(localPath);
    clean(testnetPath);
    clean(tempPath("mainnet-lock"));
}

void testOfficialNetworkKeySafetyAndDiagnostics() {
    const std::filesystem::path localPath =
        tempPath("key-safety-localnet");

    const std::filesystem::path testnetPath =
        tempPath("key-safety-testnet");

    clean(localPath);
    clean(testnetPath);

    requireCondition(
        CommandLineInterface::execute(
            {
                "init",
                "--network",
                "localnet",
                "--data-dir",
                localPath.string(),
                "--timestamp",
                std::to_string(kTimestamp)
            }
        ).success(),
        "Localnet init should succeed before key safety test."
    );

    requireCondition(
        CommandLineInterface::execute(
            {
                "keys",
                "create",
                "--network",
                "localnet",
                "--data-dir",
                localPath.string(),
                "--timestamp",
                std::to_string(kTimestamp + 1)
            }
        ).success(),
        "Localnet should allow local plaintext development keys."
    );

    const auto localReadiness =
        CommandLineInterface::execute(
            {
                "testnet",
                "readiness",
                "--network",
                "localnet",
                "--data-dir",
                localPath.string(),
                "--key-id",
                "local-validator"
            }
        );

    requireCondition(
        localReadiness.success() &&
        localReadiness.message().find("Key policy passed: yes") != std::string::npos,
        "Localnet readiness path should accept a local key policy."
    );

    requireCondition(std::filesystem::remove(localPath / "manifest.nodo"),
                     "Expected a manifest after init.");
    for (const char* key : {"local-validator", "missing-validator"}) {
        const auto unavailable = CommandLineInterface::execute(
            {"testnet", "readiness", "--network", "localnet",
             "--data-dir", localPath.string(), "--key-id", key});
        const auto& report = unavailable.message();
        requireCondition(
            unavailable.success() &&
            report.find("Readiness: NOT_READY") != std::string::npos &&
            report.find("Manifest unavailable") != std::string::npos &&
            report.find("Finalized height: unavailable") != std::string::npos &&
            report.find("[FAIL] chain_initialized") != std::string::npos &&
            report.find("[FAIL] chain_audit_completed") != std::string::npos &&
            report.find("[FAIL] treasury_report_consistent") != std::string::npos &&
            report.find("No finalized blocks") == std::string::npos,
            "A missing manifest must fail readiness checks. " + report
        );
    }

    const std::filesystem::path testnetGenesis =
        nodo::tests::writeTestnetCandidateTestGenesis(
            testnetPath / "operator-genesis.nodo"
        );

    requireCondition(
        CommandLineInterface::execute(
            {
                "init",
                "--network",
                "testnet-candidate",
                "--data-dir",
                testnetPath.string(),
                "--genesis-file",
                testnetGenesis.string(),
                "--timestamp",
                std::to_string(kTimestamp)
            }
        ).success(),
        "Testnet-candidate init should succeed before key safety test."
    );

    // testnet-candidate key creation is only unblocked when the resulting
    // key is encrypted (TESTNET_SAFE); supply the password non-interactively
    // via NODO_KEY_PASSWORD so this test does not block on a TTY prompt.
    setTestEnvVar("NODO_KEY_PASSWORD", "cli-tests-official-key-password");
    const auto createOfficialKey =
        CommandLineInterface::execute(
            {
                "keys",
                "create",
                "--network",
                "testnet-candidate",
                "--data-dir",
                testnetPath.string(),
                "--type",
                "validator",
                "--key-id",
                "official-validator-key",
                "--timestamp",
                std::to_string(kTimestamp + 2)
            }
        );
    unsetTestEnvVar("NODO_KEY_PASSWORD");

    requireCondition(
        createOfficialKey.success() &&
        createOfficialKey.message().find(
            "Network profile: testnet-candidate") != std::string::npos,
        "Encrypted key creation should now be allowed for testnet-candidate."
    );

    const auto bypassCreated =
        nodo::crypto::KeyStore::createLocalKey(
            testnetPath / "keys",
            "local-validator",
            nodo::crypto::KeyStoreKeyType::VALIDATOR,
            "cli-testnet-localnet-only-key",
            kTimestamp + 3
        );

    requireCondition(
        bypassCreated.success(),
        "Test setup should create a localnet-only key directly for safety gate coverage."
    );

    const auto readiness =
        CommandLineInterface::execute(
            {
                "testnet",
                "readiness",
                "--network",
                "testnet-candidate",
                "--data-dir",
                testnetPath.string(),
                "--key-id",
                "local-validator"
            }
        );

    requireCondition(
        readiness.success() &&
        readiness.message().find("Genesis verified: yes") != std::string::npos &&
        readiness.message().find("Key policy passed: no") != std::string::npos &&
        readiness.message().find("localnet-only plaintext key") != std::string::npos &&
        readiness.message().find("Readiness: NOT_READY") != std::string::npos,
        "Testnet-candidate readiness should reject insecure localnet-only keys with diagnostics."
    );

    const auto diagnostics =
        CommandLineInterface::execute(
            {
                "diagnostics",
                "--network",
                "testnet-candidate",
                "--data-dir",
                testnetPath.string(),
                "--key-id",
                "local-validator"
            }
        );

    requireCondition(
        diagnostics.success() &&
        diagnostics.message().find("network=testnet-candidate") != std::string::npos &&
        diagnostics.message().find("genesisVerified=yes") != std::string::npos &&
        diagnostics.message().find("keyPolicyPassed=no") != std::string::npos &&
        diagnostics.message().find("readiness=NOT_READY") != std::string::npos,
        "Diagnostics should expose NOT_READY reasons for testnet-candidate."
    );

    clean(localPath);
    clean(testnetPath);
}

void testStatusBeforeInitFails() {
    const std::filesystem::path path =
        tempPath("status-before-init");

    clean(path);

    const auto result =
        CommandLineInterface::execute(
            {
                "status",
                "--data-dir",
                path.string()
            }
        );

    requireCondition(
        !result.success(),
        "Status before init should fail."
    );
}

} // namespace

int main() {
    try {
        testHelpCommand();
        testMonetaryOptions();
        testGovernancePresentation();
        testInitStatusInspectFlow();
        testNetworkProfileSelectionAndMainnetLock();
        testOfficialNetworkKeySafetyAndDiagnostics();
        testUnknownCommandFails();
        testStatusBeforeInitFails();

        std::cout << "Nodo command line interface tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo command line interface tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
