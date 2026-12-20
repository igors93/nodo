#include "../common/HistoryChainFixture.hpp"
#include "app/CommandLineInterface.hpp"
#include "storage/AtomicFile.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::app::CommandLineInterface;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::filesystem::path tempPath() {
    return std::filesystem::temp_directory_path() / "nodo-cli-stake-tests";
}

void clean(const std::filesystem::path& path) {
    std::error_code error;
    std::filesystem::remove_all(path, error);
}

void testStakeOptionSemantics() {
    const auto lock = CommandLineInterface::parse({
        "stake", "lock", "--validator-key", "validator-one",
        "--owner", "owner-one", "--amount", "123"
    });
    requireCondition(lock.command == "stake lock", "Stake lock command was not parsed.");
    requireCondition(lock.validatorKeyIdProvided && lock.validatorKeyId == "validator-one",
        "--validator-key must identify the validator target.");
    requireCondition(lock.keyIdProvided && lock.keyId == "owner-one",
        "--owner must independently identify the transaction signer.");
    requireCondition(lock.amountRaw == 123, "Stake amount was not parsed.");

    const auto status = CommandLineInterface::parse({
        "stake", "status", "--validator-key", "validator-one"
    });
    requireCondition(status.validatorKeyIdProvided && !status.keyIdProvided,
        "Stake status must not reinterpret the validator identity as an owner signer.");
}

void testStakeLockAndStatusFlow() {
    const std::filesystem::path path = tempPath();
    clean(path);

    requireCondition(CommandLineInterface::execute({
        "init", "--data-dir", path.string(),
        "--timestamp", std::to_string(kTimestamp)
    }).success(), "Init should succeed before stake operations.");

    requireCondition(CommandLineInterface::execute({
        "keys", "create", "--data-dir", path.string(),
        "--timestamp", std::to_string(kTimestamp + 10)
    }).success(), "User and validator keys should be created.");

    const auto lock = CommandLineInterface::execute({
        "stake", "lock", "--data-dir", path.string(),
        "--validator-key", "local-validator",
        "--amount", "1000", "--timestamp", std::to_string(kTimestamp + 20)
    });
    requireCondition(lock.success() &&
        lock.message().find("Fee raw units: ") != std::string::npos &&
        lock.message().find("Stake lock submitted.") != std::string::npos,
        "Stake lock should be signed by the default owner and persisted.");

    requireCondition(CommandLineInterface::execute({
        "block", "produce", "--data-dir", path.string(),
        "--timestamp", std::to_string(kTimestamp + 30)
    }).success(), "Stake lock should finalize through block production.");

    const auto status = CommandLineInterface::execute({
        "stake", "status", "--data-dir", path.string(),
        "--validator-key", "local-validator"
    });
    requireCondition(status.success() &&
        status.message().find("Stake status") != std::string::npos &&
        status.message().find("Bonded stake (raw units): 1001000") != std::string::npos &&
        status.message().find("Active stake (raw units): 1000000") != std::string::npos &&
        status.message().find("Pending activation: 1000") != std::string::npos,
        "Stake status should expose the finalized but not yet active stake.");

    clean(path);
}

void testValidatorQueriesReadOnlyTheAuthenticatedTip() {
    nodo::test::HistoryChainFixture chain("validator-tip-queries");
    const auto validator = chain.genesis().bootstrapValidators().front().validatorAddress();
    const auto query = [&](const std::string& group, const std::string& command) {
        return chain.cli({group, command, "--data-dir", chain.path().string(),
                          "--validator", validator});
    };
    const auto empty = query("rewards", "status");
    requireCondition(empty.success() &&
                         empty.message().find("Chain height: 0") != std::string::npos,
                     "Genesis has no tip artifact: " + empty.message());

    chain.produce(2);
    const auto first = nodo::node::FinalizedBlockStore::blockFilePath(chain.directory(), 1);
    const auto second = nodo::node::FinalizedBlockStore::blockFilePath(chain.directory(), 2);
    const auto saved = chain.path() / "first.nodo";
    // A full replay would fail here. Both queries should still read block 2.
    std::filesystem::rename(first, saved);
    const auto rewards = query("rewards", "status");
    const auto evidence = query("slashing", "evidence");
    requireCondition(rewards.success() &&
                         rewards.message().find("Chain height: 2") != std::string::npos &&
                         rewards.message().find("Total liquid rewards at tip:") != std::string::npos,
                     "Reward status must only read the tip: " + rewards.message());
    requireCondition(evidence.success() &&
                         evidence.message().find("Chain height: 2") != std::string::npos &&
                         evidence.message().find("No slashing evidence found at current tip.") !=
                             std::string::npos,
                     "Evidence query must only read the tip: " + evidence.message());
    std::filesystem::rename(saved, first);

    // A valid artifact from another height must still be rejected as the tip.
    nodo::storage::AtomicFile::writeTextFile(
        second, nodo::storage::AtomicFile::readTextFile(first));
    requireCondition(!query("rewards", "status").success() &&
                         !query("slashing", "evidence").success(),
                     "Validator queries must reject a mismatched tip artifact.");
}

} // namespace

int main() {
    try {
        testStakeOptionSemantics();
        testStakeLockAndStatusFlow();
        testValidatorQueriesReadOnlyTheAuthenticatedTip();
        std::cout << "Command line stake tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Command line stake tests failed: " << error.what() << '\n';
        return 1;
    }
}
