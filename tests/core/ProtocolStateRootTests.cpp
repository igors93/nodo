#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/StateRootCalculator.hpp"
#include "utils/Amount.hpp"

#include <cassert>
#include <optional>
#include <iostream>
#include <map>

int main() {
    nodo::core::AccountStateView accounts;
    assert(accounts.putAccount(nodo::core::AccountState(
        "protocol-state-account",
        nodo::utils::Amount::fromRawUnits(1000),
        3
    )));

    const std::map<std::string, std::string> domainsA = {
        {"governance", "Governance{version=1}"},
        {"supply", "RuntimeSupply{latestRawUnits=1000}"},
        {"validators", "ValidatorRegistry{size=1}"}
    };
    const std::map<std::string, std::string> domainsB = {
        {"validators", "ValidatorRegistry{size=1}"},
        {"supply", "RuntimeSupply{latestRawUnits=1000}"},
        {"governance", "Governance{version=1}"}
    };

    const std::optional<nodo::crypto::Hash256> rootA =
        nodo::core::StateRootCalculator::calculateProtocolStateRoot(accounts, domainsA);
    const std::optional<nodo::crypto::Hash256> rootB =
        nodo::core::StateRootCalculator::calculateProtocolStateRoot(accounts, domainsB);
    assert(rootA.has_value());
    assert(rootA == rootB);

    auto changedDomains = domainsA;
    changedDomains["supply"] = "RuntimeSupply{latestRawUnits=999}";
    assert(rootA != nodo::core::StateRootCalculator::calculateProtocolStateRoot(
        accounts, changedDomains
    ));

    const std::map<std::string, std::string> formerlyAmbiguousA = {
        {"alpha;payload=beta", "gamma"}
    };
    const std::map<std::string, std::string> formerlyAmbiguousB = {
        {"alpha", "beta;payload=gamma"}
    };
    assert(nodo::core::StateRootCalculator::calculateProtocolStateRoot(
        accounts, formerlyAmbiguousA
    ) != nodo::core::StateRootCalculator::calculateProtocolStateRoot(
        accounts, formerlyAmbiguousB
    ));
    assert(nodo::core::StateRootCalculator::calculateProtocolStateRoot(
        accounts, {{"accounts", "shadowed-account-state"}}
    ).has_value() == false);

    std::cout << "protocol state root tests passed\n";
    return 0;
}
