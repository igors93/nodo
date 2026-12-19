#include "../common/VectorFile.hpp"
#include "consensus/V1GenesisState.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <algorithm>
#include <iostream>
#include <limits>
#include <stdexcept>

namespace {

using GenesisState = nodo::consensus::V1GenesisState;
using Codec = nodo::serialization::V1CanonicalCodec;
using Binary = nodo::serialization::V1EncodingPrimitives;
using nodo::test::require;

void checkGenesis(const Codec::Genesis &genesis,
                  const nodo::test::VectorRecord &record) {
  require(Codec::hashGenesis(genesis) == record.array<Codec::Digest>("genesis_hash"),
          "pin the transition fixture to the exact binary genesis");
  const auto state = GenesisState::derive(genesis);
  const auto &expected = record.lists.at("leaves");
  require(state.size() == expected.size(), "unexpected genesis leaf count");
  std::vector<nodo::test::Bytes> leaves;
  for (std::size_t i = 0; i < state.size(); ++i) {
    leaves.push_back(Codec::encodeStateLeaf(state[i]));
    require(leaves.back() == nodo::crypto::hexDecode(expected[i]) &&
                Codec::decodeStateLeaf(leaves.back()) == state[i],
            "genesis must reproduce each independently derived pre-state leaf");
  }
  require(Binary::merkleRoot("state", leaves) ==
              record.array<Codec::Digest>("state_root"),
          "genesis must reproduce the authenticated height-one parent root");
}

void checkSplitStake(Codec::Genesis genesis) {
  auto &stake = genesis.initialStakes.front();
  auto &lots = genesis.initialLots;
  const auto it = std::find_if(lots.begin(), lots.end(), [&](const auto &lot) {
    return lot.lotId == stake.lotIds.front();
  });
  require(it != lots.end() && it->amount > 127 && stake.lotIds.size() == 1,
          "missing genesis split fixture");
  auto part = *it;
  it->amount -= 127;
  part.amount = 1;
  part.lotId = {};
  for (unsigned i = 1; i <= 127; ++i) {
    part.lotId.back() = static_cast<unsigned char>(i);
    stake.lotIds.push_back(part.lotId);
    lots.push_back(part);
  }
  std::sort(stake.lotIds.begin(), stake.lotIds.end());
  std::sort(lots.begin(), lots.end(),
            [](const auto &a, const auto &b) { return a.lotId < b.lotId; });
  (void)GenesisState::derive(genesis);
  // Keep the supply constant but move one unit from treasury to a staked lot.
  ++lots.front().amount;
  auto treasury = std::find_if(lots.begin(), lots.end(),
                               [](const auto &lot) { return lot.status == 4; });
  require(treasury != lots.end(), "fixture must include a treasury");
  --treasury->amount;
  (void)Codec::encodeGenesis(genesis);
  try {
    (void)GenesisState::derive(genesis);
  } catch (const std::invalid_argument &) {
    return;
  }
  throw std::runtime_error("balanced supply hid a mismatched stake weight");
}

void checkSupplyCap(Codec::Genesis genesis) {
  const auto reject = [&] {
    try {
      (void)GenesisState::derive(genesis);
    } catch (const std::invalid_argument &) {
      return;
    }
    throw std::runtime_error("invalid lifetime supply accepted");
  };
  std::uint64_t allocation = 0;
  for (const auto &lot : genesis.initialLots) {
    allocation += lot.amount;
  }
  const auto ceiling = 9620 * genesis.parameters.minValidatorStake;
  genesis.issuanceRanges = {{1, 1, ceiling - allocation - 1}};
  (void)GenesisState::derive(genesis);
  ++genesis.issuanceRanges.front().unitsPerEpoch;
  reject();
  genesis.issuanceRanges = {{1, 2, std::numeric_limits<std::uint64_t>::max()}};
  reject();
  genesis.issuanceRanges.clear();
  genesis.initialLots.front().amount = std::numeric_limits<std::uint64_t>::max();
  reject();
}

void checkRejections(const Codec::Genesis &genesis) {
  const auto reject = [&](auto mutate, const char *message) {
    auto candidate = genesis;
    mutate(candidate);
    // All of these are structurally valid kind-1 objects.
    const auto binary = Codec::encodeGenesis(candidate);
    const auto parsed = Codec::decodeGenesis(binary);
    try {
      (void)GenesisState::derive(parsed);
    } catch (const std::invalid_argument &) {
      return;
    }
    throw std::runtime_error(message);
  };
  const auto lot = [](auto &g, auto status) -> Codec::GenesisLot & {
    const auto it = std::find_if(g.initialLots.begin(), g.initialLots.end(),
                                 [=](const auto &l) { return l.status == status; });
    require(it != g.initialLots.end(), "missing genesis fixture lot");
    return *it;
  };
  reject([&](auto &g) { lot(g, 1).owner = {}; }, "unowned available lot");
  reject([&](auto &g) { lot(g, 4).owner = lot(g, 1).owner; },
         "privately controlled treasury lot");
  reject([&](auto &g) { lot(g, 1).owner = lot(g, 4).owner; },
         "ordinary lot assigned to the treasury");
  reject([&](auto &g) { lot(g, 1).status = 2; }, "orphaned stake lot");
  reject([&](auto &g) { lot(g, 2).status = 1; }, "available lot backs stake");
  reject([](auto &g) { g.initialStakes.pop_back(); }, "missing position");
  reject([](auto &g) { g.initialStakes[0].lotIds = g.initialStakes[1].lotIds; },
         "duplicate backing");
  reject([](auto &g) { g.initialStakes[0].owner = g.initialStakes[1].owner; },
         "foreign stake owner");
  reject([](auto &g) { g.initialStakes[0].validatorId = g.initialStakes[1].validatorId; },
         "multiple positions backing one validator");
  reject([](auto &g) { g.initialStakes[0].validatorId = {}; }, "unknown validator");
  reject([](auto &g) { ++g.validators.entries[0].weight; }, "unfunded weight");
  reject([](auto &g) { g.parameters.minValidatorStake = 10'000; },
         "stake below genesis minimum");
  reject([](auto &g) { g.validators.entries[0].owner = {}; }, "wrong registry owner");
  reject([](auto &g) {
    g.initialAccounts.push_back({});
    std::sort(g.initialAccounts.begin(), g.initialAccounts.end(),
              [](const auto &a, const auto &b) {
                return Codec::deriveAccountId(a) < Codec::deriveAccountId(b);
              });
  }, "unbound initial account");
  reject([](auto &g) {
    auto &v = g.validators.entries.front();
    const auto prior = v.validatorId;
    v.consensusKey = {1};
    v.validatorId = Codec::deriveValidatorId(v.consensusKey);
    for (auto &stake : g.initialStakes) {
      if (stake.validatorId == prior) {
        stake.validatorId = v.validatorId;
      }
    }
    std::sort(g.validators.entries.begin(), g.validators.entries.end(),
              [](const auto &a, const auto &b) { return a.validatorId < b.validatorId; });
  }, "identity consensus key");
}

void checkKeys() {
  auto key = Codec::deriveEd25519PublicKey({});
  require(GenesisState::validKey(key), "valid Ed25519 key");
  key.back() ^= 0x80;
  require(GenesisState::validKey(key), "both signs of a prime-order point");
  require(!GenesisState::validKey({}) && !GenesisState::validKey({1}) &&
              !GenesisState::validKey({2}) && !GenesisState::validKey({3}),
          "reject low order, identity, non-point and mixed-order keys");
  key.fill(0xff);
  key.back() = 0x7f;
  key.front() = 0xec;
  require(!GenesisState::validKey(key), "reject y=p-1 of order two");
  ++key.front();
  require(!GenesisState::validKey(key), "reject noncanonical y=p");
}

} // namespace

int main() {
  try {
    const nodo::test::VectorFile vectors(nodo::test::readSpecFile("v1-node-vectors.json"));
    const auto &record = vectors.section("genesis", 1).front();
    const auto genesis = Codec::decodeGenesis(record.bytes("genesis_hex"));
    checkGenesis(genesis, record);
    checkRejections(genesis);
    checkSplitStake(genesis);
    checkSupplyCap(genesis);
    checkKeys();
    std::cout << "V1 genesis state tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 genesis state tests failed: " << error.what() << '\n';
    return 1;
  }
}
