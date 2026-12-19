#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"
#include "consensus/V1Execution.hpp"
#include "consensus/V1WeightedProposerSchedule.hpp"
#include "crypto/Hex.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Json = nlohmann::json;
using Execution = nodo::consensus::V1Execution;
using Schedule = nodo::consensus::V1WeightedProposerSchedule;
using Codec = Execution::Codec;
using Digest = Execution::Digest;
using Bytes = Execution::Bytes;
using Binary = nodo::serialization::V1EncodingPrimitives;
using nodo::test::require;

Bytes bytes(const Json &encoded) {
  return nodo::crypto::hexDecode(encoded.get_ref<const std::string &>());
}

Digest digest(const Json &encoded) {
  const auto raw = bytes(encoded);
  Digest result{};
  require(raw.size() == result.size(), "invalid digest in vector");
  std::copy(raw.begin(), raw.end(), result.begin());
  return result;
}

std::vector<Codec::StateLeaf> leaves(const Json &encoded) {
  std::vector<Codec::StateLeaf> result;
  for (const auto &row : encoded) {
    result.push_back(Codec::decodeStateLeaf(bytes(row)));
  }
  return result;
}

Execution::History history(const Json &table) {
  Execution::History sets;
  for (const auto &[epoch, rows] : table.items()) {
    auto &set = sets[std::stoull(epoch)];
    for (const auto &[id, v] : rows.items()) {
      set.entries.push_back({digest(id), digest(v.at(0)), digest(v.at(1)),
                             v.at(2).get<std::uint64_t>(), 2});
    }
    (void)Codec::encodeValidatorSet(set);
  }
  return sets;
}

Digest primary(const Execution::State &state, std::uint64_t length,
               std::uint64_t height) {
  std::vector<Schedule::Validator> members;
  std::vector<Schedule::Priority> priorities;
  for (const auto &entry : state.active.entries) {
    members.push_back({entry.validatorId, entry.weight});
  }
  for (const auto &entry : state.schedule.entries) {
    priorities.push_back(entry.priority);
  }
  const auto schedule = Schedule::restore(length, height - 1, state.schedule.setRoot,
                                          members, priorities);
  require(schedule.has_value(), "invalid initial proposer schedule");
  return schedule->proposer(height, 0).value();
}

void checkResult(const Execution::Result &result, const Codec::BlockBody &body,
                 const Json &expected, std::uint64_t nextEpoch,
                 const Codec::Header &header) {
  require(result.units == expected.at("units"), "resource usage mismatch");
  const auto after = result.state.leaves();
  require(after == leaves(expected.at("leaves")), "post-state leaves mismatch");
  require(Execution::root(after) == digest(expected.at("root")), "post-root mismatch");
  require(result.state.root() == Execution::root(after),
          "incremental state root differs from full reconstruction");
  require(Codec::hashValidatorSet(result.state.active) ==
              digest(expected.at("next_set_root")) &&
              Codec::hashParameterSet(result.state.parametersAt(nextEpoch)) ==
                  digest(expected.at("next_parameter_root")),
          "next set or parameter commitment mismatch");
  require(Codec::encodeBlockBody(body) == bytes(expected.at("body")) &&
              Codec::hashBlockBody(body) == digest(expected.at("body_root")) &&
              result.records == body.systemRecords,
          "body or system record mismatch");
  const auto next = result.state.upgrades.find(header.height + 1);
  const bool pending = next != result.state.upgrades.end() && next->second.status == 1;
  require((pending ? next->second.toVersion : header.protocolVersion) ==
              expected.at("next_version") &&
              (pending ? next->second.nextRulesHash : header.ruleSetHash) ==
                  digest(expected.at("next_rules")),
          "next rule commitment mismatch");
  std::vector<Bytes> transactions, proofs;
  for (const auto &tx : body.transactions) {
    transactions.push_back(Codec::encodeTransaction(tx));
  }
  for (const auto &proof : body.evidence) {
    proofs.push_back(Codec::encodeEvidence(proof));
  }
  require(Binary::merkleRoot("tx", transactions) == digest(expected.at("tx_root")) &&
              Binary::merkleRoot("evidence", proofs) == digest(expected.at("evidence_root")),
          "transaction or evidence root mismatch");
  const auto &receipts = expected.at("receipts");
  require(result.receipts.size() == receipts.size(), "receipt count mismatch");
  std::vector<Bytes> encoded;
  for (std::size_t i = 0; i < result.receipts.size(); ++i) {
    encoded.push_back(Codec::encodeReceipt(result.receipts[i]));
    require(encoded.back() == bytes(receipts.at(i)), "receipt bytes mismatch");
  }
  require(Binary::merkleRoot("receipt", encoded) == digest(expected.at("receipt_root")),
          "receipt root mismatch");
}

void checkOverlay(const Execution::State &parent, const Execution::State &child) {
  const auto original = parent.root();
  auto branch = parent;
  require(branch.accounts.sharesWith(parent.accounts) &&
              branch.lots.sharesWith(parent.lots) &&
              branch.stakes.sharesWith(parent.stakes) &&
              branch.validators.sharesWith(parent.validators) &&
              branch.proposals.sharesWith(parent.proposals) &&
              branch.votes.sharesWith(parent.votes) &&
              branch.spends.sharesWith(parent.spends) &&
              branch.parameters.sharesWith(parent.parameters) &&
              branch.evidence.sharesWith(parent.evidence) &&
              branch.upgrades.sharesWith(parent.upgrades),
          "state snapshot copied a table");
  require(!child.accounts.sharesWith(parent.accounts) &&
              !child.lots.sharesWith(parent.lots) &&
              child.validators.sharesWith(parent.validators) &&
              child.stakes.sharesWith(parent.stakes) &&
              child.parameters.sharesWith(parent.parameters),
          "transfer detached the wrong tables");

  // Force tree growth and shrinkage across multiple powers of two. Each
  // cached result must match the independent, full ADR 0008 computation.
  std::vector<Digest> inserted;
  for (std::uint8_t i = 1; i <= 97; ++i) {
    Digest id{};
    id.front() = i;
    require(branch.accounts.emplace(id, Codec::AccountStateValue{}),
            "expected unused overlay account ID");
    inserted.push_back(id);
  }
  require(branch.root() != original && branch.root() == Execution::root(branch.leaves()),
          "inserted keys failed to reindex state leaves");
  branch = Execution::State::restore(branch.leaves());
  branch.accounts.update(inserted.front(), [](auto &a) { ++a.available; });
  branch.accounts.update(inserted.back(), [](auto &a) { ++a.available; });
  require(branch.root() == Execution::root(branch.leaves()),
          "noncontiguous value replacements changed the wrong paths");
  for (const auto &id : inserted) {
    require(branch.accounts.erase(id), "missing overlay account");
  }
  require(branch.root() == original && parent.root() == original,
          "removing inserted keys failed to restore the original root");
  ++branch.supply.burned;
  require(branch.root() != original && branch.root() == Execution::root(branch.leaves()),
          "singleton replacement reused the old root");

  // A cache hit in every other domain must not mask malformed new leaves.
  auto malformed = parent;
  malformed.accounts.insert_or_assign(inserted.front(), {1, 0, {}});
  bool rejected = false;
  try {
    (void)malformed.root();
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected && parent.root() == original,
          "invalid leaf accepted or committed to the parent");
}

// These are isolated execution vectors. Their pre-state and signer IDs stand
// for the authenticated parent that a node obtains through chain admission.
void replay(const Json &row, const Json &context, std::set<std::uint8_t> &types) {
  const auto &block = row.at("block");
  const auto &expected = row.at("result");
  const auto error = expected.at("error").get<std::string>();
  const auto genesis = Codec::decodeGenesis(bytes(context.at("genesis_bytes")));
  const auto length = genesis.parameters.epochLengthBlocks;
  Codec::Header header;
  header.height = block.at("height").get<std::uint64_t>();
  header.time = block.at("time").get<std::int64_t>();
  header.baseFeePerUnit = block.at("price").get<std::uint64_t>();
  header.genesisHash = Codec::hashGenesis(genesis);
  header.chainId = genesis.chainId;
  header.ruleSetHash = genesis.ruleSetHash;
  require(header.genesisHash == digest(context.at("genesis")), "wrong genesis hash");
  const auto pre = leaves(context.at("pre_leaves"));
  require(Execution::root(pre) == digest(context.at("pre_root")), "wrong pre-state root");
  Execution::State state;
  try {
    state = Execution::State::restore(pre);
  } catch (const std::invalid_argument &failure) {
    const std::string code = failure.what();
    require(error == "SUPPLY" && (code == "BALANCE" || code == "SUPPLY" ||
                                   code == "BACKING" || code == "STAKE_LOT"),
            "unexpected checkpoint rejection " + code);
    return;
  }
  auto sets = history(context.at("history"));
  sets.try_emplace((header.height - 1) / length, state.active);
  header.proposer = primary(state, length, header.height);
  std::vector<Digest> signers;
  for (const auto &id : block.at("signers")) {
    signers.push_back(digest(id));
  }
  Codec::BlockBody body;
  for (const auto &tx : block.at("transactions")) {
    try {
      body.transactions.push_back(Codec::decodeTransaction(bytes(tx)));
    } catch (const std::invalid_argument &) {
      // Some negative vectors are rejected by the binary codec before they
      // can produce a typed input to the execution overlay.
      const auto &name = row.at("name");
      require(error == "ENCODING" || error == "SIZE" || error == "TYPE" ||
                  name == "foreign_network_before_type" ||
                  name == "duplicate_input_before_height" ||
                  name == "proposal_zero_spend_cap" || name == "proposal_fee_floor_zero",
              "unexpected transaction codec rejection");
      return;
    }
  }
  std::vector<Execution::Offense> offenses;
  for (const auto &e : block.at("evidence")) {
    const auto proof = bytes(e.at("bytes"));
    require(Codec::verifyObjectSignatures(proof, [&](std::uint64_t h) {
              return &sets.at((h - 1) / length);
            }), "invalid historical evidence signature");
    body.evidence.push_back(Codec::decodeEvidence(proof));
    offenses.push_back({digest(e.at("id")), digest(e.at("validator")),
                        e.at("height").get<std::uint64_t>(),
                        e.at("kind").get<std::uint8_t>()});
  }
  if (error.empty()) {
    for (const auto &record : expected.at("records")) {
      body.systemRecords.push_back(Codec::decodeSystemRecord(bytes(record)));
    }
  }
  try {
    const auto result = Execution::run(state, sets, genesis, header, body, signers,
                                        offenses);
    require(error.empty(), "accepted invalid transition");
    checkResult(result, body, expected, header.height / length, header);
    if (row.at("name") == "transfer") {
      checkOverlay(state, result.state);
      auto incomplete = body;
      require(!incomplete.systemRecords.empty(), "missing control system records");
      incomplete.systemRecords.pop_back();
      bool rejected = false;
      try {
        (void)Execution::run(state, sets, genesis, header, incomplete, signers, offenses);
      } catch (const std::invalid_argument &failure) {
        rejected = std::string(failure.what()) == "SYSTEM_RECORDS";
      }
      require(rejected && state.root() == Execution::root(pre),
              "late rejection modified the checkpoint");
      const auto retry = Execution::run(state, sets, genesis, header, body, signers, offenses);
      require(retry.receipts == result.receipts && retry.state.root() == result.state.root(),
              "retry after rollback changed receipts or state");
    }
    for (const auto &tx : body.transactions) {
      types.insert(tx.type);
    }
  } catch (const std::invalid_argument &failure) {
    // A generic missing-record or commitment rejection cannot satisfy a
    // negative case. The semantic check must fail before record comparison.
    require(!error.empty() && error == failure.what(),
            "expected " + (error.empty() ? "acceptance" : error) +
                ", got " + failure.what());
  }
  require(state.leaves() == pre, "execution mutated the authenticated pre-state");

  if (row.at("name") == "abstain_counts_for_quorum" ||
      row.at("name") == "proposal_expiry") {
    // The original vector above is the valid control. Check each defect
    // separately and together, both at the close and after settlement.
    require(!state.votes.empty(), "expected stored votes");
    const auto opening = state.proposals.at(state.votes.begin()->first.first).openEpoch;
    const auto reject = [&](const Execution::State &input, const Execution::History &history) {
      try {
        (void)Execution::run(input, history, genesis, header, body, signers, offenses);
      } catch (const std::invalid_argument &failure) {
        require(std::string(failure.what()) == "SUPPLY", "unexpected vote rejection");
        return;
      }
      throw std::runtime_error("accepted stored vote without a matching opening weight");
    };
    auto wrongWeight = state;
    wrongWeight.votes.update(state.votes.begin()->first,
                             [](auto &vote) { ++vote.snapshotWeight; });
    reject(wrongWeight, sets);
    require(sets.erase(opening) == 1, "missing opening electorate in control");
    reject(state, sets);
    reject(wrongWeight, sets);
  }
}

} // namespace

int main() {
  try {
    const auto vectors = Json::parse(nodo::test::readSpecFile("v1-transition-vectors.json"));
    std::set<std::uint8_t> types;
    std::size_t accepted = 0;
    std::size_t rejected = 0;
    for (const auto &row : vectors.at("cases")) {
      const auto name = row.at("name").get<std::string>();
      // Evidence age requires a trusted historical parent timestamp. It is
      // an admission check outside the execution overlay.
      if (name == "stale_evidence") {
        continue;
      }
      try {
        replay(row, vectors.at("contexts").at(row.at("context").get<std::string>()),
               types);
      } catch (const std::exception &e) {
        throw std::runtime_error(name + ": " + e.what());
      }
      if (row.at("result").at("error") == "") {
        ++accepted;
      } else {
        ++rejected;
      }
    }
    require(accepted == 58 && rejected == 55 && types.size() == 13,
            "missing V1 transition vector coverage");
    // R03: 128 stalled zero-release exits must not head-of-line block an
    // independent eligible position, while still capping actual releases at 128.
    {
      const auto &firstRow = vectors.at("cases").at(0);
      const auto &baseCtx = vectors.at("contexts").at(firstRow.at("context").get<std::string>());
      const auto baseGenesis = Codec::decodeGenesis(bytes(baseCtx.at("genesis_bytes")));

      auto runStalledScenario = [&](std::size_t stalledExits,
                                    std::size_t independentCount) {
        Codec::Genesis genesis = baseGenesis;
        genesis.parameters.maxWeightChurnBps = 1; // floor(128000 / 10000) = 12 < 1000
        genesis.parameters.minValidatorStake = 1000;
        genesis.validators.entries.clear();
        genesis.initialAccounts.clear();
        genesis.initialLots.clear();
        genesis.initialStakes.clear();
        genesis.issuanceRanges.clear();

        const auto ownerSeed = baseGenesis.initialAccounts.front();
        const auto ownerId = Codec::deriveAccountId(ownerSeed);
        genesis.initialAccounts.push_back(ownerSeed);

        Execution::State state;
        state.accounts.insert_or_assign(ownerId, {0, 0, ownerSeed});
        state.parameters.insert_or_assign(0, genesis.parameters);
        std::uint64_t totalSupply = 0;

        for (std::size_t i = 1; i <= 128; ++i) {
          Codec::Digest keySeed{};
          keySeed[0] = 0x52;
          keySeed[1] = 0x03;
          keySeed[31] = static_cast<unsigned char>(i);
          const auto consensusKey = Codec::deriveEd25519PublicKey(keySeed);
          const auto vid = Codec::deriveValidatorId(consensusKey);
          Codec::Digest pid{};
          pid[31] = static_cast<unsigned char>(i);
          const std::array<unsigned char, 1> valTag{
              static_cast<unsigned char>(i)};
          Codec::Digest lid = Binary::hash("R03-VAL-LOT", valTag);
          genesis.validators.entries.push_back({vid, ownerId, consensusKey, 1000, 2});
          genesis.initialLots.push_back({lid, lid, ownerId, 1000, 2});
          genesis.initialStakes.push_back({pid, ownerId, vid, {lid}});
          state.lots.insert_or_assign(lid, {lid, ownerId, 1000, 0, 2, 0});
          state.stakes.insert_or_assign(pid, {ownerId, vid, {lid}, {}, 0, 0, 0});
          const bool exiting = i <= stalledExits;
          state.validators.insert_or_assign(
              vid, {ownerId, consensusKey, static_cast<std::uint8_t>(exiting ? 3 : 2),
                    0, exiting ? 2ULL : 0ULL, 0, pid, {}, 0});
          totalSupply += 1000;
        }
        std::sort(genesis.validators.entries.begin(), genesis.validators.entries.end(),
                  [](const auto &a, const auto &b) { return a.validatorId < b.validatorId; });

        const std::uint64_t cashAmount = independentCount * 1500ULL;
        const std::array<unsigned char, 1> zeroTag{0};
        const auto cashLot = Binary::hash("R03-CASH", zeroTag);
        genesis.initialLots.push_back({cashLot, cashLot, ownerId, cashAmount, 1});
        std::sort(genesis.initialLots.begin(), genesis.initialLots.end(),
                  [](const auto &a, const auto &b) { return a.lotId < b.lotId; });
        std::sort(genesis.initialStakes.begin(), genesis.initialStakes.end(),
                  [](const auto &a, const auto &b) { return a.positionId < b.positionId; });
        (void)Codec::encodeGenesis(genesis);
        const auto genesisHash = Codec::hashGenesis(genesis);

        // Spend cashLot into independent unbound due positions after the 128 exits.
        state.lots.insert_or_assign(cashLot, {cashLot, ownerId, cashAmount, 0, 5, 0});
        Codec::Digest unboundVid{};
        unboundVid.fill(0xff);
        std::vector<Codec::Digest> indIds;
        for (std::size_t j = 0; j < independentCount; ++j) {
          Codec::Digest pid{};
          pid[30] = static_cast<unsigned char>((1000 + j) >> 8);
          pid[31] = static_cast<unsigned char>((1000 + j) & 0xff);
          const std::array<unsigned char, 2> indTag{
              static_cast<unsigned char>(j >> 8),
              static_cast<unsigned char>(j & 0xff)};
          const auto lid = Binary::hash("R03-IND-LOT", indTag);
          state.lots.insert_or_assign(lid, {lid, ownerId, 1500, 1, 2, 0});
          state.stakes.insert_or_assign(pid, {ownerId, unboundVid, {lid}, {}, 0, 1500, 2});
          indIds.push_back(pid);
          totalSupply += 1500;
        }
        if (indIds.size() > 128) {
          // Select the largest position ID first but emit its receipt last.
          state.stakes.update(indIds.back(), [](auto &stake) { stake.validatorId.back() = 0xfe; });
        }

        state.supply = {totalSupply, 0, 0, 0};
        state.active = genesis.validators;
        const auto setRoot = Codec::hashValidatorSet(state.active);
        const auto L = genesis.parameters.epochLengthBlocks;
        const auto T = genesis.parameters.targetBlockSeconds;
        const std::uint64_t h = 2 * L;
        state.schedule = {setRoot, h - 1, 128000, {}};
        state.live = {setRoot, h - 1, 1, L - 2, 128000, {}};
        std::vector<Codec::Digest> signers;
        for (const auto &m : state.active.entries) {
          state.schedule.entries.push_back({m.validatorId, 0});
          state.live.entries.push_back({m.validatorId, m.weight, L - 2});
          signers.push_back(m.validatorId);
        }

        Codec::Header header;
        header.chainId = genesis.chainId;
        header.genesisHash = genesisHash;
        header.height = h;
        header.protocolVersion = 1;
        header.ruleSetHash = genesis.ruleSetHash;
        header.nextProtocolVersion = 1;
        header.nextRuleSetHash = genesis.ruleSetHash;
        header.time = genesis.genesisTime + static_cast<std::int64_t>(h * T);
        header.proposer = state.active.entries.front().validatorId;
        header.validatorSetRoot = setRoot;
        header.nextValidatorSetRoot = setRoot;
        header.parameterRoot = Codec::hashParameterSet(genesis.parameters);
        header.baseFeePerUnit = genesis.parameters.feePerUnit;

        Execution::History sets;
        sets[0] = state.active;
        sets[1] = state.active;
        const Codec::BlockBody emptyBody{};
        const auto built = Execution::build(state, sets, genesis, header, emptyBody, signers, {});
        Codec::BlockBody fullBody = emptyBody;
        fullBody.systemRecords = built.records;
        const auto res = Execution::run(state, sets, genesis, header, fullBody, signers, {});
        require(res.records == built.records, "R03: run and build records must match");
        std::vector<Codec::Digest> matured;
        for (const auto &rec : res.records) {
          if (rec.tag == 2) {
            matured.push_back(rec.affectedId);
          }
        }
        return std::pair{matured, indIds};
      };

      for (std::size_t stalled : {std::size_t{127}, std::size_t{128}}) {
        const auto [matured, indIds] = runStalledScenario(stalled, 1);
        require(matured == indIds,
                "R03: independent eligible position must release despite stalled exits");
      }
      {
        const auto [matured, indIds] = runStalledScenario(128, 130);
        require(matured.size() == 128 &&
                    std::equal(matured.begin(), matured.end() - 1, indIds.begin()) &&
                    matured.back() == indIds.back(),
                "R03: select 128 releases by validator, emit them by position");
      }
    }
    std::cout << "V1 native execution matched " << accepted << " transitions and "
              << rejected << " rejections.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "V1 native execution failed: " << e.what() << '\n';
    return 1;
  }
}
