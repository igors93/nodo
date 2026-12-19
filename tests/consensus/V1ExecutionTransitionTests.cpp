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
    std::cout << "V1 native execution matched " << accepted << " transitions and "
              << rejected << " rejections.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "V1 native execution failed: " << e.what() << '\n';
    return 1;
  }
}
