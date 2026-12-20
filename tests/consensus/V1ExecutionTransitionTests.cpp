#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"
#include "consensus/V1Execution.hpp"
#include "consensus/V1WeightedProposerSchedule.hpp"
#include "crypto/Hex.hpp"
#include "economics/V1ResourceFee.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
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
  // Independently check the full ledger against the incremental audit.
  result.state.audit();
  const auto after = result.state.leaves();
  require(after == leaves(expected.at("leaves")), "post-state leaves mismatch");
  require(Execution::root(after) == digest(expected.at("root")), "post-root mismatch");
  require(result.state.root() == Execution::root(after),
          "incremental state root differs from full reconstruction");
  const auto restored = Execution::State::restore(after);
  require(restored.root() == result.state.root() && restored.active == result.state.active,
          "snapshot changed voting power or coin-lot commitments");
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

using Clock = std::chrono::steady_clock;
auto elapsedMicros(Clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
}

void checkIssuanceIndex(const Execution::State &base, Codec::Genesis genesis,
                        Codec::Header h, const std::vector<Digest> &signers) {
  genesis.issuanceRanges = {{1, 2, 7}, {4, 5, 9}, {9, 9, 25}};
  const auto length = genesis.parameters.epochLengthBlocks;
  h.genesisHash = Codec::hashGenesis(genesis);
  const std::array<std::uint64_t, 11> amounts{0, 7, 7, 0, 9, 9, 0, 0, 0, 25, 0};
  std::uint64_t prior = 0;
  auto history = base.lots;
  Digest id{};
  for (std::uint64_t epoch = 0; epoch < amounts.size(); ++epoch) {
    auto state = base;
    h.height = length * (epoch + 1);
    h.time = genesis.genesisTime + static_cast<std::int64_t>(h.height * genesis.parameters.targetBlockSeconds);
    state.schedule.lastFinalizedHeight = state.live.lastFinalizedHeight = h.height - 1;
    state.live.epoch = epoch;
    state.supply.minted = prior;
    state.lots = history;
    state = Execution::State::restore(state.leaves());
    h.proposer = primary(state, length, h.height);
    const Execution::History sets{{epoch, state.active}};
    const auto built = Execution::build(state, sets, genesis, h, {}, signers, {});
    require(built.state.supply.minted == prior + amounts[epoch] &&
                std::count_if(built.records.begin(), built.records.end(),
                              [](const auto &r) { return r.tag == 6; }) ==
                    (amounts[epoch] ? 1 : 0), "sparse issuance index crossed a range boundary");
    if (prior) {
      // A balanced forgery must still fail the independent issuance prefix.
      auto inflated = state;
      ++inflated.supply.minted;
      inflated.lots.update(id, [](auto &lot) { ++lot.amount; });
      inflated.audit();
      bool rejected = false;
      try {
        (void)Execution::build(inflated, sets, genesis, h, {}, signers, {});
      } catch (const std::invalid_argument &e) {
        rejected = std::string(e.what()) == "SUPPLY";
      }
      require(rejected, "forged historical issuance accepted");
      auto renamed = state;
      const auto fake = Execution::digest("renamed-issuance");
      auto old = renamed.lots.at(id);
      old.originId = fake;
      require(renamed.lots.erase(id) && renamed.lots.emplace(fake, old), "issuance fixture");
      renamed = Execution::State::restore(renamed.leaves());
      rejected = false;
      try {
        (void)Execution::previewTransactions(renamed, sets, genesis, h, {});
      } catch (const std::invalid_argument &e) {
        rejected = std::string(e.what()) == "SUPPLY";
      }
      require(rejected, "balanced issuance under an unrelated origin accepted");
    }
    if (amounts[epoch]) {
      auto seed = Execution::bytes(h.genesisHash);
      const auto epochBytes = Execution::u64(epoch);
      seed.insert(seed.end(), epochBytes.begin(), epochBytes.end());
      id = Execution::digest("ISSUANCE", seed);
      const auto &issued = built.state.lots.at(id);
      require(issued.status == 4 && issued.amount == amounts[epoch] &&
                  issued.createdHeight == h.height, "issuance lot mismatch");
    }
    history = built.state.lots;
    prior += amounts[epoch];
  }
}

void checkFragmentedTreasury(Execution::State checkpoint, const Execution::History &sets,
                             Codec::Genesis genesis, Codec::Header header,
                             Codec::BlockBody body, const std::vector<Digest> &signers,
                             std::uint64_t controlUnits) {
  body.systemRecords.clear();
  const auto reserve = Execution::digest("TREASURY");
  const auto original = checkpoint.lots;
  std::uint64_t cash = 0;
  for (const auto &[id, lot] : original) {
    if (lot.status != 4) continue;
    cash += lot.amount;
    checkpoint.lots.erase(id);
  }
  std::erase_if(genesis.initialLots, [](const auto &lot) { return lot.status == 4; });
  require(cash == 700, "unexpected treasury fixture");
  // Place every unrelated tombstone before the first live coin. The
  // required shortest prefix spans 500 individual coins, never a fixed
  // number of user inputs. The second action consumes the remaining 200.
  const auto key = [](std::uint32_t i) {
    Digest id{};
    id[29] = static_cast<unsigned char>(i >> 16);
    id[30] = static_cast<unsigned char>(i >> 8);
    id[31] = static_cast<unsigned char>(i);
    return id;
  };
  constexpr std::uint32_t dead = 4096;
  for (std::uint32_t i = 1; i <= dead + cash; ++i) {
    const auto id = key(i);
    if (i <= dead) {
      require(checkpoint.lots.emplace(id, Codec::CoinLotStateValue{
                  id, checkpoint.accounts.begin()->first, 1, 1, 5, 0}), "tombstone fixture collision");
    } else {
      genesis.initialLots.push_back({id, id, reserve, 1, 4});
      require(checkpoint.lots.emplace(id, Codec::CoinLotStateValue{
                  id, reserve, 1, 0, 4, 0}), "treasury fixture collision");
    }
  }
  // Bind the fragmented allocation to its own genesis and re-sign the
  // execution requests using the public fixture key from v1_transition_cases.
  std::ranges::sort(genesis.initialLots, {}, &Codec::GenesisLot::lotId);
  header.genesisHash = Codec::hashGenesis(genesis);
  Codec::PrivateKeyBytes seed{};
  seed.fill(1);
  for (auto &tx : body.transactions) {
    tx.genesisHash = header.genesisHash;
    tx.signature = Codec::signDomainPreimage(
        "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), seed);
  }
  const auto parent = Execution::State::restore(checkpoint.leaves());
  const auto root = parent.root();
  const auto preview = Execution::previewTransactions(
      parent, sets, genesis, header, body.transactions);
  const auto start = Clock::now();
  const auto built = Execution::build(parent, sets, genesis, header, body, signers, {});
  const auto micros = elapsedMicros(start);
  const unsigned consumed = body.transactions.size() == 1 ? 500 : 700;
  for (unsigned i = 1; i <= cash; ++i) {
    require(built.state.lots.at(key(dead + i)).status == (i <= consumed ? 5 : 4),
            "treasury selected a noncanonical prefix");
  }
  require(preview.size() == body.transactions.size() &&
              std::equal(preview.begin(), preview.end(), built.receipts.begin()) &&
              built.units == controlUnits, "fragmentation altered user fees or metering");
  body.systemRecords = built.records;
  const auto replay = Execution::run(parent, sets, genesis, header, body, signers, {});
  replay.state.audit();
  require(replay.state.root() == Execution::root(built.state.leaves()) &&
              replay.receipts == built.receipts && replay.records == built.records &&
              parent.root() == root, "treasury index diverged after replay");
  body.systemRecords.pop_back();
  bool rejected = false;
  try {
    (void)Execution::run(parent, sets, genesis, header, body, signers, {});
  } catch (const std::invalid_argument &e) {
    rejected = std::string(e.what()) == "SYSTEM_RECORDS";
  }
  require(rejected && parent.root() == root &&
              parent.lots.at(key(dead + 1)).status == 4,
          "failed system step consumed a treasury input");
  std::cout << "V1 fragmented treasury (" << dead << " tombstones, " << consumed
            << " live inputs) build " << micros << " us, " << built.units << " units.\n";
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

void rejectSnapshot(const Execution::State &state, const char *message) {
  // Encode a new, internally consistent set of leaves. The economic checks
  // must reject it even when there is no stale root or bad encoding.
  const auto encoded = state.leaves();
  try {
    (void)Execution::State::restore(encoded);
  } catch (const std::invalid_argument &) {
    return;
  }
  throw std::runtime_error(message);
}

void checkDisbursement(const Execution::State &state) {
  const auto &[id, spend] = *state.spends.begin();
  auto seed = Execution::bytes(id);
  seed.resize(36);
  const auto payment = Execution::digest("TREASURY-LOT", seed);
  seed.back() = 1;
  const auto change = Execution::digest("TREASURY-LOT", seed);
  const auto &deposit = state.proposals.at(id).depositLotId;
  const auto &refund = state.lots.at(deposit);
  require(state.lots.at(payment).status == 1 && state.lots.at(change).status == 4 &&
              refund.status == 1, "expected a paid proposal with reserve change and a refund");

  auto forged = state;
  forged.lots.update(payment, [](auto &lot) { lot.originId = Execution::digest("other"); });
  rejectSnapshot(forged, "payment without its authorized origin");

  // Keep both account balances and total supply consistent. Only the
  // independent execution record authorizes the recipient and amount.
  const auto foreign = std::ranges::find_if(state.accounts, [&](const auto &row) {
    return row.first != spend.recipient;
  })->first;
  auto redirected = state;
  redirected.lots.update(payment, [&](auto &lot) { lot.owner = foreign; });
  redirected.accounts.update(foreign, [&](auto &a) { a.available += spend.amount; });
  redirected.accounts.update(spend.recipient, [&](auto &a) { a.available -= spend.amount; });
  rejectSnapshot(redirected, "treasury payment redirected to an unrelated account");

  auto unlinked = state;
  unlinked.lots.update(change, [](auto &lot) { lot.originId = Execution::digest("other"); });
  rejectSnapshot(unlinked, "treasury change not traceable to its payment");

  auto drained = state;
  drained.lots.update(change, [&](auto &lot) {
    lot.owner = spend.recipient;
    lot.status = 1;
  });
  drained.accounts.update(spend.recipient, [&](auto &a) {
    a.available += state.lots.at(change).amount;
  });
  rejectSnapshot(drained, "reserve change credited as a second disbursement");

  auto confiscated = state;
  confiscated.lots.update(deposit, [](auto &lot) { lot.status = 6; });
  confiscated.accounts.update(refund.owner, [&](auto &a) { a.available -= refund.amount; });
  confiscated.supply.burned += refund.amount;
  rejectSnapshot(confiscated, "approved deposit burned despite a balanced supply");
}

void checkRegisteredStake(const Execution::State &state) {
  const auto pending = std::ranges::find_if(state.validators, [](const auto &row) {
    return row.second.status == 1;
  });
  require(pending != state.validators.end(), "registration did not stage a validator");
  const auto &validator = pending->second;
  const auto &position = state.stakes.at(validator.positionId);
  const auto &lot = position.lockedLots.front();
  auto duplicate = state;
  auto second = position;
  second.validatorId = Execution::digest("second-validator");
  require(duplicate.stakes.emplace(Execution::digest("second-position"), second),
          "position fixture collision");
  rejectSnapshot(duplicate, "one owner's lot backed two different positions");

  auto insufficient = state;
  const auto after = state.parameters.at(0).minValidatorStake - 1;
  const auto moved = state.lots.at(lot).amount - after;
  insufficient.lots.update(lot, [&](auto &value) { value.amount = after; });
  const auto treasury = std::ranges::find_if(state.lots, [](const auto &row) {
    return row.second.status == 4;
  });
  require(treasury != state.lots.end(), "registration fixture needs a treasury");
  insufficient.lots.update(treasury->first, [&](auto &value) { value.amount += moved; });
  rejectSnapshot(insufficient, "balanced transfer hid an underfunded registration");

  auto foreign = state;
  foreign.validators.update(pending->first, [&](auto &v) {
    for (const auto &member : state.active.entries) {
      if (v.owner != member.owner) {
        v.owner = member.owner;
        break;
      }
    }
  });
  rejectSnapshot(foreign, "registration with a foreign position owner");
}

void checkFrozenSlash(const Execution::State &state) {
  const auto &id = state.evidence.begin()->first;
  const auto &proof = state.evidence.at(id);
  require(proof.slash > 1, "test expects a partial slash");
  auto insufficient = state;
  insufficient.evidence.update(id, [](auto &value) { --value.slash; });
  --insufficient.supply.slashedBurned;
  ++insufficient.supply.burned;
  rejectSnapshot(insufficient, "one unit of voting power lacked a corresponding slash");

  auto future = state;
  future.evidence.update(id, [](auto &value) { ++value.inclusionHeight; });
  rejectSnapshot(future, "future evidence justified unfunded weight");

  auto stale = state;
  const auto length = stale.parameters.at(0).epochLengthBlocks;
  stale.schedule.lastFinalizedHeight = stale.live.lastFinalizedHeight = length;
  stale.live.epoch = 1;
  stale.live.observedHeights = 0;
  for (auto &v : stale.live.entries) v.signedHeights = 0;
  rejectSnapshot(stale, "jailed weight survived the next epoch boundary");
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
    if (row.at("name") == "register_new_position") checkRegisteredStake(result.state);
    if (row.at("name") == "double_vote_ceil_partial") {
      checkFrozenSlash(result.state);
      auto redirected = offenses;
      const auto &members = state.active.entries;
      const auto &first = members.front().validatorId;
      redirected.front().validator = first != offenses.front().validator
          ? first : members.back().validatorId;
      bool rejected = false;
      try {
        (void)Execution::build(state, sets, genesis, header, body, signers, redirected);
      } catch (const std::invalid_argument &e) {
        rejected = std::string(e.what()) == "EVIDENCE";
      }
      require(rejected, "a valid signature pair burned another validator's stake");
    }
    if (row.at("name") == "issuance_unlock_and_rotation") {
      auto forged = result.state;
      bool changed = false;
      for (const auto &[id, prior] : state.validators) {
        if (forged.validators.at(id).consensusKey == prior.consensusKey) continue;
        for (const auto &member : forged.active.entries) {
          if (member.validatorId == id) continue;
          forged.validators.update(member.validatorId, [&](auto &other) {
            other.pendingKey = prior.consensusKey;
            other.rotationEpoch = forged.live.epoch + 2;
          });
          changed = true;
          break;
        }
      }
      require(changed, "fixture did not rotate any key");
      rejectSnapshot(forged, "rotated registration key reserved by another validator");
    }
    if (row.at("name") == "epoch_zero_no_mint")
      checkIssuanceIndex(state, genesis, header, signers);
    if (row.at("name") == "treasury_two_inputs_change")
      checkDisbursement(result.state);
    if (row.at("name") == "treasury_two_inputs_change" ||
        row.at("name") == "treasury_spend_prior_change") {
      checkFragmentedTreasury(state, sets, genesis, header, body, signers, result.units);
    }
    if (row.at("name") == "transfer") {
      checkOverlay(state, result.state);
      auto relabeled = state;
      const auto &position = state.stakes.begin()->first;
      const auto &oldLot = state.stakes.at(position).lockedLots.front();
      const auto newLot = Execution::digest("relabeled-genesis-stake");
      require(relabeled.lots.emplace(newLot, state.lots.at(oldLot)) &&
                  relabeled.lots.erase(oldLot), "fixture must replace one lot");
      relabeled.stakes.update(position, [&](auto &stake) { stake.lockedLots = {newLot}; });
      relabeled.audit();
      bool mismatch = false;
      try {
        (void)Execution::previewTransactions(relabeled, sets, genesis, header, body.transactions);
      } catch (const std::invalid_argument &e) {
        mismatch = std::string(e.what()) == "BACKING";
      }
      require(mismatch, "genesis accepted equivalent funds from an unpinned source lot");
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
      const auto rejectPreview = [&](const Execution::State &input, const Codec::Header &h) {
        try {
          (void)Execution::previewTransactions(input, sets, genesis, h, body.transactions);
        } catch (const std::invalid_argument &e) {
          return std::string(e.what());
        }
        return std::string{};
      };
      auto tampered = result.state;
      const auto &spent = body.transactions.front().inputLots.front();
      require(tampered.lots.at(spent).status == 5, "transaction did not leave a tombstone");
      tampered.lots.update(spent, [](auto &lot) { lot.originId = Execution::digest("relabeled"); });
      auto next = header;
      ++next.height;
      const auto restored = Execution::State::restore(tampered.leaves());
      require(rejectPreview(restored, next) == "BACKING",
              "spent genesis inputs lost their authenticated identity after restart");
      auto unbound = result.state;
      unbound.accounts.update(Codec::deriveAccountId(body.transactions.front().senderKey),
                              [](auto &a) { a.key = {}; a.nonce = 0; });
      require(rejectPreview(Execution::State::restore(unbound.leaves()), next) == "BACKING",
              "genesis owner silently lost its bound key at restart");
      auto corrupt = state;
      ++corrupt.supply.burned;
      require(rejectPreview(corrupt, header) == "SUPPLY", "stale monetary index reused");
      auto highPrice = header;
      highPrice.baseFeePerUnit = UINT64_MAX;
      require(rejectPreview(state, highPrice) == "FEE", "overflowing fee accepted");
      const auto &tx = body.transactions.front();
      const auto &params = genesis.parameters;
      using Meter = nodo::economics::V1ResourceFee;
      const auto floorUnits = Codec::encodeTransaction(tx).size() + Meter::kEmptyReceiptBytes +
                              Meter::kSignatureUnits + tx.inputLots.size() * Meter::kInputLotUnits +
                              Meter::typeSurcharge(tx.type).value();
      const auto netFee = tx.fee - params.feeBase;
      highPrice.baseFeePerUnit = netFee / result.receipts.front().units + 1;
      require(floorUnits * highPrice.baseFeePerUnit <= netFee &&
                  rejectPreview(state, highPrice) == "FEE" &&
                  state.root() == Execution::root(pre),
              "fee covering only the zero-effect floor accepted or leaked changes");
      auto excessive = body;
      excessive.transactions.resize(4097, body.transactions.front());
      bool oversized = false;
      try {
        (void)Execution::build(state, sets, genesis, header, excessive, signers, {});
      } catch (const std::invalid_argument &e) {
        oversized = std::string(e.what()) == "SIZE";
      }
      require(oversized && state.root() == Execution::root(pre),
              "direct execution traversed an oversized input or changed state");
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
                                    std::size_t independentCount,
                                    std::size_t deferred = 0) {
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

        const std::uint64_t cashAmount = (independentCount + deferred) * 1500ULL;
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
        for (std::size_t j = 0; j < independentCount + deferred; ++j) {
          Codec::Digest pid{};
          pid[30] = static_cast<unsigned char>((1000 + j) >> 8);
          pid[31] = static_cast<unsigned char>((1000 + j) & 0xff);
          const std::array<unsigned char, 2> indTag{
              static_cast<unsigned char>(j >> 8),
              static_cast<unsigned char>(j & 0xff)};
          const auto lid = Binary::hash("R03-IND-LOT", indTag);
          const bool saturated = deferred && j == 0;
          const auto principal = saturated ? 1245ULL : 1500ULL;
          state.lots.insert_or_assign(lid, {lid, ownerId, principal, 1, 2, 0});
          Codec::StakeStateValue position{
              ownerId, unboundVid, {lid}, {}, 0, principal, 2};
          if (saturated) {
            // Already due, but splitting another lot would risk exceeding
            // the history-preserving position cap.
            for (unsigned k = 1; k <= 255; ++k) {
              Digest prior{};
              prior.back() = static_cast<unsigned char>(k);
              position.unbondingLots.push_back(prior);
              state.lots.insert_or_assign(prior, {prior, ownerId, 1, 1, 3, 1});
            }
          } else if (j < deferred) {
            position.unlockEpoch = 3;
          } else {
            indIds.push_back(pid);
          }
          state.stakes.insert_or_assign(pid, std::move(position));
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
        state = Execution::State::restore(state.leaves());
        const auto start = Clock::now();
        const auto built = Execution::build(state, sets, genesis, header, emptyBody, signers, {});
        const auto micros = elapsedMicros(start);
        Codec::BlockBody fullBody = emptyBody;
        fullBody.systemRecords = built.records;
        const auto res = Execution::run(state, sets, genesis, header, fullBody, signers, {});
        require(res.records == built.records && res.receipts == built.receipts &&
                    res.state.root() == built.state.root(), "maturity execution changed on replay");
        res.state.audit();
        if (independentCount > 128) {
          std::cout << "V1 maturity (128 stalled exits, " << deferred << " deferred requests, "
                    << independentCount << " eligible) build " << micros << " us, "
                    << built.units << " units.\n";
        }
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
      for (std::size_t deferred : {0U, 4096U}) {
        const auto [matured, indIds] = runStalledScenario(128, 130, deferred);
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
