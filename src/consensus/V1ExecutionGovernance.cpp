#include "consensus/V1Execution.hpp"
#include "consensus/V1UpgradeSchedule.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <variant>

namespace nodo::consensus {
namespace {

using Codec = V1Execution::Codec;
using Digest = V1Execution::Digest;

constexpr std::uint8_t available = 1, treasury = 4, consumed = 5, burned = 6,
                       lockedDeposit = 7;
constexpr std::uint8_t open = 1, approved = 2, rejected = 3, executed = 4,
                       expired = 5;
constexpr std::uint8_t parameter = 1, spend = 2, text = 3, upgrade = 4,
                       cancel = 5;
constexpr std::uint8_t pending = 1, canceled = 3;

const Codec::ValidatorEntry *voter(const Codec::ValidatorSet &set,
                                   const Digest &id) {
  const auto it = std::lower_bound(
      set.entries.begin(), set.entries.end(), id,
      [](const auto &v, const auto &key) { return v.validatorId < key; });
  return it != set.entries.end() && it->validatorId == id ? &*it : nullptr;
}

Digest treasuryLot(const Digest &proposal, unsigned char index) {
  auto data = V1Execution::bytes(proposal);
  data.insert(data.end(), {0, 0, 0, index}); // u32 output index
  return V1Execution::digest("TREASURY-LOT", data);
}

} // namespace

void V1Execution::validateStoredVotes() const {
  // Votes remain in the checkpoint after settlement, when no tally will
  // consult their opening electorate again.
  for (const auto &[key, vote] : state.votes) {
    const auto proposal = state.proposals.find(key.first);
    require(proposal != state.proposals.end(), "SUPPLY");
    const auto snapshot = history.find(proposal->second.openEpoch);
    require(snapshot != history.end(), "SUPPLY");
    const auto *member = voter(snapshot->second, key.second);
    require(member && member->weight == vote.snapshotWeight, "SUPPLY");
  }
}

void V1Execution::governance(const Codec::Transaction &tx, const Digest &sender,
                             const Digest &id, const Digest &deposit) {
  if (tx.type == 12) {
    const auto &vote = std::get<Codec::GovernanceVotePayload>(tx.decodedPayload);
    const auto p = state.proposals.find(vote.proposal);
    require(p != state.proposals.end() && p->second.decision == open &&
                p->second.openEpoch <= epoch && epoch < p->second.closeEpoch,
            "VOTE");
    const auto snapshot = history.find(p->second.openEpoch);
    require(snapshot != history.end(), "SUPPLY");
    const auto *member = voter(snapshot->second, vote.validator);
    require(member && member->owner == sender, "VOTE");
    require(state.votes.emplace(VoteKey{vote.proposal, vote.validator},
                                Codec::GovernanceVoteStateValue{
                                    vote.choice, member->weight}),
            "VOTE");
    return;
  }

  const auto lastEpoch =
      std::numeric_limits<std::uint64_t>::max() / params.epochLengthBlocks;
  const auto reserve = digest("TREASURY");
  const bool execute = tx.type == 13;
  // Both creation and execution must be feasible against earlier reservations
  // in this block. Only an execution reserves resources. The schedule and
  // treasury writes occur later in transaction order, with their own receipts.
  const auto validate = [&](const Codec::GovernanceAction &action,
                            const Digest &pid) {
    const auto code = execute ? "DECISION" : "PROPOSAL";
    if (action.kind == parameter) {
      const auto &change = std::get<Codec::ParameterChangeAction>(action.action);
      require(!scheduled.empty() && change.activationEpoch >= add(epoch, 2) &&
                  change.activationEpoch < lastEpoch &&
                  change.activationEpoch > scheduled.rbegin()->first,
              code);
      try {
        const auto next =
            Codec::applyParameterChange(scheduled.rbegin()->second, change);
        if (execute) {
          scheduled.emplace(change.activationEpoch, next);
        }
      } catch (const std::invalid_argument &) {
        require(false, code);
      }
      return;
    }
    if (action.kind == spend) {
      const auto &pay = std::get<Codec::TreasurySpendAction>(action.action);
      require(pay.recipient != reserve && pay.amount != 0, code);
      if (execute) {
        require(!state.spends.contains(pid) && pay.amount <= remaining &&
                    spent <= params.maxTreasurySpendPerEpoch &&
                    pay.amount <= params.maxTreasurySpendPerEpoch - spent,
                "TREASURY");
        spent += pay.amount;
        remaining -= pay.amount;
      }
      return;
    }
    if (action.kind == text) {
      return;
    }
    require(!upgradeAction, code);
    const auto count = std::count_if(
        upgrades.begin(), upgrades.end(),
        [](const auto &entry) { return entry.second.status == pending; });
    if (action.kind == upgrade) {
      const auto &a = std::get<Codec::ProtocolUpgradeAction>(action.action);
      require(count == 0 && !upgrades.contains(a.activationHeight), code);
      auto preview = V1UpgradeSchedule::create(params.epochLengthBlocks,
                                                header.ruleSetHash);
      require(preview.has_value(), code);
      const auto next = preview->schedule(height, a.activationHeight, a.nextVersion,
                                          a.ruleBundleHash, a.vectorsHash,
                                          a.migrationHash);
      require(next.has_value(), code);
      if (execute) {
        upgrades.insert_or_assign(a.activationHeight, {
            header.protocolVersion, next->version, header.ruleSetHash, next->hash,
            a.ruleBundleHash, a.vectorsHash, a.migrationHash, pending});
      }
    } else {
      require(action.kind == cancel, code);
      const auto &a = std::get<Codec::UpgradeCancelAction>(action.action);
      const auto it = upgrades.find(a.activationHeight);
      require(count == 1 && state.upgrades.contains(a.activationHeight) &&
                  it != upgrades.end() && it->second.status == pending &&
                  it->second.nextRulesHash == a.ruleSetHash &&
                  a.activationHeight > height && a.activationHeight - height > 1,
              code);
      if (execute) {
        upgrades.update(a.activationHeight, [](auto &entry) { entry.status = canceled; });
      }
    }
    upgradeAction = execute;
  };

  if (!execute) {
    const auto &p = std::get<Codec::GovernanceProposePayload>(tx.decodedPayload);
    const auto close = add(epoch, 3);
    require(tx.amount >= params.minProposalDeposit && p.expiryEpoch > close &&
                p.expiryEpoch - close > params.treasuryTimelockEpochs &&
                p.expiryEpoch < lastEpoch,
            "PROPOSAL");
    for (auto due : {close, p.expiryEpoch}) {
      const auto reserved = std::count_if(
          state.proposals.begin(), state.proposals.end(), [&](const auto &row) {
            return row.second.closeEpoch == due || row.second.expiryEpoch == due;
          });
      require(reserved < 128, "PROPOSAL");
    }
    validate(p.decodedAction, id);
    const Codec::ProposalStateValue proposal{
        p.kind, Codec::encodeGovernanceAction(p.decodedAction), p.decodedAction,
        deposit, add(epoch, 1), close, p.expiryEpoch, open};
    require(state.proposals.emplace(id, proposal), "DUPLICATE");
    return;
  }

  const auto &pid =
      std::get<Codec::GovernanceExecutePayload>(tx.decodedPayload).proposal;
  const auto it = state.proposals.find(pid);
  require(it != state.proposals.end(), "DECISION");
  const auto &proposal = it->second;
  require(proposal.decision == approved && proposal.kind != text &&
              epoch >= proposal.closeEpoch &&
              epoch - proposal.closeEpoch >= params.treasuryTimelockEpochs &&
              epoch < proposal.expiryEpoch,
          "DECISION");
  validate(proposal.decodedAction, pid);
  queue.push_back(pid);
  state.proposals.update(pid, [](auto &entry) { entry.decision = executed; });
}

void V1Execution::settle() {
  if (offset == 0) {
    // Proposal order is the byte order of the IDs. A vote's owner and weight
    // come from the opening electorate, even after a set change.
    const auto proposals = state.proposals;
    for (const auto &[pid, proposal] : proposals) {
      std::uint8_t decision;
      if (proposal.decision == open && proposal.closeEpoch == epoch) {
        const auto snapshot = history.find(proposal.openEpoch);
        require(snapshot != history.end(), "SUPPLY");
        std::uint64_t total = 0;
        for (const auto &member : snapshot->second.entries) {
          total = add(total, member.weight);
        }
        std::array<Codec::Int128, 4> tally{};
        for (auto it = state.votes.lower_bound({pid, {}});
             it != state.votes.end() && it->first.first == pid; ++it) {
          const auto *entry = voter(snapshot->second, it->first.second);
          const auto &vote = it->second;
          require(entry && entry->weight == vote.snapshotWeight &&
                      vote.choice >= 1 && vote.choice <= 3,
                  "SUPPLY");
          tally[vote.choice] += entry->weight;
        }
        const auto participation = tally[1] + tally[2] + tally[3];
        const bool passed = 3 * participation > 2 * Codec::Int128(total) &&
                            tally[1] > 2 * tally[2];
        auto lot = state.lots.at(proposal.depositLotId);
        require(lot.status == lockedDeposit, "SUPPLY");
        if (passed) {
          decision = approved;
          lot.status = available;
          credit(lot.owner, lot.amount);
        } else {
          decision = rejected;
          lot.status = burned;
          state.supply.burned = add(state.supply.burned, lot.amount);
        }
        state.lots.insert_or_assign(proposal.depositLotId, lot);
      } else if (proposal.decision == approved && proposal.expiryEpoch == epoch) {
        decision = expired;
      } else {
        continue;
      }
      state.proposals.update(pid, [decision](auto &entry) { entry.decision = decision; });
      record(4, pid, 5, bytes(pid));
    }
  }

  for (const auto &pid : queue) {
    const auto &proposal = state.proposals.at(pid);
    const auto &action = proposal.decodedAction.action;
    if (proposal.kind == spend) {
      const auto &pay = std::get<Codec::TreasurySpendAction>(action);
      std::uint64_t selected = 0;
      const auto lots = state.lots;
      for (const auto &[lotId, lot] : lots) {
        if (lot.status == treasury) {
          state.lots.update(lotId, [](auto &entry) { entry.status = consumed; });
          selected = add(selected, lot.amount);
          if (selected >= pay.amount) {
            break;
          }
        }
      }
      require(selected >= pay.amount, "TREASURY");
      output(treasuryLot(pid, 0), pid, pay.recipient, pay.amount, available);
      credit(pay.recipient, pay.amount);
      if (selected > pay.amount) {
        output(treasuryLot(pid, 1), pid, digest("TREASURY"),
               selected - pay.amount, treasury);
      }
      state.spends.insert_or_assign(pid, {pay.recipient, pay.amount, epoch});
      record(5, pid, 7, bytes(pid));
    } else if (proposal.kind == parameter) {
      const auto key = std::get<Codec::ParameterChangeAction>(action).activationEpoch;
      state.parameters.insert_or_assign(key, scheduled.at(key));
      record(7, digest("PARAMETER-ID", u64(key)), 9, u64(key));
    } else {
      const auto key = proposal.kind == upgrade
                           ? std::get<Codec::ProtocolUpgradeAction>(action).activationHeight
                           : std::get<Codec::UpgradeCancelAction>(action).activationHeight;
      state.upgrades.insert_or_assign(key, upgrades.at(key));
      record(8, digest("UPGRADE-ID", u64(key)), 11, u64(key));
    }
  }
}

} // namespace nodo::consensus
