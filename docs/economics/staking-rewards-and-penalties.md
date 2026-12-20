# Staking, Rewards and Penalties

## Staking

[StakingRegistry](../../src/node/StakingRegistry.cpp) tracks owner
positions and validator stake in the node layer. The
[transaction domain executor](../../src/node/ProtocolTransactionDomainExecutor.cpp)
handles deposits, top-ups, unlocks, withdrawals, registration and
validator lifecycle operations.

Runtime kind 322 replaces the action and explanation strings of kind 290
with a single `u8` tag in each lifecycle record. Values 1 through 9 denote
deposit, top-up, unlock, withdrawal, validator exit unbonding, activation,
slash, slash with tombstoning and key rotation. The record then contains
the optional transaction ID, owner and validator accounts and, for rotation
only, the predecessor account. Five [nonnegative amounts](monetary-policy.md#monetary-values-and-historical-data)
record the size of the action, active stake, pending activation, pending
unbonding and cumulative slash. The action tag determines the direction.
Three unsigned 64-bit heights record the block, activation and withdrawal.

The historical reader checks the exact legacy action and explanation
grammar, including the old validator address for rotations. Profile
conversion preserves balances, heights, rotation links and event order,
then recomputes lifecycle IDs as
`H("STAKE-LIFECYCLE", u64(index) || event)`. The index starts at zero.
The event is the profile-specific byte sequence, excluding the enclosing
length and the derived ID. Restoration always derives the ID again.
[Migration tests](../../tests/node/StakingRegistryTests.cpp) compare all nine
actions with direct execution and reject cross-profile input.

## Weight projection

The development runtime projects linear eligible stake weight onto a
frozen [validator set](../protocol/consensus.md#validator-weights).
Voting and finality use the set for the corresponding height. The
development bootstrap registry can assign weight without proving a
matching set of unique locked lots. The one-to-one backing rule in
[ADR 0001](../spec/adr-0001-validator-weight.md) remains open.

## Accountability windows

[AccountabilityWindow](../../include/node/AccountabilityWindow.hpp)
allows evidence at a later height up to 21 validator epochs after the
offense. Withdrawal has a 28-epoch height hold and a 28-day timestamp
hold with a 300-second future-block margin. Both must mature. The
withdrawal logic also checks retained historical liability. A rotation
maps the predecessor to its successor for stake penalties. See
[ADR 0004](../spec/adr-0004-accountability-windows.md). These development
checks use block heights and timestamps. V1 requires BFT time and
guarantees that remain open in [roadmap 4.8–4.9](../roadmap.md).

## Rewards

[EpochRewardSettlementService](../../src/node/EpochRewardSettlementService.cpp)
settles the preceding epoch at heights `1 + k × 43,200` for positive
integers `k`. The first settlement is at 43,201. It uses finalized blocks,
historical sets and finalization records. Candidate and finalized reward
records are compared against reconstructed participation. Settlement
applies liquid rewards to validator accounts under the development
[monetary policy](monetary-policy.md).

## Validator score

[EpochParticipation](../../src/node/EpochParticipation.cpp) resolves
the proposer for the finalized round and the signers of the finality QC.
It builds proposal and vote work records and uses prior scores, accepted
votes and eligible round opportunities. A missing signer in one QC alone
cannot establish misconduct. The V1 liveness-window reference model does
not govern development settlement.

## Penalties and slashing

[CanonicalSlashingTransition](../../src/node/CanonicalSlashingTransition.cpp)
decodes double-vote and double-proposal records, checks historical
evidence and rejects previously applied evidence IDs. It computes the
requested slash by rounding up the applicable network fraction of stake
at the offense height. It bounds the cumulative stake deduction by
bonded stake. Its policy uses a 64-epoch jail duration for a double-vote
slash and permanent tombstoning for proposer equivocation. A malformed
proposal alone is insufficient for either evidence type.

## Open work

The development double-vote predicate can misclassify honest votes from
different steps. Previously recorded decisions can also restore a jail
after release. The stake deduction and the supply audit do not yet
reconcile. These are known limits on enforcement, alongside evidence
backlog and delayed detection. See roadmap 4.9, 4.14, 6.3 and 6.10.
