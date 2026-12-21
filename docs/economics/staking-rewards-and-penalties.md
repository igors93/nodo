# Staking, Rewards and Penalties

## Staking

[StakingRegistry](../../src/node/StakingRegistry.cpp) tracks owner
positions and validator stake in the node layer. The
[transaction domain executor](../../src/node/ProtocolTransactionDomainExecutor.cpp)
handles deposits, top-ups, unlocks, withdrawals, registration and
validator lifecycle operations.

The current development network uses [staking kind 323](../spec/adr-0016-runtime-binary-profile.md).
The genesis document commits a separate locked allocation per validator.
Each allocation names the owner, original validator, exact amount and a
unique, independently derived lot ID. The minimum is 1,000,000 raw units.
These allocations are part of the initial supply and never enter the
owner's spendable balance.

Registrations, deposits and top-ups debit liquid funds. Each creates a
lot identified by its signed transaction ID. A partial unlock moves
principal into unbonding. Withdrawal releases principal to the owner.
The [monetary ledger](coin-lots.md) matches the funding and withdrawal
orders to the stake lifecycle and combines any fee change with the
released principal in a single liquid output.
[Lot reconstruction](../../src/node/StakingRegistryLots.cpp) replays the
ordered events and compares every field with the committed lot table,
including spent lots. Rotation changes the current key while preserving
the original validator, owner, ID, amount and deadlines.

Lifecycle tags 1 through 10 denote deposit, top-up, unlock, withdrawal,
validator exit unbonding, activation, slash, slash with tombstoning,
key rotation and registration. Unlock, exit and withdrawal commit the
timestamp needed to check the time hold on restore. The historical
codecs 290 and 322 have no authenticated stake lots and cannot be used
as the current ledger.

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

[StakeBacking](../../src/node/StakeBacking.cpp) reconciles liquid accounts,
locked principal and open proposal deposits with supply. It verifies each economic weight
against the active principal of the corresponding validator. Pending
activation confers no voting power. Two validators of one owner have
separate collateral. A predecessor and successor key cannot share votes
in the same set or cast two votes on the same governance proposal.

The [consensus set](../protocol/consensus.md#validator-weights) is frozen
at the start of each epoch. A staged exit or rotation retains the old
key's liability. A verified slash debits the lots and supply immediately.
It preserves the already frozen set through the current epoch. Mandatory
removals take precedence over voluntary churn at the next boundary.
Checkpoint verification reconstructs the collateral at each retained
epoch from genesis and ordered lifecycle events. This prevents later
funding from justifying an earlier vote.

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

### Development validator settlement

[EpochRewardSettlementService](../../src/node/EpochRewardSettlementService.cpp)
settles the preceding epoch at heights `1 + k × 43,200` for positive
integers `k`. The first settlement is at 43,201. It uses finalized blocks,
historical sets and finalization records. Candidate and finalized reward
records are compared against reconstructed participation. Settlement
applies liquid rewards to validator accounts under the development
[monetary policy](monetary-policy.md). The monetary ledger recomputes
the distribution from the epoch records and parent supply, credits one
lot per reward ID and checks the resulting account root.

### Cooperative protection in the proposed successor

The [protection rules](../spec/adr-0018-cooperative-protection.md) allow
participation without validator registration, stake, an initial balance
or an upfront fee for the basic path. A validator may also contribute
independent work. Proposing, voting, holding stake and earning a validator
score confer no additional share of the cooperative budget. Work cannot
increase consensus weight or confer governance votes.

Under [ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md),
verified validator service has a separate 40% annual allocation. The
[reference duty rules](../spec/genesis-funding.md#validator-service)
use the signers of each eligible parent QC and a separate epoch queue. The
9,600,000 NODO reserve for those payments has no voting power. Only
active principal in distinct validator lots can back votes. The founding
stake has a cumulative withdrawal limit in addition to ordinary liability
holds. Exiting, rotating keys or splitting lots cannot accelerate it.
The creator lock contributes no weight. Only released funds may enter
the ordinary staking process.

Each protection participant qualifies in **successive, nonoverlapping hours** of
verified coverage, each lasting 3,600 seconds in finalized protocol time.
Completing the first hour does not unlock payment for subsequent partial
hours. A participant who stops after 8 hours and 59 minutes keeps
eligibility for eight hours.
For each interval of the unfinished ninth hour, distribute the provisional
share in proportion to the accepted work of other contributors in that
interval who completed their corresponding cycles. Rejected proofs never
create a share to redistribute. If nobody qualifies, the authorization
expires without payment. The unfinished time cannot carry into a new session.

Once the hour is complete and the interval's evidence has closed, the
participant earns the base share. Another participant's hour may have
begun later. A separate supplement distributes forfeited shares after
all overlapping cycles are resolved. Both types of credit can be batched
independently of validator epoch boundaries. Early departure never debits
an existing lot or triggers a validator slash.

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
after release. The runtime reconciles stake debits and burns by height
and validator. [Roadmap 6.3](../roadmap.md) separates retained liability
from active jail status. Item 6.10 extends independent verification of
each effective burn to every affected lot and receipt. Evidence backlog
and delayed detection remain open under 4.9 and 4.14.
