# Consensus

Nodo uses a weighted BFT-style consensus foundation with explicit voting phases and quorum certificates.

## Current model

The current design includes:

- validator identities;
- validator weights;
- proposer selection;
- block proposal validation;
- PREVOTE and PRECOMMIT messages;
- quorum certificate creation;
- finalization from valid PRECOMMIT quorum;
- timeout/view-change foundations;
- persistent consensus recovery records;
- slashing evidence for conflicting votes and proposer equivocation foundations.

## Quorum rule

A finalized block requires a quorum certificate formed from valid PRECOMMIT votes representing the configured threshold of validator weight.

The fixed rule in `nodo/0.5` and the [v1 design contract](../spec/protocol-v1.md)
is `floor(2W/3)+1`, where `W` is the positive total voting weight in the
validator-set snapshot for that height. The numerator and denominator fields
must be exactly 2 and 3; they are not a configurable safety knob. A QC with
exactly two thirds of a divisible total is rejected, as is one that reports a
different required weight. See [ADR 0002](../spec/adr-0002-fault-model-and-quorum.md).

Since `nodo/0.10` (roadmap 2.8), development QCs aggregate valid PRECOMMIT
BLS12-381 signatures over PoP-verified keys into a single 96-byte aggregate
signature paired with a canonical signer bitmap indexing the height's eligible
validator set and the authenticated per-signer vote timestamps. Individual
`ValidatorVoteRecord` votes remain preserved in gossip, vote pools, recovery
and `DoubleVoteEvidence` for equivocation slashing.

The fault assumption is Byzantine weight `B < W/3` at each height. Safety is
required even before network stabilization. Liveness additionally assumes
that honest nodes can communicate within a finite bound after an unknown GST,
timeouts grow beyond that bound, an honest proposer eventually acts, and data
is available. The current lock, recovery and validator-set transition code
still needs the work tracked in the roadmap before those system-wide
properties can be claimed.

## Validator weights

Validator voting power should be derived from the active validator set snapshot for the relevant height/epoch. Stake changes must not unexpectedly rewrite historical voting power.

The documented direction is:

```text
active locked stake → epoch projection → validator-set snapshot → linear raw-unit weight
```

Historical quorum verification must use the validator-set snapshot that was valid for the finalized height.
The [weight decision](../spec/adr-0001-validator-weight.md) requires each
unit of v1 voting weight to be backed by one distinct locked stake unit.
Splitting stake across keys cannot create weight. The `nodo/0.5` development
runtime uses linear weight and epoch projection. The selected set remains
fixed for 43200 voting
heights, and the finalized boundary may change at most 3333 basis points of
the previous set's voting weight. New stake and validator registration wait
two epoch boundaries; excess changes remain staged. Historical lookups use
the set selected for that height. See [ADR 0003](../spec/adr-0003-epoch-validator-sets.md).
One-to-one stake-lot backing and formal dynamic-set safety checks remain open.
The enforced 21-epoch evidence and 28-epoch plus calendar unbonding windows
are defined in [ADR 0004](../spec/adr-0004-accountability-windows.md).

## Consensus time

[ADR 0006](../spec/adr-0006-bft-time.md) defines v1 header time from the
verified parent PRECOMMIT QC's historical-weight lower median, with checked
genesis and parent-time floors. `nodo/0.8` rejects PRECOMMIT votes whose
timestamp precedes the certified block, and `BftTime` implements the checked
reference calculation. Production, replay and import still need to enforce
the exact v1 header time. Live future-message holding and round timeouts must
use local clocks separately from replayable block validity.

## Epoch cadence

[ADR 0007](../spec/adr-0007-epoch-cadence.md) fixes v1 epochs by height using
genesis `epoch_length_blocks`, with an enforced BFT-time target floor from
ADR 0006. `EpochCadence` checks the genesis bounds, height boundaries and
overflow. Issuance is scheduled in exact units per epoch; a stalled chain
cannot skip epochs or mint for elapsed wall time. The current development
runtime still uses independent validator and issuance block constants, so
runtime migration and annualized economic policy remain open roadmap gates.

## Formal model

[ADR 0015](../spec/adr-0015-consensus-formal-model.md) and
[`NodoConsensusV1.tla`](../spec/NodoConsensusV1.tla) formalize the single-height
v1 voting, locking, higher-round PREVOTE-QC unlocking, `validValue` re-proposal
and persist-before-broadcast rules. `V1ConsensusFormalModel` model-checks
`Agreement`, `Validity`, `LockMonotonicity`, `HonestVoteExclusivity`,
`PersistedBeforeExposed`, `AccountableConflict` and post-GST finality
reachability across weighted validator sets, and reproduces counterexamples for
the `nodo/0.8` unlock/re-proposal deadlock (`4.1`) and nil-vote persistence gap
(`4.2`).

## Remaining consensus work

Before public testnet, runtime implementation must still establish:

- timeout behavior;
- view-change behavior;
- fork-choice behavior;
- evidence requirements for equivocation;
- how validator-set changes affect consensus safety;
- how a node recovers after restart.

## What Proof of Protection does not replace

Proof of Protection is not the consensus algorithm. Consensus decides finality. Proof of Protection decides how measurable protection work affects rewards, penalties, and audit state.
