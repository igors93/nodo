# ADR 0015: Formal model of v1 voting, locking and round progression

**Status.** Accepted v1 design decision. [Roadmap 1.15](../roadmap.md)
is open. The [TLA+ specification](NodoConsensusV1.tla), its
[TLC configuration](NodoConsensusV1.cfg) and the
[V1ConsensusFormalModel](../../src/consensus/V1ConsensusFormalModel.cpp)
C++ checker describe a bounded single height. The current checks do
not demonstrate post-stabilization finality reachability or establish
the safety of the [running daemon](../protocol/consensus.md).

## Scope and modeled state machine

[ADR 0001](adr-0001-validator-weight.md),
[ADR 0002](adr-0002-fault-model-and-quorum.md),
[ADR 0003](adr-0003-epoch-validator-sets.md) and
[ADR 0012](adr-0012-proposer-selection.md) fix the per-height validator set,
linear stake weight, strict `Q = floor(2W/3) + 1 = W - (W - 1) / 3` quorum
threshold and deterministic round proposer assignment. Arithmetic quorum
intersection (`2Q - W > W/3`) is necessary but not sufficient for BFT safety or
liveness: the voting, locking, unlocking, re-proposal and crash-recovery state
machine must prevent honest validators from signing conflicting quorum
certificates across rounds while still allowing progress after a failed round.

[`NodoConsensusV1.tla`](NodoConsensusV1.tla) and `V1ConsensusFormalModel`
model a single consensus height over a frozen validator set `Validators` with
positive weights `Weight[v]`, total weight `W`, Byzantine subset `Byzantine`
of total weight `B`, disjoint `ValidBlocks` and `InvalidBlocks`, an explicit
absent-target sentinel `Nil`, bounded rounds `0 .. MaxRound` and the signed
priorities `Priority[v]` from the previous finalized state. Integer validator
IDs in TLA+ and array positions in C++ preserve ascending raw ID order.
Both models check for zero sum and a range of at most `2W + 1`. Each derives
the frozen rank by counting validators with higher `Priority[v] + Weight[v]`
or equal score and smaller ID. `Proposer[r]` selects zero-based rank
`r mod n` for the height's `n` validators. Timeout, round skip and restart
leave the order unchanged.

The voting model uses [NodoProposerV1](NodoProposerV1.tla) for selection.
Its [multi-height companion](NodoProposerTraceV1.tla) checks the same
selection and the separate transition after finality. That transition
adds each weight, subtracts the old total once from the primary, rebases
membership by ID and normalizes against the next total as in ADR 0012.
It takes no round or signer argument. The companion assumes that each
change of membership or stake has already been authorized at a boundary.

Each validator `u` maintains:

- `round[u]` and `step[u] in {"PROPOSE", "PREVOTE", "PRECOMMIT", "DECIDED"}`;
- safety lock `(lockedValue[u], lockedRound[u])`, initially `(Nil, -1)`;
- known valid-block certificate `(validValue[u], validRound[u])`, initially
  `(Nil, -1)`;
- durable vote records `persistedPrevote[u][r]` and `persistedPrecommit[u][r]`
  written atomically **before** any vote is placed on the network;
- local finality decision `decided[u]`.

The TLA+ network state consists of shared sets of `proposals`, `prevotes`
and `precommits`. Byzantine validators can equivocate in both voting
phases and propose conflicting or invalid blocks in their rounds. The
model abstracts message delivery. It has no separate inbox at each validator.

## Normative v1 transition rules

1. **Proposal admissibility and re-proposal.** A proposal
   `(round = r, proposer = p, block = b, validRound = vr)` is admissible only
   when `p = Proposer[r]` and either `vr = -1` or `0 <= vr < r` with a valid
   `PREVOTE` QC for `b` at round `vr` (`HasPrevoteQC(vr, b)`). An honest
   proposer at round `r` with `validValue[u] != Nil` MUST propose
   `validValue[u]` carrying `validRound = validRound[u]`; only when
   `validValue[u] = Nil` may it propose a fresh valid block with
   `validRound = -1`.
2. **Prevote and unlock rule.** An honest validator in round `r` casts at most
   one `PREVOTE`. It prevotes for a proposed block `b` if and only if `b` is
   valid, the proposal is admissible, and either:
   - `lockedValue[u] = Nil`, or
   - `lockedValue[u] = b`, or
   - `vr > lockedRound[u]` and `HasPrevoteQC(vr, b)`.
   Otherwise (invalid block, missing/lower `PREVOTE` QC while locked on another
   block, or proposal timeout), the honest validator prevotes `Nil`. A
   validator NEVER unlocks on a `PRECOMMIT` QC for a different block.
3. **Locking, valid-value tracking and precommit rule.** An honest validator in
   round `r` casts at most one `PRECOMMIT`:
   - Upon observing `HasPrevoteQC(r, b)` for `b in ValidBlocks` at any round
     `r > validRound[u]`, an honest validator updates
     `(validValue[u], validRound[u]) := (b, r)`.
   - When `r = round[u]` and `u` has not yet precommitted in `r`, observing
     `HasPrevoteQC(r, b)` for `b in ValidBlocks` atomically sets
     `(lockedValue[u], lockedRound[u]) := (b, r)`,
     `(validValue[u], validRound[u]) := (b, r)`, persists `PRECOMMIT(r, b)` and
     broadcasts `PRECOMMIT(r, b)`.
   - On prevote timeout or `HasPrevoteQC(r, Nil)` in `round[u]`, an honest
     validator preserves `(lockedValue[u], lockedRound[u])`, persists
     `PRECOMMIT(r, Nil)` and broadcasts `PRECOMMIT(r, Nil)`.
4. **Persist-before-broadcast and crash recovery.** Every honest `PREVOTE` and
   `PRECOMMIT` transition updates durable storage (`persistedPrevote`,
   `persistedPrecommit`, `lockedValue`, `lockedRound`, `validValue`,
   `validRound`, `round`) before exposing the signed message on the network. An
   `HonestCrashRestart(u)` transition reloads durable state, restores `step[u]`
   from the persisted records for `round[u]`, may re-send only the already
   persisted vote for `round[u]`, and cannot clear a lock or sign a second
   target in `round[u]`.
5. **Finality.** Any validator observing `HasPrecommitQC(r, b)` with
   `b in ValidBlocks` finalizes `b` (`decided[u] = b`). A `Nil` `PRECOMMIT` QC
   may advance rounds but never finalizes a block.

## How model values map to V1 objects

A model block `b` is one V1 block ID. The header behind it is immutable for
the height and records only the round that created it, so `b` keeps its
identity in every later round ([ADR 0008](adr-0008-canonical-binary.md#one-value-across-rounds)).

| Model | V1 field |
| --- | --- |
| Proposal `round`, `proposer` | `round`, `proposer` of kinds 7 and 15 |
| Proposal `block` | `H("BLOCK", header)` |
| `validRound = -1` | `valid_round` absent, with `header.round = round` |
| `validRound = vr >= 0` | `valid_round = vr`, with `header.round <= vr < round` |
| `HasPrevoteQC(vr, b)` | `valid_prevote_qc` for that block ID at `vr` |

V1 is stricter in one respect. A fresh value always names its own round, so
two fresh proposals in different rounds are different model blocks. The
[round trace](vectors-v1.md#proposal-and-certificate-vectors) shows the
mapping on signed objects. It is one execution, not a proof. [Roadmap
1.15](../roadmap.md) still tracks the progress property.

## Safety invariants and progress requirement

The voting TLC configuration selects four validators with weights `3,2,2,2`
and priorities `0,-3,-3,6` after the first three primaries. Validators
4, 1 and 2 lead rounds 0 through 2 respectively. Validator 4 is Byzantine.
The model includes two valid blocks
and one invalid block. It lists seven invariants.

- **TypeOK** limits variables to their declared domains.
- Under `3B < W`, **Agreement** requires matching honest decisions and
  matching block targets for PRECOMMIT QCs across rounds. **Validity**
  requires honest decisions and block PRECOMMIT QCs to name valid blocks.
  **LockMonotonicity** excludes a later PREVOTE QC for another block
  after a block PRECOMMIT QC.
- **HonestVoteExclusivity** limits each honest validator to one target
  per step and round, including across crash recovery.
  **PersistedBeforeExposed** requires a matching durable vote for every
  exposed honest vote.
- **AccountableConflict** requires conflicting PRECOMMIT QCs to intersect
  in at least `2Q - W > W/3` weight, regardless of the fault bound. Proving
  an individual slashable offense requires separate evidence checks.

**PostGstFinalityReachable** remains a conditional progress requirement.
From every reachable state under `3B < W`, including an earlier lock
without finality, a synchronized round led by an honest proposer with
access to existing messages must be able to reach a valid PRECOMMIT QC
and decision after global stabilization. The configuration specifies no
temporal property for that requirement.

## What the tests establish

[The C++ tests](../../tests/consensus/V1ConsensusFormalModelTests.cpp)
exercise the bounded explorer and selected step-by-step traces. They
compare derived proposer IDs with the reference schedule across three
heights, including failed rounds, restart and validator replacement.
The artifact test checks names and cross-references only.

The [companion module](NodoProposerTraceV1.tla) first checks the
[generated assertions](NodoProposerVectorsV1.tla) against `Ranking` and
`AdvancePriority`. The [generator](../../scripts/check_v1_proposers.py)
reads weights and signed priorities from the canonical bytes and maps
the union of both ID sets to increasing integers. This covers the 13
small arithmetic vectors. The full-width `u64` total exceeds TLC's
integer range and is checked in C++ and both Python engines.

The [companion configuration](NodoProposerTraceV1.cfg) enables exhaustive
TLC checks against independent expected priorities and proposer orders
for three finalizations with rounds 0 through 9. It covers unchanged
weights, a weight reduction requiring rescaling, a departure, a swap
and full replacement. All paths, including consecutive failures and
skips, must converge on the expected priorities at each height.
The bounded run visits 155 distinct states (835 generated, zero pending).
These checks cover schedule arithmetic, excluding state encoding and
the voting model's safety and progress properties. The
[native vector check](vectors-v1.md#weighted-proposer-vectors) separately
compares the C++ model's ranking with the schedule used by admission
and checks finalized state roots against both transition engines.

To reproduce both model runs, copy the `Nodo*.tla` and `Nodo*.cfg` files
from this directory into a temporary directory. Run the following there
with a local TLA+ tools 1.8.0 `tla2tools.jar` verified against SHA-256
`b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7`.
The second command only samples the larger voting model.

```text
java -cp tla2tools.jar tlc2.TLC -workers 1 NodoProposerTraceV1
java -cp tla2tools.jar tlc2.TLC -workers 1 -simulate num=100 -depth 10 -seed 113 NodoConsensusV1
```

`exploreModel` selects an active round, orders honest transitions and
synchronizes round advancement. Equivalence to independent message
delivery and crash schedules has not been established.
`canReachPostGstFinality` accepts an existing valid-block PRECOMMIT QC.
Otherwise it estimates whether honest PREVOTE weight could reach quorum
in a hypothetical synchronized round above the explored history. This
calculation stops before PRECOMMIT and decision. A zero count of reported
deadlocks therefore cannot prove the progress requirement.

## Counterexamples anchoring Phase 4 gates

1. The legacy PRECOMMIT-only unlock and fresh-block-only re-proposal
   variants separately produce states that fail the PREVOTE estimate.
2. Under the delayed nil persistence variant, the test exposes an
   unpersisted nil PREVOTE and restarts the validator. It can then
   PREVOTE a block in the same round, violating exclusivity.
3. The unconditional higher-round unlock variant triggers an agreement
   or lock-monotonicity violation.
4. In a constructed case with `W = 7`, `Q = 5` and `B = 3`, two
   conflicting PRECOMMIT QCs intersect in weight 3. The case exceeds
   the fault bound.

## Consequences and remaining gates

The [development implementation](../protocol/consensus.md) now checks
a PREVOTE justification when switching locks. Its comparison allows
equality with the lock round. Ordinary production still builds a fresh
candidate. The negative variants above are model experiments and do not
describe every live transition. Phase 4 still requires correct lock
changes and re-proposals, durable signing and recovery, timeout and
round progression rules, and integration of the full v1 state machine.
