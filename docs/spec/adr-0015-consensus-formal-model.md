# ADR 0015: Formal model of v1 voting, locking and round progression

**Status:** accepted Phase 1 v1 design decision and model-checked reference.
The TLA+ specification [`NodoConsensusV1.tla`](NodoConsensusV1.tla), its TLC /
Apalache configuration [`NodoConsensusV1.cfg`](NodoConsensusV1.cfg) and the
executable finite-state checker `V1ConsensusFormalModel` verify single-height
safety, validity, crash-recovery vote exclusivity, accountable quorum
intersection and post-GST finality reachability for the v1 consensus rules.
`nodo/0.7` still contains the legacy unlock (`4.1`) and nil-vote persistence
(`4.2`) defects; Phase 4 migration remains mandatory before v1 can be
advertised.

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
absent-target sentinel `Nil`, bounded rounds `0 .. MaxRound` and a deterministic
proposer function `Proposer[r]`.

Each validator `u` maintains:

- `round[u]` and `step[u] in {"PROPOSE", "PREVOTE", "PRECOMMIT", "DECIDED"}`;
- safety lock `(lockedValue[u], lockedRound[u])`, initially `(Nil, -1)`;
- known valid-block certificate `(validValue[u], validRound[u])`, initially
  `(Nil, -1)`;
- durable vote records `persistedPrevote[u][r]` and `persistedPrecommit[u][r]`
  written atomically **before** any vote is placed on the network;
- local finality decision `decided[u]`.

The network state accumulates signed `proposals`, `prevotes` and `precommits`
under asynchronous delivery (arbitrary message delay, reordering, duplication
and omission prior to GST). Byzantine validators may equivocate in both voting
phases and, in rounds assigned to them, broadcast conflicting or invalid
proposals.

## Normative v1 transition rules verified by the model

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

## Model-checked invariants and liveness property

Across all explored finite configurations in [`NodoConsensusV1.cfg`](NodoConsensusV1.cfg)
and `V1ConsensusFormalModelTests`:

- **`TypeOK`:** all state variables remain in their closed v1 domains.
- **`Agreement` (Safety):** when `3B < W`, no two honest validators ever decide
  different blocks, and no two distinct blocks `b1 != b2` ever obtain
  `PRECOMMIT` QCs in any rounds `r1, r2`.
- **`Validity`:** when `3B < W`, every `PRECOMMIT` QC and every honest decision
  is for a block in `ValidBlocks`; proposals carrying blocks in `InvalidBlocks`
  never reach a `PREVOTE` or `PRECOMMIT` QC even when proposed by a Byzantine
  leader.
- **`LockMonotonicity`:** when `3B < W`, once `HasPrecommitQC(r1, b1)` holds at
  round `r1`, every honest validator in the intersecting quorum `Q - B > W/3`
  is locked on `(b1, >= r1)`, so no `HasPrevoteQC(r2, b2)` with `b2 != b1` can
  ever form at any round `r2 > r1`.
- **`HonestVoteExclusivity` and `PersistedBeforeExposed`:** no honest validator
  ever emits two distinct `PREVOTE` targets or two distinct `PRECOMMIT` targets
  in the same round, including across arbitrary crash-and-restart sequences, and
  every honest wire vote is backed by an identical durable record.
- **`AccountableConflict`:** without assuming `3B < W`, if two conflicting
  `PRECOMMIT` QCs ever form for `b1 != b2`, their signer sets intersect in
  weight at least `2Q - W > W/3`, identifying slashable Byzantine weight.
- **`PostGstFinalityReachable` (Conditional Liveness):** from **every**
  reachable state under `3B < W` (including states where a subset of honest
  validators locked on a block in an earlier round whose `PRECOMMIT` phase
  timed out), a single synchronized round led by an honest proposer that
  observes existing messages reaches a `PRECOMMIT` QC and finalizes a valid
  block.

## Counterexamples anchoring Phase 4 gates

The executable model checker also runs negative policy variants to verify that
it detects the exact consensus defects tracked in Phase 4:

1. **Roadmap `4.1` (`LEGACY_PRECOMMIT_QC_ONLY` unlock / no `validValue`
   re-proposal):** when locked validators require a `PRECOMMIT` QC to unlock and
   later proposers propose a fresh block instead of re-proposing `validValue`
   with a higher-round `PREVOTE` QC, the checker finds reachable states where an
   honest validator is locked on `B1` from round 0 (after a round-0 `PREVOTE`
   QC whose `PRECOMMIT` phase timed out) and no subsequent round with a
   different proposal can ever assemble `Q` prevotes, permanently stalling the
   height.
2. **Roadmap `4.2` (`PERSIST_AFTER_BROADCAST` nil votes):** when an honest
   validator broadcasts a `Nil` vote before persisting it and crashes before
   the disk write completes, `HonestCrashRestart` reloads an empty vote slot for
   that round and signs a conflicting block proposal after recovery, violating
   `HonestVoteExclusivity` and enabling conflicting QCs under `< W/3` Byzantine
   weight.
3. **Unconditional higher-round unlock:** if an honest validator unlocks
   whenever `round > lockedRound` without requiring a higher-round `PREVOTE`
   QC, the checker finds a safety violation (`Agreement` and
   `LockMonotonicity` fail) after a round-0 `PRECOMMIT` QC is delayed while a
   round-1 proposer proposes a competing valid block.
4. **Fault-bound violation (`3B >= W`):** when Byzantine weight reaches
   `ceil(W/3)`, equivocating Byzantine validators can split honest partitions to
   certify `B1` and `B2` in different rounds; `AccountableConflict` confirms
   that the intersecting equivocating weight is at least `2Q - W > W/3`.

## Consequences and remaining gates

This decision closes Roadmap `1.15` for the Phase 1 specification contract. It
does not mean the live `nodo/0.7` runtime already implements the modeled state
machine. Phase `4.1` must replace the live lock/unlock and proposal
justification rules in `ConsensusRoundManager`, `ProposalJustification` and
`ConsensusEventLoop`; Phase `4.2` must enforce durable persistence before every
nil and non-nil vote broadcast; Phase `4.5`–`4.6` must implement timeout
certificates and monotonic round advancement; and Phase `4.8` must wire the
full v1 state machine end to end.
