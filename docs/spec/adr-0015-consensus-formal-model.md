# ADR 0015: Formal model of V1 voting, locking and round progression

**Status.** Accepted for the Phase 1 single-height checks in
[roadmap 1.15](../roadmap.md). The [TLA+ model](NodoConsensusV1.tla)
and the [C++ transition system](../../src/consensus/V1ConsensusFormalModel.cpp)
demonstrate a recovery path to a durable decision. TLC also checks
conditional progress over two finite graphs with a successful synchronizer.
General partial-synchrony liveness, changing sets and conformance of the
[running daemon](../protocol/consensus.md) remain open.

## Decision and assumptions

Fix one network, height, parent and authenticated validator snapshot under
[ADR 0003](adr-0003-epoch-validator-sets.md). Follow [ADR 0001](adr-0001-validator-weight.md)
and [ADR 0002](adr-0002-fault-model-and-quorum.md). For positive integer
total stake `W` and Byzantine stake `B` use

```text
3B < W
Q = floor(2W/3) + 1 = W - floor((W-1)/3)
H = W - B >= Q
weight(S intersect T) >= weight(S) + weight(T) - W >= 2Q - W > W/3
```

Here `H` is all honest weight and `S,T` are signer sets of quorums.
The intersection contains an honest signer. Exclusivity therefore rules
out two PREVOTE certificates for different values in the same round.
Across rounds an honest signer can vote again. The intersection argument
alone gives neither agreement across rounds nor message delivery.

Both models derive the order from [ADR 0012](adr-0012-proposer-selection.md).
The zero-based rank of ID `i` counts entries with larger `priority + weight`
and equal-score entries with smaller raw ID. Each pair has exactly one
predecessor, so these counts give a permutation. Round `r` uses entry
`r mod n`. Retries and recovery never debit the vector. Integer IDs in
TLA+ and zero-based indices in C++ preserve raw ID order. The
[proposer model](NodoProposerV1.tla) separately checks the transition on
finalization.

### How model values map to V1 objects

Each value represents one immutable kind-3 header, the exact committed
body and the exact parent PRECOMMIT certificate under
[ADR 0008](adr-0008-canonical-binary.md#one-value-across-rounds).
Signatures are assumed unforgeable, validation deterministic and block
IDs collision-free. A faulty validator may sign conflicting or invalid
values with its own key. It cannot impersonate another signer.

| Abstract component | V1 interpretation |
| --- | --- |
| `Value(creation,creator,payload,parent)` | One `H("BLOCK", header)`. The payload distinguishes all other commitments. `P` fixes the parent certificate for these executions. |
| `Envelope(r,b,vr)` | Kinds 7 and 15 authorize signer `Proposer[r]` over that value and proof. |
| `vr = -1` | No proof. Creation round and proposer must equal this round and its leader. |
| `0 <= vr < r` | The original creation round is at most `vr`. The attached PREVOTE QC certifies exactly `b` at `vr`. |
| `Vote(r,u,b)` | One authenticated vote by `u`. PREVOTE and PRECOMMIT belong to separate sets and durable slots. |
| `NoValue`, `Nil` | An empty slot and a signed absent block ID are distinct. A nil QC never finalizes. |
| `Proof(r,b)` | A verified certificate for this step, round and value, retained with the complete data when locked, learned or decided. |

In C++ the ID code for a fresh payload class `k` at round `r` is
`2 + 3r + k`, with `k` in `{0,1,2}` and class 2 invalid. The creation round
determines the original signer. A reproposal reuses the ID and separately
records its authorizing round, proposer and proof round. The
[signed trace test](../../tests/consensus/V1ProposalAdmissionTests.cpp)
verifies the signatures and QCs in the [1.16 vectors](v1-proposal-vectors.json),
then projects them onto a legal execution with round-zero nil precommits.
The alternate signer, PREVOTE proof, final PRECOMMIT and child all refer
to the same header. This tests the abstraction boundary on those objects.

## Local transitions

1. Each honest process owns its round, proposal journal, vote slots,
   lock, highest valid proof, volatile inbox and durable decision.
   A proposer uses its highest valid proof, including any proof needed
   to switch away from its lock. Without one it signs a fresh value.
   It journals the exact envelope before publication. A restart can
   retransmit it without selecting another value.
2. A recipient validates the envelope and any attached proof. It persists
   a PREVOTE for a valid block if unlocked, locked on that ID, or justified
   by a PREVOTE QC strictly newer than its different lock. Otherwise it
   persists nil. A proposal timeout also produces nil. A PRECOMMIT proof
   cannot justify unlocking.
3. In the current round, after sending its PREVOTE, the validator can
   process a non-nil PREVOTE QC with the value. One durable operation
   records the lock, proof and PRECOMMIT intent for the same ID. A timeout
   or nil quorum instead records a nil PRECOMMIT without clearing a lock.
   A late PREVOTE proof can raise the known valid round after a precommit
   or round advance. It cannot lower that round or rewrite any vote.
4. Each vote becomes visible in a separate send step, only from its durable
   slot. A crash clears partial deliveries. Restart restores the phase from
   durable slots, including nil, and retains the lock, proof, proposal,
   round and decision. Atomic durable writes are an assumption. Torn writes,
   filesystem ordering and rollback of the journal require runtime tests.
5. Validators advance independently after sending a precommit in a failed
   round. Receipt of a non-nil PRECOMMIT QC with the validated value
   permits a durable decision even for an earlier round. Another process
   can relay that exact decision proof. A global set of sent votes does
   not by itself make any process decide.

## Bounds and reductions

TLC covers rounds 0 and 1. The small post-genesis set has weights
`[2,1,1]`, priorities `[0,-2,2]`, `W=4, B=1, Q=3` and leaders 3 then 1.
The recovery set has weights `[3,2,2,2]`, priorities `[0,-3,-3,6]`,
`W=9, B=2, Q=7` and leaders 4 then 1. These priorities follow two and
three primary debits respectively from zero. The last validator is
Byzantine. The smaller set is an arithmetic snapshot after membership
changes. V1 still requires at least four genesis validators.

The [safety graph](NodoConsensusSafetyV1.cfg) lets one process start round 1
while another remains in round 0. It permits crashes of any undecided
process, restarts, proposal timeouts, conflicting round-zero proposals
`A` and `B`, an invalid proposal and independent receipt of delayed proofs.
An honest leader can propose fresh `C` or reuse a justified ID. There is
no fairness condition or progress assertion when the round bound is spent.
The following abstractions delimit the result.

- **Set delivery.** For a fixed signer, round, step and target,
  `S union {i} union {i} = S union {i}`. Distinct sender insertions commute.
  Deduplication therefore preserves each quorum test. Each receiver still
  chooses which votes to receive and when to act. TLC counts its own
  published vote locally. A per-recipient sender set suffices within one
  step because an honest sender has only one immutable target there.
  The inbox is cleared at the step change, round change and crash.
  The C++ inbox retains separate sender, step, target and round masks.
- **Late delivery.** A queued proposal or complete proof has no effect
  until consumed. TLC combines its receipt and local action. Unconsumed
  packets may be delayed or delivered again from the archive. Losing
  partial packets on a crash is permitted before stabilization. A nil
  quorum and the corresponding timeout have the same local successor.
  This projection does not bound queues or model clock durations.
- **Byzantine votes.** For a given target and step, any real certificate
  has at most `B` faulty weight. Making every faulty signature available
  to an aggregate sender admits every such quorum whenever exposed honest
  weight plus `B` reaches `Q`. Delivery of the aggregate remains optional
  and independent for each receiver. Withholding is represented by
  omitting delivery. This overapproximates support for safety checks.
  After stabilization the fresh quorum uses only individually delivered
  honest signatures. A previously decided peer may relay its exact QC.
- **Values and orders.** Replacing authenticated byte strings by distinct
  atoms preserves equality, validity and signed positions within the
  chosen input set. The two rounds and finite payload classes are explicit
  bounds. They are not a cutoff theorem for arbitrary validators, rounds
  or blocks. The fixed recovery prefix selects one adverse history.
  Independent voting orders remain enabled in the safety configuration.
- **Crashes.** Each durable write is indivisible. A crash before it leaves
  the old state, and a crash after it leaves the new intent available
  for transmission. Repeated deliveries of a published signature leave
  its set membership unchanged. This argument requires the same durable
  value and key on recovery and no conflicting signer replica.

## Conditional post-GST progress

Network GST is unknown to the processes. `StartGST` marks a later
successful synchronization window in the abstraction. It assumes all
honest processes are online, all undecided ones have independently entered
an unused round with the scheduled honest leader, and each earlier lock's
proof and value have reached that leader. If a process already decided,
its complete proof can instead be relayed. No new crash or timeout
interrupts this window. Durable writes finish and authenticated data is
available. Byzantine validators need do nothing.

A sufficient timing assumption for the constructive path is a window
longer than `skew + relay + 3D + 7L`, where `skew` bounds the difference
in round entry, `relay` covers an initial proof and data exchange, `D`
bounds each honest broadcast including its complete data, and `L` bounds
one local stage including verification, scheduling and any durable I/O.
The stages are prepare proposal, send proposal, prepare and send PREVOTE,
prepare and send PRECOMMIT, then verify and persist the decision. Processes
can work in parallel within a stage. The construction uses three broadcasts.
These are sufficient symbolic bounds for this path. The model does not
derive timeout values or prove that the production synchronizer creates
such a window.

There are two claims with different quantifiers.

1. **Reachability.** From the recovery cut there exists a finite execution
   to decision. If the leader has the highest surviving valid proof, every
   honest lock is either on its value or strictly older by same-round
   quorum intersection. With no proof there can be no honest lock.
   Consequently honest processes can PREVOTE one value, deliver at least
   `H >= Q` stake, lock it, persist and send PRECOMMITs, deliver those
   signatures and decide. This is a legal ordering of events. The C++
   `postGstPath` constructs and replays individual transitions on a copy,
   including any necessary relay from a surviving honest holder. Its
   failure means the chosen continuation did not succeed. It is not
   evidence of a permanent deadlock.
2. **Conditional temporal checks.** With `FairSpec = Spec /\ WF_vars(Work)`,
   TLC checks `gst ~> AllDecided` on both progress graphs. It also checks
   `<> (gst /\ AllDecided)` on the fixed recovery graph and
   `(<>[](offline = {})) => <> (gst /\ AllDecided)` on the
   [asynchronous graph](NodoConsensusV1.cfg). The latter lets processes
   independently fail, restart and finish round 0 before opening the
   synchronized round. `CanContinue` requires an enabled work action
   until decision. A crash-free continuation exists from each reachable
   asynchronous state by restarting offline processes and allowing work.

Weak fairness of the disjunction `Work` suffices **in these finite graphs**.
Once crashes stop, each restart removes an offline process. Durable slots
fill at most once, rounds and proof rounds increase, published sets grow,
and a sender enters each recipient's current inbox at most once before
a phase change. After the forced prefix, each clearing of an inbox requires
a phase advance or a decision. Thus a crash-free execution contains only
finitely many nonstuttering work actions before decision. With `CanContinue`,
stuttering forever in an undecided state would contradict weak fairness.
This argument fails with repeated crashes, unbounded competing work or an
unbounded sequence of failed rounds. No result here proves that an arbitrary
partial-synchrony implementation eventually reaches the assumed cut.

## What the tests establish

The [runner](../../scripts/check_v1_models.py) checks the
[pinned TLA+ Tools 1.8.0](../../tools/tlc.lock.json) digest and embedded
revision before running TLC. It uses one worker, breadth-first search,
seed 115, fingerprint polynomial 0, a 2 GiB heap and a 480-second timeout
per configuration. Results for the checked-in models follow. Counts include
the initial state. TLC uses fingerprints, so finite exploration remains
subject to its reported collision estimate.

| Configuration | Generated | Distinct | Pending | Depth | Outcome |
| --- | ---: | ---: | ---: | ---: | --- |
| [Proposer](NodoProposerTraceV1.cfg) | 835 | 155 | 0 | 4 | Schedule checks |
| [Independent rounds](NodoConsensusSafetyV1.cfg) | 400167 | 113069 | 0 | 26 | Safety |
| [Asynchronous recovery](NodoConsensusV1.cfg) | 18372 | 6028 | 0 | 28 | Safety and two temporal properties |
| [Fixed recovery](NodoConsensusRecoveryV1.cfg) | 1268 | 450 | 0 | 47 | Safety and two temporal properties |
| [No fairness](NodoConsensusUnfairV1.cfg) | 1268 | 450 | 0 | 47 | Expected post-GST stuttering counterexample |
| [Decision witness](NodoConsensusWitnessV1.cfg) | 1097 | 422 | 36 | 45 | Stops at the first unanimous decision |

The safety invariants check type domains, agreement of decisions and
non-nil commit quorums, validity, lock and proof monotonicity, honest vote
exclusivity, persist-before-exposure, quorum intersection and value
identity. Intersection alone cannot establish a slashable offense.
The [proposer companion](NodoProposerTraceV1.tla) covers five scenarios,
three finalizations and rounds 0 through 9. It checks
[13 generated projections](NodoProposerVectorsV1.tla) from the
[shared schedules](vectors-v1.md#weighted-proposer-vectors). The full
`u64` case runs in C++ and both Python engines outside TLC's integer range.

### Decision witness

The recovery prefix consists of 19 model transitions from the initial
state. The witness intentionally checks the false invariant
`NoDecisionWitness == ~AllDecided`. Only that violation, the expected
checker exit and the validated sequence of states count as success.
This search stops early. The separate fair recovery run exhausts its graph.

| TLC state | Observable result |
| ---: | --- |
| 1–7 | Validator 4 supplies A. Validators 1, 2 and 3 each persist then publish a round-0 PREVOTE. |
| 8–9 | Only 2 receives the proof, locks A, persists a PRECOMMIT and crashes before publication. |
| 10–13 | 1 and 3 prepare nil precommits. At state 12, 1 has advanced while 2 is down and 3 is still in round 0. |
| 14–17 | 2 restarts and publishes its stored vote. 1 learns the delayed PREVOTE QC after advancing. The old block PRECOMMIT weight is only 2. |
| 18–22 | 2 and 3 join round 1. State 20 opens the window. 1 journals then publishes the same A with proof round 0. |
| 30 | All three honest round-1 PREVOTEs are exposed, weight `3+2+2=7`. |
| 41 | After vote deliveries, locks, durable writes and sends, round-1 PRECOMMIT weight reaches 7. |
| 43–45 | The first validator decides A and the exact final proof reaches every honest validator. |

The [C++ tests](../../tests/consensus/V1ConsensusFormalModelTests.cpp)
exercise the same adverse history with separate receipt and processing.
Their 38-event suffix delivers individual votes to every recipient.
Removing one indispensable delivery blocks that local decision until
the delayed final QC arrives. The BFS enumerates all enabled actions
through depth 3 in the four-validator, two-round prefix (7428 states,
19300 transitions and 6853 depth-frontier states). A separate single
survivor graph exhausts 549 states and 1897 transitions with 66 decided
states. A state-count
cutoff is reported separately. Equal and split-stake scenarios,
post-write crashes, restarts, higher-round unlocks and replayable
[negative controls](../../tests/consensus/V1ModelCounterexampleTests.cpp)
exercise additional histories. Legacy nil exposure, unsafe unlocking,
fresh-only reproposals and PRECOMMIT-only unlocks each have concrete
failure traces. Shortfalls in a particular round do not imply deadlock
in all future rounds.

### Reproduction and CI

With Java 21, Python 3.12 and a fresh output directory, run from the
checkout root

```sh
python scripts/test_v1_models.py
python scripts/check_v1_models.py --download --output build/ci/tlc
```

For offline use replace `--download` with `--jar /path/to/tla2tools.jar`.
The required `v1-models` job publishes `summary.md` in the job summary
and archives `build/ci/tlc` in `inputs-v1-models-0` even on failure.
Inspect `summary.json` for bounds, input hashes, coverage and verdicts,
and each configuration's `tlc.log` and any `trace.json` for the underlying
evidence. The unfair control must show an undecided post-GST state with
a stuttering suffix. Missing properties, incomplete normal runs, an
unexpected error or a malformed witness fail the check.

## Consequences and remaining gates

[Roadmap 4.8](../roadmap.md) must establish safety across changing sets,
implement lock transfer and show that the live synchronizer, persistence
and delivery rules achieve the required window. Item 4.11 must exercise
the real consensus code under deterministic delay, partition, withholding,
crash and recovery schedules. The model abstracts cryptography, storage
and state execution. It cannot certify the daemon, universal liveness
or readiness for mainnet. Independent BFT review remains required.
