# Cooperative protection — successor reference specification

**Scope.** Roadmap 1.18 fixes a test profile for the isolated native
successor. This document, the [service predicates](protection-services.md)
and the [worked cases](protection-vectors.md) refine [ADR 0018](adr-0018-cooperative-protection.md)
and [ADR 0019](adr-0019-protection-work.md). A conforming reference must
produce the specified decisions from the same finalized facts. Values
below are fixed for this revision. They confer no live payment authority.

[ADR 0023](adr-0023-hybrid-archival.md) specifies a further profile,
frozen for Phase 1 by the 1.21 [qualification profile](hybrid-archival.md).
Apply its round, archival and pause rules only under an explicit
successor version. The original 1.18 cases use a
single round, no pause and no fallback. Preserve their original bytes.

[Fixed-function V1](adr-0011-fixed-function-v1.md) retains every type,
signature domain, limit, root, epoch rule and treasury schedule. Reject
successor messages on V1. Never interpret a V1 memo, proposal, receipt
or past validation as a paid assignment. The development runtime and a
commercial release cannot select this accounting by a configuration flag.

## Parameters

| Symbol | Value | Meaning |
| --- | ---: | --- |
| `T` | 5 | Nominal minimum seconds per height for this profile |
| `L` | 17280 | Blocks per consensus epoch |
| `q` | 60 | Seconds per shared slice |
| `H` | 3600 | Seconds per individual cycle |
| `open_until` | 20 | Exclusive opening offset in seconds from slice start |
| `seal_from` | 40 | Inclusive seal offset in seconds from slice start |
| `delivery` | 60 | Seconds after slice end for final proof inclusion |
| `G` | 120 | Seconds after slice end for final dispute resolution |
| `M` | 100 | Weighted units needed to release the entire slice budget |
| `D` | 100 | Accounting subdivisions per raw unit |
| `CUSTODY` | 10 | Base units for one accepted custody job |
| `REPAIR` | 20 | Base units for one accepted repair |
| `AUDIT` | 5 | Base units for one accepted replay |
| `EXECUTION` | 15 | Base units for one accepted execution job |
| `SAMPLE` | 2 | Base units for one accepted sampling job |
| `age` | 60 | Completed slot-index difference for overdue work |
| `lifetime` | 120 | Assignable slices following the trigger slot |
| `period` | 1440 | Slices between recurring demand generations |
| `attempts` | 3 | Maximum reservations per need in a round |
| `demand` | 1024 | Live demand keys including unresolved attempts |
| `lanes` | 8 | Maximum assignments per slice |
| `per_worker` | 2 | Maximum assignments per beneficiary per slice |
| `cycles` | 32 | Outstanding hourly records, including those settling |
| `batch` | 64 | Mandatory payment entries drained per finalized height |

These small limits make exhaustive boundary checks possible. They impose
no minimum device utilization. The CPU task uses a single lane. Five
ordinary repairs and ten custody jobs have equal nominal weight across
slices. The weights are test inputs pending cost studies in 6.4–6.5.
No service has a guaranteed fraction of funds.

## Clock and order of decisions

Let `O` be the immutable positive genesis BFT timestamp and `t` the
[authenticated time](adr-0006-bft-time.md) of a finalized header. Use the
genesis time plus T at height one and the exact parent QC with its
historical set thereafter. [Epochs](adr-0007-epoch-cadence.md)
remain height based. Only verified BFT time closes a time window. No
client clock, device telemetry, predicted block count or unfinalized
submission establishes attendance. Compute times in checked positive
i64 seconds and heights, counters and slot indices in checked u64.
Reject underflow, overflow and any reservation whose last required
deadline cannot be represented. Use integer ceiling division.

```text
slot(t) = floor((t - O) / q)
s(j)    = O + j*q
e(j)    = s(j) + q
start   = O + q*ceil((t_admit - O) / q)
cycle   = [start, start + H)
```

At each height derive the tentative result in this order. Recheck it
before voting, on finalization, import, checkpoint continuation and replay.
Only finalization publishes it. Use parent state and the candidate's
authenticated fields. A trigger derived from this block's completed work
can first feed scheduling at a **later** height. No current block ID,
final QC or result may be its own signing input.

1. Verify the parent QC, time, active rules and any required migration
   before processing this height. In 1.21 first apply any [service
   suspension](adr-0023-hybrid-archival.md#pause-one-faulty-verifier)
   effective here, including on a time jump. Process outstanding
   deadlines strictly before `t` in time order under their original terms.
   Also process the
   exclusive opening and seal bounds equal to `t` before any new opening.
   Finalize missed deadlines against the last eligible records. A jump
   creates no events for empty slots. Use pending indices and arithmetic
   ranges, never a loop over elapsed seconds or every skipped slot.
2. Apply authenticated stops and effective cancellations. A stop takes
   precedence over any same-height request for that beneficiary. Attempt
   required replacements first. Enqueue new and renewal requests, evaluate
   the common queue including these requests, then open this slot if due.
   Use only previously finalized demand. Apply same-height records in
   canonical key order within each class.
3. Process seals, deliveries and eligible disputes. Each refers to an
   earlier finalized height for its prerequisite. A worker derives the
   challenge from an opening assignment only after that block finalizes.
4. Close inclusive deadlines equal to `t` **after** the eligible inputs.
   At an equal timestamp close deliveries, then disputes, then slices,
   then cycles, then compute supplements. Exclusive ends never accept
   an event at equality. Append ready payments and drain the mandatory
   batch. A late record cannot reopen an earlier decision.
5. Run the service discovery pass once on parent facts and cursors,
   excluding keys retired or consumed at this height. Newly discovered
   rows become usable at the next height.

Within ties use ascending slot, demand key, round, attempt, beneficiary and
record identity, comparing numbers numerically and IDs as unsigned
lexicographic bytes. Use the separate funding order below for credits.
Reject extra, conflicting, noncanonical or unmetered records before a vote.
An invalid incoming message alone never cancels work or halts a signer.

## Admission before every hour

The native enrollment path authenticates control of a beneficiary and a
separate work credential under a network-bound, expiring authorization.
It accepts a new beneficiary without an account, purchase, stake, bond,
prepaid fee, full archive or paid withdrawal. Allow only enrollment,
stop, assigned evidence and dispute operations on this bounded path.
Ordinary transfers retain every nonce, balance, fee and lot check.
A first positive whole-unit settlement can create the funded account.

- Retain up to 64 waiting requests for at most 60 seconds each. Admit at
  most eight new requests per height. One request per beneficiary may
  wait. Bind sequence, network, genesis, key, beneficiary, session,
  requested service and size classes and maximum jobs per slice (one or
  two). Device limits and schedules remain local. A repeated request
  cannot extend expiry or change position. Use the accepting header time
  as request time. Set expiry to request time plus 60 seconds for a new
  session and to the adjacent cycle boundary for a renewal. Drop when
  `t > expiry`. Evaluate at equality once and then expire any unmet request.
  Check size, signature and replay protection before retaining it.
  Local throttling never creates a canonical eligibility fact.
- Evaluate waiting requests by finalized request height then beneficiary.
  A continuing worker queues a fresh renewal during the last slice of
  the hour, with the same priority rule as newcomers. It is eligible for
  the immediately following boundary only. Re-evaluate at every height
  up to and including that boundary, before its opening. A renewal
  request can reserve only that adjacent hour. An initial request starts
  at the first aligned boundary at or after **successful** admission.
  No automatic extension. Waiting time gives zero coverage.
- One beneficiary can have one current session and one directly adjacent
  renewal. A stop cancels any pending renewal. No two assigned cycles for
  the beneficiary may overlap, even across key rotation. Record the
  session origin, cycle number and exact bounds. Multiple devices can
  fill distinct assignments under that
  beneficiary. Parallel work cannot add seconds.
- Reserve one compatible, distinct, already open obligation for **each
  of the 60 slices** in increasing slot order. Require a usable service
  verifier, the worker's limits, valid service windows, historical input
  availability, one free lane in each slice, remaining attempt allowance,
  reserved verification and settlement capacity, and funding headroom.
  All 60 reservations succeed atomically or none do. A failed plan moves
  no cursor and consumes no attempt. Skip infeasible requests so that
  another compatible worker can start. Expose the reason for waiting.
- Use the [demand catalogue](protection-services.md). Rotate the class
  search after each choice through CUSTODY, REPAIR, AUDIT, EXECUTION,
  SAMPLE, starting at CUSTODY at genesis. Within the first compatible
  class choose earliest exclusive expiry, oldest trigger, then demand key.
  Commit the next cursor. At opening, allocate any spare lanes as optional
  second jobs in rotating beneficiary order, starting after the last
  optional recipient in sorted order (initially the least beneficiary).
  Respect each offer's maximum job count. Process required replacements
  before additions. Never consume a reserved job twice. Use the same
  service cursor for initial demand, renewals, replacements and optional
  jobs. A reservation must match the offered classes, the job's
  authorized executor or provider when restricted, and the pinned
  policy for the slot. A change to an offer affects only future
  assignments. Never reassign a sealed result to another beneficiary.
- If no renewal succeeds by the boundary, the session ends there. Release
  unused reservations and try again with a fresh start. Show waiting and
  let the worker idle. A gap requires new admission from a fresh boundary.
  Cancel an unstarted renewal on a known gap. A later failure discovered
  in a previous cycle cannot invalidate a separately admitted, already
  started new hour.

A modest CPU may take 60 different due, bounded, one-block AUDIT jobs
from authenticated history. Stream the opening witnesses and assigned
inputs, replay the original rules and produce evidence for each slice.
A downloaded hash, heartbeat or local assertion never passes. Until
6.4 demonstrates a useful, independently checkable CPU service on real
hardware this path is a conformance requirement only. Keep payment
disabled if it cannot be met. Only actual archive custody requires a bond.

## Assignment, coverage and disputes

Each assignment pins the chain, genesis, policy identity, historical
program and input commitments, demand key, attempt, beneficiary, work
key, session, cycle, slice, service, weight, resource caps and deadlines.
The 1.21 binding also pins the round, verifier version and any qualified
equivalent fallback for checking the same evidence and disputes.
After opening finalizes, the qualified service's versioned challenge
generator takes that exact block ID and the assignment tuple. Never
select among QC encodings to change the challenge. The later seal binds
the opening ID. No production generator is authorized by this profile.
Bind the answer to this tuple and to the finalized opening challenge.
Record inclusion height and time for each stage. No worker-provided time
or quantity overrides a verified record.

| Stage for slice `[s,e)` | Accepted times | Required fact |
| --- | --- | --- |
| Open | First finalized block in `[s,s+20)` | Demand still valid, reserved worker and fresh challenge anchored to this opening. No late reservation after opening. |
| Seal | `[s+40,e)` | Signed commitment to the complete answer and its assigned coverage. The opening is final and the work is bound to its challenge. |
| Deliver | Later height than seal, through `e+60` inclusive | Reveal exactly the sealed answer with all bounded, independently verifiable service evidence. |
| Contest | Later height than delivery, through `e+120` inclusive | Objective counterevidence against that delivery, checked under its original predicate. |
| Close | First finalized time at or after `e+120` | Decide once from the eligible record set, including timely equality. |

A valid job must pass **all** stages except that a contest is optional.
Admit at most one seal and one matching delivery per assignment. Check
their identity and predicate before consuming either slot. A retry of
an identical message has no effect. Conflicting or ineligible messages
cannot replace a finalized record or consume its reserved capacity.
The seal fixes the answer before the slice ends. A late delivery can
transport evidence already committed, never add work. An opening and
seal bound service to this slot. They cannot measure wall-clock CPU
utilization. A batch must retain each slot's own challenge, seal, proof
and deadlines. A positive accepted job covers exactly its assigned slice.
A second adds weight only. Missing one of two jobs does not erase the
other. Every one of 60 distinct consecutive slices needs positive coverage.

A dispute identifies the sealed job and a canonical contradiction in
the authenticated inputs, proof, independent retrieval or consumption
record. Recompute the complete objective predicate at inclusion with
the original program. An unsupported claim, invalid witness, duplicate
or late challenge changes nothing. Retain at most one conclusive
refutation per job. A proven contradiction makes that job worth zero.
No majority of reports, operator discretion or automatic timeout victory
can establish a fact. Missing positive evidence at its deadline fails
closed. If verification requires unavailable local data, recover it or
abstain from signing. Do not record a local read failure as a worker
fault. A worker allegation alone cannot trigger a certified divergence.
Use [local reconciliation](../operations/certified-block-alarms.md) only
after the independent local checks required by 3.14.

### Gaps and departures

Before opening, if finalized facts remove a reservation, atomically
substitute the next compatible open job in the **same slot** without
increasing the worker's limits. A cancellation consumes its old attempt.
If none fits, retain the lane and retry at each height through its
opening. Earlier slots remain eligible. Unfilled at opening means a gap.
After opening no new job can backfill elapsed time. An already assigned
second job may still cover the slot. Preserve a timely completed obligation
when later demand disappears. Never credit both the original canceled
job and its replacement.

Record `NETWORK_SHORTFALL` for lost demand without replacement or a
missed network opening, `STOP` for a finalized stop and `NO_EVIDENCE`
for missing or rejected evidence. Record the first cause in the
decision order above without inferring misconduct. A stop at time
`u` admits only slices with `e <= u`. Cancel the current partial
slice even if its seal is already present. Keep accepting timely
evidence and disputes for earlier full slices after a stop.
An explicit stop exactly at cycle end preserves the ending hour. A
reconnect or key change preserves only proven continuity. On a known
unrecoverable gap cancel unstarted work in that cycle and break the
session. A gap becomes known when no assigned job can still qualify.
In 1.21 a suspension that eliminates the last verification path in
an opened slot causes `NETWORK_SHORTFALL` at its effective height.
For an unopened slot try the usual substitution first.
This occurs at failed replacement at opening, the exclusive opening or
seal bound, the inclusive delivery deadline or the final conclusive
refutation of the last candidate. Retain the failed job's demand key
through its own disposition. Use the time the gap becomes known as the
exclusive stop for the affected hour. For example, if a past delivery
fails at second 3,600, a separately covered minute ending at 3,600
still contributes to W. No time rolls over, no earned amount is clawed
back and no automatic debt or penalty arises. Independent custody duties
survive.

## Frozen weights and budgets

Use the time of the header that confirms each specific reservation as
`t_assign`. Compute `age_slots = slot(t_assign) - trigger_slot` from the
finalized trigger slot in the service catalogue. Fix
`weight = base * (2 if age_slots >= 60 else 1)`.
Future reserved time cannot age work early. Each accepted job counts once.
Keep assignment weight through retries of the same submission. A permitted
new attempt takes its own terms but cannot extend its round or create
another paid copy. Only [fresh independent evidence](adr-0023-hybrid-archival.md#a-persistent-need-can-outlive-a-work-round)
can qualify the same persistent need for a further round under 1.21.
Disabled services cannot fill a new lane. Preserve closed results and
apply the pinned suspension rules to unresolved jobs.

The first reservation fixes the slot's policy, target, rate table and
authorization, even if a canceled lane is later reused. All lanes in that
slot use that policy. No reservation can change `O,q,H,D` or charge
two policies for one second. Apply [ADR 0010](adr-0010-protocol-upgrades.md)
at its exact activation height. New, previously unreserved slots use the
active policy. Retain historical verification, open claims, old deadlines,
fractional sources and paid IDs across activation. Reject an upgrade that
cannot preserve them. The monetary schedule remains fixed across service
policy changes. Epoch boundaries never split a personal cycle.

For [ADR 0020](adr-0020-genesis-and-monetary-policy.md#annual-authorization)
use raw units and `Y = 31536000` authenticated seconds from O. A slot
belongs to exactly one year since `Y/q = 525600`. Use `y = 1 + j // 525600`
and `a = (j % 525600)*q`. No compounding.

```text
bps = 300 - 25*(y-1) if y <= 10 else 50
A = floor(2400000000000000 * bps / 10000)
C = floor(A * 50 / 100)
B = floor(C * (a+q) / Y) - floor(C * a / Y)
```

The other category limits use 40% and 10% respectively. Never borrow
them. Reserve B once per slot. Include open obligations in the capacity
test before admission. Reuse the same authorization if an unused
reservation is replaced. At evidence closure retain at most P. If all
lanes were canceled, release the entire reservation. Expire unallocated
amounts without payment, accumulation, treasury credit or burn. Unused
principal stays restricted.

## Eligibility and payment

For each original slot sum accepted weights by beneficiary-cycle before
rounding. `W` includes good, timely covered slices of workers who later
depart. Exclude invalid, canceled, duplicate, partial and late work.
`S` retains only those weights whose corresponding cycle qualified.
A qualifying cycle has all 60 covered slots and no stop before its end.

```text
P       = floor(B * min(W,M) / M)
base_i  = floor(P * D * w_i / W)
final_i = floor(P * D * w_i / S)
extra_i = final_i - base_i
```

If W is zero, skip division and expire B. When `S=0` pay nobody.
Only qualifiers receive either entry. Mark the base ready at the first
height with finalized time at least `cycle_end + G`, after evidence
closure. No need to stay online. Mark the difference ready once W is
final and every contributing cycle has qualified or failed. A failed
cycle's status can be known before its last evidence closes. Wait for
the original slice's own closure before fixing W. Never await a later
entrant. By `s+H+G` every overlapping cycle has ended and its last
evidence cutoff has passed.
If both phases are ready together, record their breakdown in one credit
ordered as base. Skip zero credits. Applying a queued credit is the only
step that can transfer principal or issue a lot.

Use nonnegative checked u64 amounts, sums and counters and exact checked
u128 intermediate products. Check range before narrowing. Since `S<=W`,
`extra_i>=0` and `sum(final_i)<=P*D<=B*D`. Release the division residual
unallocated. Carry only earned fractions by beneficiary. Apply
`(whole,carry) = divmod(old_carry + credit, D)`, consuming oldest sources
first. At most 99 positive subdivision fragments can remain per
beneficiary. Never erase an earned fraction at a restart or policy change.
No provisional credit is spendable, counted in supply or used as stake.

For each positive whole payment consume available protection reserve
principal first. Mint only an authorized remainder. Preserve original
source attribution across years. Apply the [1.19 admission invariant](genesis-funding.md#admission-invariant)
to the complete hour before admitting it, including earlier commitments
and outstanding fractional claims. Commit authorization debit, reserve
debit, any mint, unique output lot, supply delta, receipt, carry and
cursor together under [the finalization transaction](../architecture/storage-and-reload.md#finalized-block-persistence).
A fractional-only entry creates no coin lot. An identity includes network,
rule hash, slot, source authorization, beneficiary, session, cycle and
phase. Combining phases consumes both identities. Replay cannot pay either
again. Protect commitments from any later spending or authorization.

## Settlement and resource bounds

Keep a slot ledger and up to 32 outstanding cycle records. Hold a record
until all linked phases settle or expire. Reserve storage for 60
beneficiary-slot entries per cycle and up to two payment phases per entry.
This bounds open beneficiary-slot rows at 1,920 and ready plus reserved
queue entries at **3,840**. Share slot summaries across workers. Use
indexed expiry and outcome bitmaps. Revalidate evidence at intake and
on dispute. Deadline processing reads recorded results, never all
historical proofs or participants. Retain at most 1,024 live demand
records. Persist paid and consumed identities in authenticated history,
including through bounded, verified checkpoint pages. Never discard an
unresolved obligation to make space.

Order ready entries by readiness height, original slot, authorization
ID, phase (base first), beneficiary, session and cycle. Every finalized
block, including the readiness height, must execute the first
`min(64,ready_count)` entries. Reserve capacity even with no user
traffic. No new entry can jump ahead of an earlier height. From readiness
height h the last entry is due by `h+59` inclusive since
`ceil(3840/64)=60`. This is a bound on finalized blocks. During a halt
there is no wall-clock progress guarantee. Halt admission before exceeding
a queue, page, arithmetic, bandwidth, verification or backing limit.

### Joint capacity check

These are additional successor ceilings, **including framing**. Count
aggregate components individually. All nested records and proofs must
fit their own limits and the total.

| Work per block | Count | Bytes each | Total bytes |
| --- | ---: | ---: | ---: |
| Enrollment, renewal and stop records combined | 16 | 512 | 8192 |
| Answer seals | 8 | 512 | 4096 |
| Deliveries | 16 | 32768 | 524288 |
| Objective disputes | 24 | 1024 | 24576 |
| Credit records | 64 | 256 | 16384 |
| Scheduling and commitment summaries | 1 | 16384 | 16384 |
| **Additional body** | | | **593920** |
| **Additional framed receipts** | | | **65536** |

Reserve at most 65,536 metered units per delivery or dispute, 8,192 per
credit and 2,097,152 for all other protection work together, including
queue maintenance, challenge handling, reservations, authentication and
deadline sweeps. The total cap is `40*65536 + 64*8192 + 2097152 = 5242880`.
Admit only a reviewed service whose worst-case verification fits. A
compressed commitment never exempts its openings from the bounds.
Cap streamed worker input at 8 MiB per job. No worker can force a
validator to download that much as unmetered validation work.

Keep the [joint user and mandatory reserve](adr-0009-resource-fees.md#joint-capacity-invariant)
and [bounded membership and pages](adr-0008-canonical-binary.md#size-limits).
Using the conservative V1 maxima for the reserved case gives
`262144 + 64034 + 593920 = 920098` body bytes,
`920098 + 28080 + 65536 = 1013714` body plus framed receipts, and
`4194304 + 1577278 + 5242880 = 11014462` units. These fit 1,048,576,
2,096,313 and 16,777,216 respectively with two full certificate
reservations. This is a feasibility budget for 2.14, **not** a V1
extension or proof of successor encoding cost. The [2.14 codecs](protection-evidence.md)
keep each record within the per-item sizes above. Re-derive the complete
envelope including successor headers, all other native duties and VM
costs against the actual selected limits before activation. A profile
with only 5,000,000 units cannot accept this reservation. If anything
no longer fits, reject the profile.
Never displace required work or the reserved ordinary transfer.

## Review and blockers

A valid answer can raise W and P below target even when its owner later
fails. With `B=M=100`, A delivering 40 alone earns 40. B contributing 20
before departure can raise A to 60 for their shared slice. This is a
20-unit redistribution benefit and no new underlying demand. The rule
cannot prove that A and B are unrelated. Require the 6.5 analysis and
independent mitigation review before any live use. Also test assignment
fairness, censorship, linked identities, proof costs, replacement failure
and selective exits. No nominal resource count proves service quality.

The Phase 1 review covers only these reference rules. Canonical
[codecs and admission](protection-evidence.md) (2.14), [persistence](protection-persistence.md) (3.21), transport (5.11), real
service and CPU qualification (6.4), custody (6.9), payment implementation
(6.11–6.14), upgrades (7.1), clients (8.8), V2 testing and external
reviews remain separate [roadmap gates](../roadmap.md).
