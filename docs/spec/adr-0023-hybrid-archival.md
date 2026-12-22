# ADR 0023 — Hybrid archival service and continuity of protection

**Decision for the isolated successor.** Proof of Archival supplies
evidence for the storage and recovery part of Proof of Protection.
The latter schedules useful work and settles complete individual hours.
BFT validators alone finalize history. The archival service has no
separate issuance, voting weight or power to authorize deletion.

This decision extends [ADR 0014](adr-0014-bounded-storage-and-proof-of-archival.md),
[ADR 0018](adr-0018-cooperative-protection.md) and
[ADR 0019](adr-0019-protection-work.md). It specifies successor behavior
qualified for Phase 1 by [roadmap 1.21](../roadmap.md), which freezes
the [qualification profile](hybrid-archival.md) and its
[worked cases](hybrid-archival-vectors.md). No custody contract,
payment, service pause or new wire type is active on the development
network or V1. Profile 2 of the [evidence codecs](protection-evidence.md)
encodes rounds, pinned verifiers, pauses, packages, handovers and
recovery records under those limits. In validator key specifications, PoP still means **proof
of possession**.

## Two ways to preserve history

| Responsibility | Continuous custodian | Temporary helper |
| --- | --- | --- |
| Entry | Opt in to a specific object and replica position. Escrow a separate bond per position and verify capacity and operator independence. | Offer disk, bandwidth or computation within local limits. No initial balance, stake, archival bond or prepaid fee. |
| Work | Retain the agreed canonical bytes, answer challenges and serve independent recovery tests, including outside paid sessions. | Cache or relay requested data, reconstruct a missing object, or independently replay an assigned transition. |
| Exit | Request handover. Keep serving until the successor and the transfer are independently verified. Ordinary evidence and bond holds still apply. | Stop after the current assignment or leave early under the ordinary hour rule. No continuing replication promise. |
| Retention | Can count once for an object after all custody and recovery requirements pass. | Never counts as a permanent replica, even with a full cache, many keys or a successful delivery. |
| Pay | Verified, assigned service under the common rules. No automatic rent per byte, per bond or per epoch. | Only a distinct, funded and verified assignment. No automatic pay per download, cache hit, signature or hour online. |

The durable inventory covers finalized history, its required evidence,
checkpoints with their recoverable state, and [historical protocol
packages](protocol-archive.md). The ledger records the object, position,
operator, assigned capacity, escrow, term, applicable challenge schedule
and last independent recovery. A local `ARCHIVE` setting does not enroll
a custodian. A `NORMAL` node can help without taking custody.

A departing custodian keeps its obligation during a planned transition.
Stage a candidate with a distinct eligible operator and backing. Check
the complete object at the destination, its commitments and an
independent retrieval before the finalized change of responsibility.
Never count both copies for that position. Only then may the old
position start ordinary release of its remaining bond. Show this
condition before acceptance, including the risk of waiting for a
replacement. A failed or removed provider does not have a veto over
repair. Stop counting it when it ceases to qualify, keep the deficit
visible and retain evidence and outstanding liabilities. Use
[the established fault rules](adr-0014-bounded-storage-and-proof-of-archival.md#outcomes-score-and-penalties).
A missed challenge, loss of connectivity or early end of a paid hour
alone supplies no evidence of fraud.

## Who earns units

Record exactly one executor and beneficiary per paid result before
opening. Apply the [five service predicates](protection-services.md).
A helper can be that executor. No person can create a paid subtask by
calling another machine or requesting a confirmation.

| Work performed | Who bears the cost and what can be credited |
| --- | --- |
| Consensus validation, checking supplied proofs and mandatory state changes | Validators perform these as protocol duties. The separate validator budget follows historical QC participation. Each check earns zero extra protection units. |
| Serving assigned pieces, cooperating with a drill, ordinary relay or confirming one's own storage | Part of the custodian's agreement or ordinary network service. Only an eligible CUSTODY result earns its assigned weight. |
| Reconstructing and delivering an assigned missing replica | The helper or provider named on the one REPAIR assignment earns units only after verified restoration. The destination and its mandatory independent checker gain no second repair credit. |
| Independent replay or publication sampling | A helper may earn the existing AUDIT or SAMPLE units for a separately due, assigned, challenge-bound result. It must answer its own need even if another job disappears. Mere countersigning and duplicate evidence earn zero. |
| Additional independent retrieval or verification needed to accept a job | Require an eligible verifier separate from the claimant, destination and related operators. The verification cost is part of qualification and reserved capacity. No new paid verification chain. If an independent check cannot be obtained, withhold acceptance. |

The network must provision the independent recovery role before relying
on it. Use other qualified operators under explicit service obligations
or independent volunteers. Keep them separate from the parties whose
claim they establish. Validate evidence under the original predicate.
Two participants confirming each other's transfer cannot authorize a
payment. Before assignment, reserve the required check against an
independent operator's declared capacity. Record its duty, conflicts
of interest, evidence and cutoff. A volunteer must explicitly accept.
If that checker becomes unavailable, use an independently qualified
alternate within the original limits or leave the result unverified.
Do not assume free labor when sizing the service. If this overhead
makes a service impractical, leave it disabled until the cost and
independence tests pass.

For example, a household machine can cache authenticated fragments,
reconstruct the assigned missing replica and deliver it to a bonded
replacement. Its one ordinary REPAIR is worth 20 reference units after
independent retrieval and verification. The upload, fragments and
acknowledgements add zero. A different, independently due one-block
AUDIT can earn its own 5 ordinary units. A replay already required by
that repair cannot be sold again. These are work weights, never NODO
prices.

Reserve all paid protection work against the [single protection allowance](genesis-funding.md#protection).
One result can cover only its own minute. Each paid hour needs 60
consecutive covered minutes, possibly across compatible services. A
custodian with one due challenge cannot count it 60 times. If there
is too little work to admit an hour, keep the client waiting. Unpaid
custody duties and urgent safety recovery continue. Long restores may
span many blocks. A task that cannot meet its proof and cost bounds
cannot be billed as a series of artificial one-minute jobs.

## A persistent need can outlive a work round

Track the missing result separately from each attempt to supply it.
A durable need retains the [original demand key](protection-services.md#from-finalized-facts-to-demand)
through all attempts, providers, proof versions and rounds. A round
records a sequence number, the finalized fact admitting it, trigger
slot `b`, expiry, attempt count and outcome. A paid assignment binds
both identities. Only the need key controls single consumption.

1. Round zero uses the existing trigger. Each round allows at most three
   reservations, one unresolved attempt at a time, for slots `b+1`
   through `b+120` inclusive. Exhaustion, expiration or a missed
   discovery window closes new reservations. Finish any live proof and
   dispute under its own cutoff before deciding failure. No fourth
   reservation in a round.
2. On failure retain the unresolved fact, original trigger, final
   disposition, last round and earliest review in an authenticated
   index. Do not enqueue credits for a failed hour. Retain its timely
   accepted weights in `W` and its cycle record until all linked outcomes
   settle or expire. Admission closes at the third reservation or at
   `b+121`, whichever comes first. This includes needs never admitted
   to the live queue. The close slot is the later of admission closure
   and the last attempt's final disposition, if any.
3. For persistent REPAIR or EXECUTION require at least **120 slots**
   after the close slot. Then require a fresh independently verified
   finalized fact at or after that review slot. The cooldown is a
   reference rate limit on paid requests. Immediate retrieval,
   emergency copying and safety alerts never wait for it. No timeout,
   new signer, provider report or local file miss alone reopens work.
4. When a bounded cursor next inspects the eligible fact, recheck the
   current parent state, absence of consumption, service availability,
   resources and any intervening restoration. Authorize at most one
   successor round in canonical order. Its trigger is the slot of that
   admission decision. A review must name the need, last failed round
   and current source commitments. Consume its authorization once. Start
   age at this new trigger for the ordinary weight calculation. Preserve
   cumulative attempts in history. No compounding, catch-up allowance,
   or retroactive reward. Reserve only new work against the applicable
   future slots, never revive an expired funding source.
5. A result accepted at dispute close atomically consumes the need,
   even if its executor later forfeits the hour. Independently satisfied, obsolete
   or superseded needs close without inventing service. If a legitimate
   independent restoration races a delivery, apply finalized height and
   canonical position order. Neither a new round nor a later label can
   spend that key again. Preserve consumed identities through migration,
   checkpoint restore, aggregate proof and replay.

| Original service | Required evidence after a failed round |
| --- | --- |
| REPAIR | Recheck the original deficit against a later finalized inventory and a fresh independent recovery assessment. The required position must still lack a qualifying replica and have a designated replacement. A new deficit ID requires verified restoration followed by a distinct verified loss. |
| EXECUTION | The original checkpoint consumer still requires the exact transition and its authenticated proof registry still lacks a valid result. Verify both against a later finalized state. Keep the same transition key across AUDIT and EXECUTION. |
| CUSTODY | Record the missed generation. Use only a currently due scheduled generation. A verified loss goes to REPAIR. No retroactive possession proof or artificial generation. |
| AUDIT | Preserve the audit gap and inspect the next due scheduled generation. A successful new replay can establish current coverage of the history, never credit the missed period. |
| SAMPLE | The publication window cannot be recreated. Record the gap. A later verified loss may independently require REPAIR. A later download never proves earlier publication. |

Keep the [existing discovery bound](protection-services.md#bounded-discovery).
Index due reviews by earliest review slot and then original key. Use the
second REPAIR inspection for the oldest due persistent need of either
kind, falling back to ordinary REPAIR when no review is due. Advance
past a blocked entry and requeue it for the next slot. Give
the other REPAIR inspection to current deficits. No full-history scan,
extra inspection, extra lane or reserved reward for waiting. Preserve
the source obligation and report lack of capacity when the live work
queue is full. Index persistent obligations when their source fact
finalizes, including those skipped at discovery. Derive review dates
from those records even after a time jump. Retain review metadata with
the authenticated source outside the live queue, with bounded pages
and a resumable cursor. Reserve this space with the underlying obligation
so a later failure can always be recorded.

On review, validators check the checkpoint proof registry directly.
For a repair without a fresh assessment, the review exposes one pending
request to independent recovery operators. Keep it visible until an
eligible assessment finalizes or the need closes. A repeated inspection
cannot create another request or a billable task. If no checker,
destination or capacity is available, report the blocked reason and
continue safety recovery. An initially empty position still requires
provisioning. It cannot simulate a loss to earn REPAIR. No unresolved
need, missing review or inconclusive recovery can count as a replica
or permit deletion.

## Pause one faulty verifier

Require a versioned service registry **before enabling payments**.
Identify each service and verification program by its exact version,
rule hash and declared dependencies. Keep its state and transition
history in finalized state. The following narrow emergency action is a
successor rule that must be reviewed and activated in advance.

- Require a dedicated, network- and genesis-bound pause decision with
  the affected service and verifier, evidence commitment, reason,
  finalized parent anchor, current registry sequence and effective
  height. Require signatures from **strictly more than two thirds**
  of the frozen voting weight for the containing height over that exact
  decision, from at least two distinct qualified validator operators,
  without duplicate weight, and ordinary block finality.
  An ordinary QC alone, an operator toggle, a report or a single key
  cannot authorize a pause. Verify this action without invoking the
  suspected service. Reserve bounded capacity for it before activation.
  Approvals arrive in [batches of at most 128](hybrid-archival.md#pause-decisions)
  between the parent and the effective height, so a supermajority of
  9,619 members never needs one oversized record. Admit at most one
  pause record per height. Include the registry,
  approvals, affected jobs and required replacements in the worst-case
  [capacity review](cooperative-protection.md#settlement-and-resource-bounds).
  Never displace the reserved user transfer or outstanding settlement.
- A decision approved by a batch finalized at height `h` takes effect at
  the start of its signed effective height, which is at least `h+1`,
  before any new deadline processing or admission there. A decision not
  approved by then lapses. Decisions already finalized before the
  effective height stand. Disable the affected verifier
  and only those other predicates that require it and lack a safe
  independent path. Persist the scope and reason. Reject stale,
  duplicate or expanded authorizations. No authority to move money,
  change terms, punish a worker or rewrite history is conferred.
- Continue ordinary transactions, consensus and unaffected work under
  their own checks. An isolated service failure must not stall the
  mandatory settlement queue. If the fault also prevents reliable
  consensus, finality or monetary validation, follow the
  [certified divergence procedure](../operations/certified-block-alarms.md)
  where applicable. Never accept an invalid block to keep moving.

| State at the effective boundary | Required treatment |
| --- | --- |
| New or waiting | Stop affected admissions. Keep waiting or choose unaffected work. No invented coverage. |
| Reserved, not yet open | Replace in the same slot before opening under the same worker limits, resource and budget reservation. If none fits, apply the ordinary network shortfall rule. |
| Open or delivered, outcome still provisional | Use only an independent equivalent verification path already pinned and qualified at assignment. Recheck all evidence and contests with the original deadlines and terms. Without that path, retire the affected provisional job with zero weight and record a network shortfall, preserving evidence. No discretionary approval, new deadline or indefinite freeze. |
| Closed, awaiting hour completion or redistribution | Preserve the closed result, its original weight and timing. Apply ordinary eligibility and overlap rules. An incomplete hour still cannot earn credit. |
| Ready, fractional or paid | Settle valid outstanding amounts exactly once in their existing order. Keep source attribution, remainders, receipts and consumed IDs. No clawback or second payment. |
| Custody, removal or penalty | Continue conservation and serving duties. Withhold reliance on the faulty evidence for replica counts, release, new penalties and pruning. Preserve independent evidence and investigate. No fraud inference from a pause. |

For a lost job in an already opened slot, a second valid assignment
already present may still cover that minute. Record a gap only if no
assigned path can qualify. Use the [original gap rule](cooperative-protection.md#gaps-and-departures)
and preserve earlier complete hours. Keep the original dispute record
until its cutoff, even if the job is ineligible. Expire unearned capacity
under the existing budget rules. A paused service cannot redirect it.
Retain the attempt count and any still-unresolved need. Never invoke
the suspended path to classify a challenge as missed or fraudulent.
Record checks lacking a safe path separately and exclude them from provider
scoring. Restore replica eligibility only from fresh independent
evidence under a qualified path.

No automatic restart. Publish the incident record and replacement
package, reproduce the failure and repair independently, compare
historical replay, verify unresolved obligations and rerun service
qualification. A reviewed, delayed [protocol upgrade](adr-0010-protocol-upgrades.md)
under 7.1 can activate a qualified path for future assignments.
Keep the original verifier for historical reproduction under isolation.
Never reinterpret old decisions with the replacement program.

## Preserve the ability to replay

Treat the [protocol archive](protocol-archive.md) as a continuing
custody obligation alongside the data it interprets. A repository URL
or a hash alone cannot restore a missing specification, dependency or
verifier. Require independent copies and recurring offline reconstruction
without the founding team, a live repository or a package registry.
Missing evidence blocks the affected release or retention decision.
Preserve the [privacy boundaries](payment-privacy.md) for workers,
operators and recovery material.

## Decision examples for qualification

| Scenario | Expected decision |
| --- | --- |
| A repair triggered at slot 40 expires without a live attempt. | Slot 160 is the last assignable slot. Close at 161. Earliest fresh review is 281. If admitted at 282, slots 283–402 are eligible for that same deficit. |
| The third reservation is made in slot 53. Its proof fails conclusively in slot 70. | Slot 190 is the earliest fresh review. An assessment from 189 is insufficient. A verified restoration in 190 closes the need without another assignment. |
| A late answer to the first round arrives after the next starts. | It cannot satisfy a new challenge. A verified independent restoration can close the deficit without crediting that late answer. |
| A helper completes a slice with a verified repair and leaves after 59 minutes of the hour. | Restoration stands and consumes the need. Apply the original forfeiture rule. Never commission that repair again to replace the lost reward. |
| The checker cannot retrieve a staged repair and the destination signs a receipt. | The destination cannot substitute for the checker. No credit or new replica follows. Preserve the deficit. |
| An unproven report arrives, or exactly two thirds sign a pause. | Neither changes service state. A supermajority decision approved at height 900 with effective height 901 first applies at 901. |
| The new height crosses a dispute deadline for a still-provisional proof without a qualified fallback. | The effective pause applies first. Retain the evidence, grant zero provisional weight and resolve any genuine gap. A different proof closed by 900 keeps its prior result. |
| An archive host disappears and three caches remain. | No permanent replica follows from cache count. Retain remaining originals, recover independently, and keep pruning blocked. |
