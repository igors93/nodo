# Successor protection services

This catalogue is part of the [cooperative protection specification](cooperative-protection.md).
It fixes the demand and evidence predicates for the isolated successor.
The common specification governs admission, deadlines, disputes, scoring
and settlement. [ADR 0019](adr-0019-protection-work.md) explains the
purpose of each service. [ADR 0023](adr-0023-hybrid-archival.md) adds
the 1.21 rules for persistent needs, helper duties, protocol packages
and selective suspension, frozen in the [qualification profile](hybrid-archival.md). The 1.18 profile uses round zero only.
V1 has no such tasks or payments.

## From finalized facts to demand

An **atom** is one authorized result for a specific need. Use the network
and genesis plus the key below as its identity. In the tables, `h` is a
real positive finalized height, `x` an authenticated object identity,
`r` a required replica position and `g` a scheduled generation. Use the
canonical object and position even when the provider, encoding, index
location or transport changes. A row records its immutable source proof,
trigger slot `b`, service, key and any required destination.
Use the [reference parameters](cooperative-protection.md#parameters)
and the checkpoint schedule committed in genesis under
[ADR 0014](adr-0014-bounded-storage-and-proof-of-archival.md#finalized-state-checkpoints).
For the worked cases use a checkpoint every eight positive heights.
Each fixture names its enabled services. The two CPU hours use AUDIT
alone, including at checkpoints.

| Service | Demand key | Finalized trigger |
| --- | --- | --- |
| CUSTODY | `(custody,x,r,g)` | A sealed segment, checkpoint or qualified [protocol package](protocol-archive.md) has an active bonded assignment for position `r`. Schedule its initial check and periodic rechecks. |
| REPAIR | `(repair,x,r,deficit)` | The authenticated inventory changes a required position from independently verified to missing. Bind the first such transition height as `deficit`. Require a designated replacement destination. |
| AUDIT | `(transition,h,g)` | A newly certified block needs independent replay. Later generations request a fresh check of the original block. |
| EXECUTION | `(transition,h,0)` | A scheduled checkpoint height needs a transition proof for the qualified checkpoint verifier. This selects EXECUTION instead of the initial AUDIT at that height when enabled. |
| SAMPLE | `(publication,x)` | First finalized publication of the block's authenticated encoded data and verified coding metadata. One sample set per publication. |

For AUDIT let `b0` be the slot containing the block's finalized header
time. For CUSTODY use the first activation of the object's required
position. Generation zero starts there. For both, generation `g` starts
at `b = b0 + 1440*g`. Only the current generation is discoverable.
Compute it directly as `floor((current_slot-b0)/1440)`. Never enqueue
missed generations after a time jump. A provider change does not restart
the schedule. For the other services `b` is the slot of the triggering
header. EXECUTION and SAMPLE have no automatic renewal. A new REPAIR
requires an intervening independently verified restoration followed by
a distinct finalized loss. A failed request, operator claim, ordinary
provider rotation or local missing file cannot establish that loss.
Use one net finalized inventory outcome per position and height. A
destination change preserves the original deficit. A required position
must exist in the protocol's replication target. A participant cannot
create paid demand by publishing extra encodings, copies, transactions,
proof requests or self-reported outages. The 1.21 profile permits a
new round for the **same** confirmed REPAIR or EXECUTION need only
under [the independent review rule](adr-0023-hybrid-archival.md#a-persistent-need-can-outlive-a-work-round).
Retain the original trigger separately from the round trigger `b`.

### Bounded discovery

Read the finalized parent state. Use the current authenticated header
time for the slot index. At each successor height use the following
eight inspections in order. Ignore nonexistent candidates and height
zero, which has no incoming transition.

1. Inspect the parent's new transition once, choosing its service as above.
2. Inspect the parent's newly published encoded block once.
3. Twice, in this order, inspect one older transition for periodic AUDIT
   (`g > 0`), one assigned position for CUSTODY and one confirmed deficit
   for REPAIR. In 1.21 use the second REPAIR inspection for a due
   persistent review when one exists. Only advance the cursor of
   the search actually performed. Never add a ninth inspection.

The last three searches each persist their own cursor. Use ascending height
for transitions and canonical `(x,r)` order for positions. Start with the
least key, then use the strict successor of the last inspected key, even
after removal of that key. Wrap at the end. Advance on a skip too. An
empty lane performs no work. Freeze each sweep's upper key at entry
and refresh it at wrap so appends cannot starve older entries. No scan
of intervening history is allowed.
These secondary indices and their cursors must reconstruct from finalized
facts. An untrusted local inventory or queue cannot choose the work.

Skip existing or terminal keys, disabled services and commitments that
cannot fit the input and verification limits. Open at most eight new
rows per height and keep at most 1,024 live rows, including reservations
and unresolved attempts. Discoveries become usable at the next height.
A row can serve a slot `j` only for
`b + 1 <= j < b + 121`. Skip a candidate with no remaining assignable
slot. Late discovery preserves the original age and expiry. At capacity
leave the item unassigned, advance the cursor and record a capacity miss.
Recurring lanes can revisit live needs within their original window.
A missed opportunity creates no replacement demand. Expiry forbids
new reservations in that round. Preserve evidence from eligible slots
through its own dispute cutoff. In 1.21 keep unresolved source facts
available for review even when there was no room for a live row.

### Identity and changes

Reserve an OPEN atom for one attempt at a time. Count a reservation as
one of at most three attempts across all signing keys, workers and
versions for that round. The round, challenge, assignment ID, service
label, policy hash, attempt, session, beneficiary and proof packaging never create a new
demand key. A failed or canceled attempt can return to OPEN only after
its outcome is final, while the underlying need remains valid, with
attempts and slots left. Each new attempt requires a fresh binding.
Keep a terminal marker or equivalent authenticated generation frontier
so retirement, checkpoint import and retries cannot reopen a spent key.

Before slot opening, cancel a need and its reservation if it loses its
authorized consumer, the obligation is superseded, or the need is already
satisfied. A change that disqualifies the provider or destination while
the need persists cancels only the attempt, retaining its counter.
Examples include an independently restored position and a publication
withdrawn by a finalized invalid-encoding determination. A replacement
must use a different eligible OPEN atom under the common admission rules.
After opening, judge the original assignment against its pinned context.
In 1.21 this includes the [pause rule](adr-0023-hybrid-archival.md#pause-one-faulty-verifier)
for a still-provisional result.
No administrative cancellation may undo a verified result. If an
independent result already satisfied the same repair before the assigned
delivery, the delivery cannot claim a second repair. Compare finalized
inclusion height and canonical record position. A changed policy alone
never reprices a reservation or removes its historical verifier.

An accepted result consumes the key **even if the worker later forfeits
the hour**. Map every range to its individual height keys. A split,
aggregate or retry must expose the original identities. Reject duplicate
or overlapping components before accepting any part. Combining evidence
does not create a sixth service. No additional independent copies are
payable except the explicitly required replica positions. Separate
publication, custody and repair duties require distinct assigned results.
The same delivery, replay trace or restoration witness cannot earn two
credits under different labels.

### Worked demand cases

| Finalized facts | Decision |
| --- | --- |
| Block 480 reaches a scheduled proof checkpoint in slot 40 with EXECUTION enabled. | Open `(transition,480,0)` once. Slots 41 and 160 are eligible. Slot 161 cannot take a new assignment. A proof for 160 can still close at its own cutoff. |
| A different worker submits AUDIT for the same height and generation or includes it again in an aggregate. | Reject the duplicate. Neither a later rule hash nor forfeiture of the first worker's hour creates another need. |
| The periodic cursor visits block 480 in slot 1,490. | Generation 1 has trigger slot 1,480. A fresh AUDIT can be reserved through 1,600. No missed generations accrue. |
| A replica fails at height 800, changes destinations twice and is restored independently at height 810. | Keep one deficit keyed by 800 and cancel any unopened repair once restored. A new verified loss at 820 has its own key. |
| A participant changes keys after the third failed attempt. | The round is exhausted. Changing keys never admits another round. |

## Evidence for one slot

At the first eligible finalized block in `[s,s+20)`, bind the challenge
to the reserved atom and the finalized anchor. Require the worker's
result commitment in `[s+40,s+60)` and the matching response at a later
height by `s+120` inclusive. Resolve timely disputes by `s+180` inclusive.
An accepted atom covers that one assigned slot only. The seal binds the
complete answer and its input and output commitments. Neither a heartbeat
nor a late reconstruction substitutes for a missing seal.

Verify network, rules, source, demand key, applicable round, attempt, challenge, worker,
beneficiary, session, cycle, slot and deadlines on every result. The
historical verifier must independently establish the assigned contribution
and the following service-specific facts. A worker's own assertion,
signature or publicly known digest is insufficient.

| Service | Required evidence | Limit of that evidence |
| --- | --- | --- |
| CUSTODY | Verify the escrowed bond, active operator and exact replica assignment, the assigned piece bytes and paths to the sealed commitment, and the provider's challenge response under [ADR 0014](adr-0014-bounded-storage-and-proof-of-archival.md#challenges-and-proofs). Before reserving slot `j`, require an independent full recovery of that object from the same assigned provider and position finalized in `[max(0,j-1440),j)`. | A successful check concerns selected pieces on one occasion. Full retrieval, continued retention and physical independence require their own evidence. |
| REPAIR | Authenticate the original object and encoding, length, padding and distinct source indices. Reconstruct canonical bytes, verify the original commitment and stage the designated replacement. Require independent retrieval from the destination and verification of the restored range against original finality before acceptance. | A fragment digest, a staged copy or multiple fragments held by one operator cannot establish a new independent replica. |
| AUDIT | Verify the single-height replay below against authenticated inputs, the historical transition and the opening challenge. Require independent verification of coverage and the claimed outputs. | A valid suffix establishes nothing about execution before the authenticated starting state. A digest comparison cannot show who performed replay. |
| EXECUTION | Verify the exact historical program, previous state, ordered inputs and resulting receipts and state at the assigned height. Verify the certified chain separately. For aggregation require ordered adjacency, continuous roots, parent links and complete, unique component coverage. | A valid transition proof alone cannot identify a worker, prove elapsed CPU use or justify a second reward. Require measured savings over replay including data access before enabling this service. |
| SAMPLE | Verify the selected shares, encoding consistency, inclusion paths, independent delivery evidence and attributable observer check during the assigned window. No supplier payment attaches to this atom. | The observation is probabilistic. It cannot certify execution, permanent storage or successful restoration. Two parties attesting to their own exchange are insufficient. |

A custody job must fit both its underlying obligation's proof window
and its cooperative slot. Reject incompatible reservations. Require an
object-specific verifier for each supported custody format. A segment
answer cannot establish possession of a checkpoint or protocol package.
Use the corresponding recovery predicate for each object type. An
oversized restore or offline build remains an operational obligation.
It cannot be split into billable chunks to evade the per-job limits.
Apply [the helper rules](adr-0023-hybrid-archival.md#who-earns-units)
to suppliers, independent checkers and temporary caches.

For the sampling trial select eight distinct positions uniformly without
replacement from an authenticated population of `n >= 8`, after publication
and assignment. Require responses from at least two independently qualified
operators and independent verification of the delivery. If exactly `w`
positions are unavailable throughout the check and the draw is unbiased,
the probability of missing them all is `C(n-w,8) / C(n,8)`, taking the
numerator as zero when fewer than eight positions remain. For `n=16` and
`w=7` this is `9/12870`. Adaptive disclosure, biased challenges or
correlated sources invalidate the inference about general availability.
Check it against independent restoration trials. A missing qualification
for challenge generation, operator independence or delivery disables pay.

## CPU-only replay

A new beneficiary with zero balance may reserve 60 distinct eligible
AUDIT atoms for the next hour, one per slot. No stake, archival bond,
prepaid fee, paid claim, GPU or full archive is required. A second task
can increase accepted weight without extending coverage. Never publish
device settings or give task code wallet access. Follow
[ADR 0022](adr-0022-privacy.md#protocol-boundaries).

For example, take a qualification fixture with one block every five
seconds, no competing assignments and one permitted job per slot.
Suppose heights 1 through 60 all meet the AUDIT bounds. The last of
these transitions becomes discoverable at height 61. At height 62
(`O+310`) the worker can reserve them for slots 6 through 65 in
ascending order. Trigger slots range from 0 through 5. All 60 jobs
fit their windows and each has weight 5 at reservation. Full coverage
ends at `O+3960`. The last dispute cutoff is `O+4080`. Without
evidence for even one slot the worker does not qualify.

1. For `(h-1,h]`, obtain a verified opening state from genesis or a
   trusted checkpoint and authenticated continuation. Check the exact
   parent root, required state witnesses, header, set transitions,
   signatures and historical PRECOMMIT certificates. A checkpoint digest
   supplied by the worker alone cannot establish the starting state.
2. Replay all transactions and mandatory operations in order under the
   original rules. Reconcile lots, fees, burns, rewards, penalties,
   deposits, treasury movements and supply. Verify receipts, changes and
   roots. At a checkpoint include predecessor, snapshot, archive and
   continuation commitments. At an upgrade verify the boundary rules.
3. Require a challenge-bound, independently verifiable replay result.
   Compare it with independent execution in qualification trials. Route
   discrepancies to local reproduction. A worker report cannot trigger
   [a signing halt](../operations/certified-block-alarms.md), penalty or
   reward. Missing inputs and a locally reproduced certified discrepancy
   have different outcomes.

For each service require at most 8 MiB of streamed task inputs per atom,
512 bytes per seal, 32 KiB per proof delivery and 1 KiB per dispute.
Use the tighter applicable object, transport and verification limits.
If the full obligation cannot fit, skip the assignment. Never truncate
evidence or treat an unverified fragment as complete.

## Activation boundary

Phase 1 positive vectors assume named predicates only to test scheduling
and accounting. No fixture, callback or assumed verifier qualifies real
work. Keep each service disabled for actual credit until its exact
predicate, cost and attribution pass [roadmap](../roadmap.md) 6.4 and
settlement passes 6.11. Custody additionally requires 6.9. Recheck the
services under 9B.4. No task alters consensus authority, releases a
custody obligation or authorizes deletion.
