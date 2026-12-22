# Hybrid archival worked cases

Use the [qualification profile](hybrid-archival.md). The
[132 fixed cases](hybrid-archival-vectors.json) state independently
calculated answers. The [standard-library checker](../../scripts/verify_hybrid_archival_vectors.py)
recomputes each decision from the frozen rules, checks the published
parameters and bounds and never regenerates expectations. It shares no
code with the node or the 1.18 checker. Run from the repository root
with Python 3.10 or newer.

```sh
python -B scripts/verify_hybrid_archival_vectors.py -v
```

These are isolated decisions over finalized facts. Signatures, finality,
operator relations and drill results are preverified fixture facts. The
[1.18 vectors](protection-vectors.md) stay unchanged and keep passing
their own checker. The [2.14 vectors](protection-evidence-vectors.md)
replay the profile 2 rounds and pause batches with signed records.

## Groups

| Group | Count | Input | Expected |
| --- | ---: | --- | --- |
| `rounds` | 8 | Round trigger, reservation slots and final disposition slots | `[admission_close, close_slot, review_slot]` or PENDING while an attempt is open |
| `reviews` | 7 | Earliest review slot, slot of the fresh fact, admission slot | The next assignable window or `null` |
| `repeated` | 2 | Consecutive rounds with their admissions | Review slots and cumulative attempts, or `null` for an early admission |
| `after_failure` | 5 | Service of a failed round | REVIEW, NEXT_GENERATION or GAP |
| `races` | 6 | `[height, record position, kind]` for acceptance, restoration and late answers | Winner and whether a repair credit follows |
| `needs` | 8 | Two attempt descriptions | Whether they share the need key |
| `forfeiture` | 4 | Result and whether the hour qualified | `[consumed, units, need_still_open]` |
| `units` | 6 | Work items of one helper | Units credited |
| `independence` | 7 | Worker, destination, provider and checker operators with groups | Whether the check counts |
| `checks` | 4 | Checker results and a destination receipt | `[disposition, attempts used, need_still_open]` |
| `latency` | 5 | Heights per slot and due entries `[key, due_slot, blocked_slots]` | Admission height per key |
| `pauses` | 14 | Validator set, registry sequence and batches `[height, decision, binding, parent, effective, sequence, approvers]` | Code per batch and decision status `[status, approved_at, effective]` |
| `stages` | 9 | Job stage and fallback at the effective height | Treatment |
| `jumps` | 4 | A pause applying at a height whose time crosses a dispute cutoff | Final disposition |
| `resumption` | 3 | Upgrade activation height and reservation height | Original suspended path or replacement |
| `inventories` | 6 | Package kinds of a version and its migration and cancellation flags | Whether the release qualifies |
| `dependencies` | 4 | Package dependency map and roots | Whether the inventory is closed |
| `windows` | 5 | First package slot and result slot | Recovery window or `null` |
| `positions` | 6 | Copies with operator, group, completeness and state | `[counted, qualified]` |
| `drills` | 7 | Boundary type and drill checks | Whether the drill qualifies |
| `cancellations` | 3 | Activation height and cancellation height | Whether the cancellation is in time |
| `activation` | 9 | Measurement, positions, target, costs, funding and paid hours | Whether activation may proceed |

`bounds` fixes the derived limits: 1,000 due reviews finish by height
999, a million obligations use 128,000,000 bytes, checkers move at most
67,108,864 bytes per slot, a full pause batch takes 13,110 bytes and
9,619 equal members need 6,413 approvals in 51 batches.

## Worked decisions

**Exhaustion and missed discovery.** A REPAIR triggered at slot 40
without an attempt closes at 161 and can be reviewed from 281. Admitted
at 282 it may use slots 283–402. A need missed by discovery at trigger
500 closes at 621 the same way. When the third reservation is made at
slot 53 and its proof fails at 70, the review opens at 190. An
assessment finalized at 189 is insufficient. A proof still open at the
end of the window keeps the round open until its final disposition.

**Repeated failures.** Three rounds starting at 40, 200 and 350 review at
190, 350 and 591 and keep six cumulative attempts. A second round
admitted at 189 is refused.

**Concurrent restoration and forfeiture.** At one height the earlier
record position wins, otherwise the earlier height. A restoration that
wins closes the need without a repair credit. A late answer changes
nothing. A repair accepted in an hour that later fails consumes the need
and earns zero. It is never commissioned again. Workers, versions,
destinations, keys and the AUDIT or EXECUTION label never change a need
key. A later AUDIT generation or a new deficit does.

**Helpers and checkers.** A helper's assigned repair earns 20 units. Its
uploads, fragments and acknowledgements add none. A separately due
AUDIT adds 5. A replay inside the repair adds nothing. Checks, receipts,
countersignatures, cache hits and relays earn nothing. A checker shares
no operator or operator group with the worker, destination or provider.
Without a confirmation the job closes as NO_CHECK, uses its attempt and
leaves the need open.

**Latency.** With twelve heights per slot five due reviews take heights
0–4. A review blocked once returns at the next slot, height 12. A
requeued entry and a newly due one at the same slot follow key order.

**Pauses.** In the base set of 40, 27, 20 and 13 weight units, the 67
units of one operator never approve. Three batches of 40, 20 and 40
approve at the third. Two of three equal members hold exactly two thirds
and do not approve until the third signs. A decision that misses its
effective height lapses. A repeated validator, a second batch at one
height or a second undecided decision for the same binding is refused. A
stale registry sequence, an approved decision and an already paused
binding are stale. A window of 1 or 129 heights or an empty batch is
malformed.

**Stages, jumps and resumption.** At the effective height a provisional
or disputed job closes through a pinned fallback or is SUSPENDED. A
result closed earlier stands and credits settle once. When the effective
height jumps across a dispute cutoff, the pause applies first. A job
reserved at or after a replacement's activation uses it. Earlier jobs
stay suspended.

**Packages and recovery.** A version needs RULES, VERIFIER, REPRODUCTION
and VECTORS, and MIGRATION when its migration hash is nonzero. A
canceled version keeps them. A missing direct or transitive dependency
blocks qualification. With the first binding at slot 1,000, slot 130,599
is in window 0 and slot 130,600 in window 1. Related operators, offline
exports, partial copies and missed retrievals add no permanent position.
A drill with one build, a missing migration check, a failed vector or
only a suffix fails. A cancellation for activation 2,592 must finalize
by 2,590.

**Activation.** Funding front-loaded to cover four windows passes.
Back-loaded funding, a one-unit shortfall, unmeasured costs, two
positions or fewer than the target fail. Paid hours never count.
