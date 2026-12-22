# Hybrid archival qualification profile

**Scope.** Roadmap 1.21 reviews [ADR 0023](adr-0023-hybrid-archival.md)
and the [protocol archive](protocol-archive.md) against the 1.17–1.20
rules and freezes the values below for profile 2 of the
[protection evidence codecs](protection-evidence.md) (`0x5002`). The
[worked cases](hybrid-archival-vectors.md) and their independent checker
exercise every rule. The [1.18 profile](cooperative-protection.md), its
[55 vectors](protection-vectors.md) and every V1 byte, type, domain and
schedule stay unchanged. This profile authorizes no activation, custody
contract, payment, pause or deletion.

## Review against 1.17–1.20

| Rule set | Finding | Frozen treatment |
| --- | --- | --- |
| 1.17 bounded membership and pages | ADR 0023 asked for signatures from more than two thirds of a set of up to 9,619 members in one record. With equal weights that needs 6,413 Ed25519 approvals, about 641 KB, which cannot share a block with the 1.18 protection reservation. | Approvals accumulate in [bounded batches](#pause-decisions) of 128 over at most 127 heights. Index pages hold 64 entries. |
| 1.18 cooperative protection | Persistent needs, helpers and pauses reuse the hour, slice, attempt and budget rules unchanged. The joint capacity table stays as published. | A [separate reservation](#capacity-storage-and-overhead) covers pause batches and reviews. |
| 1.19 funding | Continuous custody outside paid hours has no funding source in the protection allowance. | [Activation requires](#activation-and-continuous-custody) committed continuity funding from an authorized source, not paid hours. |
| 1.20 payments and privacy | Recovery material and operator records follow the existing privacy boundaries. | Packages hold public verification material only. |

## Parameters

| Symbol | Value | Meaning |
| --- | ---: | --- |
| `attempts` | 3 | Reservations per need and round, one unresolved at a time |
| `lifetime` | 120 | Assignable slots after a round trigger `b`: `b+1` through `b+120` |
| `cooldown` | 120 | Slots after the close slot before a review |
| `reviews` | 1 | Persistent reviews per height, in the second REPAIR inspection |
| `record` | 128 | Bytes reserved per persistent obligation |
| `page` | 64 | Review or archive index entries per authenticated page |
| `batch` | 128 | Approvals per pause record |
| `pause_bytes` | 16384 | Byte cap of a pause record |
| `pause_units` | 524288 | Metered units reserved per height for pause approvals, 4,096 each |
| `pause_window` | 2–128 | `effective_height - parent_height` |
| `window` | 129600 | Slices per archive recovery window (90 days) |
| `builds` | 2 | Independent offline builds and replays per package and window |
| `horizon` | 4 | Recovery windows of continuity funding required at activation |

## Persistent needs and rounds

A need keeps its [key](protection-services.md#from-finalized-facts-to-demand)
through every attempt, worker, service label, policy and version. For
round `r` with trigger `b_r` (`b_0` is the original trigger):

```text
admission_close = slot of the third reservation, or b_r + 121 if fewer
close_slot      = max(admission_close, slot of the last final disposition)
review_slot     = close_slot + 120
b_(r+1)         = admission slot of the review, at least review_slot and
                  at least the slot of a fresh independently verified fact
```

- A round whose last attempt is still open has no close slot until that
  attempt's final disposition. A late answer to an earlier round can never
  satisfy a later challenge.
- A need missed by discovery or refused for lack of live rows closes at
  `b_r + 121` like a round without attempts. Its review metadata is
  indexed when the source fact finalizes.
- Only REPAIR and EXECUTION can review. CUSTODY and AUDIT wait for the
  next scheduled generation. SAMPLE records a gap. A verified loss after
  a failed custody or sample goes to REPAIR as a new deficit.
- A time jump creates no attempts, generations or review slots. Windows
  and dates are recomputed from recorded slots by division.
- An upgrade keeps the need, its rounds, attempts and consumption. A round
  admitted after an upgrade uses the slot policy pinned for its own
  assignments.
- An accepted result consumes the need at its dispute close even if its
  worker forfeits the hour. An independent restoration closes it without
  credit. When both are finalized, the earlier finalized height and then
  the earlier canonical record position decides. The other one earns no
  repair credit and can never reopen the need.

## Review index and latency

The index orders due reviews by earliest review slot, then need key. At
each height the second REPAIR inspection takes the first entry due at the
current slot. A blocked entry, whose checker, destination or live row is
unavailable, uses that inspection, reports its reason and is requeued for
the next slot. No entry is skipped and no inspection is added. Without
blocking, the `i`-th of `N` entries due at height `h` is admitted at
`h + i - 1`, so `N` due reviews finish within `N` heights. Each blocked
retry delays an entry by at least one slot. A newly due entry never
precedes one due earlier.

## Helpers, checkers and independence

| Work | Units | Rule |
| --- | ---: | --- |
| Assigned REPAIR verified by restoration | 20 | Once, to the one executor named before opening |
| Separately due and assigned AUDIT | 5 | Its own need and challenge |
| Assigned CUSTODY generation | 10 | Only for an active bonded position |
| Upload, fragment, relay, cache hit or acknowledgement | 0 | Ordinary service or part of the assigned job |
| Replay already required by a repair | 0 | Not sold again |
| Independent check, destination receipt or countersignature | 0 | Cost reserved as qualification capacity |

A check counts only from the checker reserved before assignment against
declared capacity. Its operator must differ from the operators of the
worker, destination and provider and belong to none of their declared
operator groups, so two related operators cannot confirm each other. A
missing or unverifiable check closes the job as NO_CHECK with zero weight.
The attempt is consumed, the need stays unresolved and the destination
cannot substitute. Another checker requires a new attempt within the
round's remaining attempts. A temporary cache never counts as a
permanent replica.

## Capacity, storage and overhead

This reservation adds to the [1.18 joint capacity check](cooperative-protection.md#joint-capacity-check),
whose six rows stay unchanged.

| Quantity | Value |
| --- | ---: |
| 1.18 additional body | 593,920 bytes |
| Pause batch | 16,384 bytes |
| Body with conservative V1 maxima | 262,144 + 64,034 + 610,304 = 936,482 of 1,048,576 |
| Body plus framed receipts | 936,482 + 28,080 + 65,536 = 1,030,098 of 2,096,313 |
| Units | 11,014,462 + 524,288 = 11,538,750 of 16,777,216 |
| Reviews per height | 1, within the 2,097,152 units for other protection work |

A persistent obligation reserves 128 bytes when its source fact finalizes,
in pages of 64 entries under an authenticated root. `N` obligations use
`128 N` bytes, bounded by the required positions and checkpoint
transitions. Each accepted REPAIR or CUSTODY job needs one independent
retrieval of at most 8 MiB, so checkers must provision at most
`8 lanes * 8388608 = 67108864` bytes per slot. These bounds hold under
any sustained deficit. The work waits rather than exceeding them.

## Pause decisions

A pause record carries the decision fields of the [codec](protection-evidence.md#record-schemas)
and 1–128 approvals. Every batch of one decision repeats the same
preimage, which identifies it as `H("PROT/PAUSE-DECISION", preimage)`.

- The parent is a finalized header, `2 <= effective_height -
  parent_height <= 128` and batches are included strictly between them.
  Approvals use the frozen set of `parent_height + 1`.
- One pause record per height. One undecided decision per verifier
  binding. A batch with a validator already counted for the decision is
  refused.
- The decision is approved when the counted weight times three exceeds
  twice the total weight and at least two operators approved. Exactly two
  thirds is not enough. Approval increments the registry sequence, so
  each batch names the current sequence plus one. A smaller sequence is
  stale and a larger one inconsistent. Batches after approval are stale.
- An approved decision takes effect at the start of its effective height,
  before any deadline or admission there, including when that height's
  time jumps across cutoffs. A decision not approved by then lapses.
- With equal weights 9,619 members need 6,413 approvals in 51 batches,
  within the 127 collection heights.

| State at the effective height | Treatment |
| --- | --- |
| New or waiting | No admission through the paused binding |
| Reserved, not opened | Same-slot replacement, else network shortfall |
| Opened or delivered, still provisional | Close through the pinned fallback, else SUSPENDED with zero weight |
| Pending dispute | Kept until its cutoff and judged only through the fallback. Never a fraud finding |
| Closed before the effective height | Stands with its weight |
| Ready, fractional or paid credit | Settles exactly once in its order |
| Custody, removal or penalty | Serving continues. No reliance on the paused evidence |

Nothing restarts automatically. A reviewed upgrade under ADR 0010 can
pin a qualified replacement for assignments reserved at or after its
activation. Earlier jobs keep their original verifier for replay.

## Protocol packages and recovery

- Each activated or canceled version keeps RULES, VERIFIER, REPRODUCTION
  and VECTORS packages, plus MIGRATION when its migration hash is nonzero.
  Every dependency must be present in the inventory. A missing package or
  dependency blocks the release.
- A result in slice `j >= b` belongs to window `(j - b) // 129600`. The
  upper bound starts the next window.
- Each window needs an independent full retrieval from every permanent
  position and two independent offline builds and replays per package.
  At least `max(3, target)` complete copies under distinct independent
  operators count. An offline export or a union of partial caches adds
  none. A missed retrieval uncounts the position until a fresh recovery.
  Missed builds block release qualification until repeated. Nothing is
  backfilled.
- An offline drill recomputes the manifest commitments and rule hash,
  rebuilds both verifiers reproducibly, passes every vector and replays
  the activation boundary and a rotating range. Genesis starts at height
  zero, an upgrade checks the old parent certificate and the migration
  and a cancellation checks continued use of the old rules. A suffix
  alone qualifies nothing.
- Lost support for a scheduled activation at `A` needs a governed
  cancellation finalized by `A - 2`.

## Activation and continuous custody

Activation of custody, helpers or pauses requires evidence for every
object class:

- measured custody cost per window from the 6.9 trials;
- at least `max(3, target)` independent permanent positions;
- committed continuity funding per window from an authorized source,
  excluding validator funds, burned fees and issuance beyond the
  protection allowance.

Paid hours add nothing to the test. For each of the first four windows,
cumulative funding must reach cumulative cost, with equality accepted.
Missing evidence, too few positions or a shortfall in any prefix rejects
activation.

## Effect on profile 2

Profile 2 adopts these limits. Its pause record now carries 1–128
approvals and a window of 2–128 heights. All other profile 2 bytes are
unchanged. After this review a change to profile 2 requires a new
profile number.
