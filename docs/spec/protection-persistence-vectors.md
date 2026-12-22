# Protection persistence fixture

The [fixture](protection-persistence-vectors.json) exercises the
[3.21 committed state](protection-persistence.md) over 3,402 heights.
The [writer](../../scripts/generate_protection_persistence_vectors.py)
builds every record with the encoders and signers of the
[2.14 writer](../../scripts/generate_protection_evidence_vectors.py), so
it adds no protocol encoding. It states every decision by hand.
Regenerating with `--check` must reproduce the committed file byte for
byte. It needs the Ed25519 package from the [vectors lock](../../tools/python/vectors.lock).

```sh
python scripts/generate_protection_persistence_vectors.py --check
```

The keys, chain and amounts are synthetic. No record authorizes a
payment.

## Contents

| Part | Heights | Records |
| --- | --- | ---: |
| Worker A renews four AUDIT hours, slots 6–245. Worker B shares the second hour on lane 1, so the shared slots credit half a pool each and leave fractional carry. Every slot is assigned, challenged, sealed, delivered, confirmed and closed, then summarized once and credited with one combined credit per worker at each hour's readiness | 59–2,976 | 2,352 |
| Jump of two idle hours, then replays of a retired credit and outcome | 3,000–3,001 | 2 |
| Jump to day 32, then a request naming the retired enrollment and A re-enrolling with sequence 1 | 3,100–3,160 | 2 |
| Jump to day 95, a profile 2 rule active from height 3,350, worker C's enrollment, request and start, a profile 1 assignment past its trigger window, a later round naming a 95-day-old original trigger and a recent assignment | 3,300–3,402 | 6 |

The work holds 300 of each of assignments, challenges, seals,
deliveries, coverage proofs, outcomes and credits, 240 final summaries,
two enrollments, five requests and five starts. Codes: 2,357 ACCEPTED, 3
UNKNOWN_REFERENCE, 1 MALFORMED and 1 OUTSIDE_WINDOW. The `checkpoints`
object names the heights used for restarts: mid-hour 1,152, between
credits 1,537, the last credits 2,976, the three jumps and the final
height 3,402.

## What the store tests check

The [store tests](../../tests/protection/ProtectionStoreTests.cpp) apply
every height from 1, including the 2,188 without records. The plain
gate and the store reach the same decisions, transcript and ledger root.
At most 240 assignments are retained at once and 120 at the last credits,
although 300 were accepted. Of the slot, session, request and identity
tables only the new work after the last jump remains. Receipts and
pending lots stay, and the pending units, lots and fractional carry
match an independent computation from the credits. The largest height
wrote 918 rows and appended 520,512 bytes. Each height stays within 16
rows per record plus 1,024.
