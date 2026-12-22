# Cooperative protection worked vectors

Use the [reference rules](cooperative-protection.md) and
[service catalogue](protection-services.md). The [55 fixed cases](protection-vectors.json)
contain independently calculated answers. The [standard-library checker](../../scripts/verify_protection_vectors.py)
reads the committed answers, reconstructs attendance and per-slot accounting,
and checks additional scheduling, capacity and backing invariants. It
shares no implementation with the node and never regenerates expectations.
Run from the repository root with Python 3.10 or newer.

These 55 cases cover the 1.18 profile. The [additional decisions for
1.21](adr-0023-hybrid-archival.md#decision-examples-for-qualification)
require separate independent vectors and checks before qualification.

```sh
python -B scripts/verify_protection_vectors.py -v
```

These are isolated decisions over finalized facts. They neither produce
blocks nor supply real service attestations. Offsets below use a translated
origin of zero. Real genesis time is positive. Synthetic inputs may isolate
a cutoff without constructing a chain that reaches it.

## Fixture schema

| Group | Input | Expected |
| --- | --- | --- |
| `cycles` (21) | For each distinct beneficiary, admission and exclusive stop in seconds, positive per-slice aggregate weight and zero-based missing slot indices. All necessary renewals in these arithmetic cases have succeeded. | Per ID, `[qualified_hours, base_subdivisions, extra_subdivisions, paid_raw, carry_subdivisions]`. `pools` gives `[sum_B, sum_P, unpaid_subdivisions]` over slots with positive W, counting P before the S=0 decision. |
| `timing` (17) | `events = [opening, seal, reveal, contest, observation]` in seconds from one slice start. Null means absent. `refutes` is the independently established contradiction predicate. | Final disposition or PENDING before closure. A rejected event contributes no evidence. Same timestamp denotes the same height in this profile. |
| `policies` (5) | First slot reservation height, actual assignment height and finalized trigger slot. Each case is independent. | `[pinned_weight, pinned_target, released_raw]` for a single accepted AUDIT. |
| `budgets` (12) | One-based year and zero-based minute of that year. | Exact raw-unit ceilings `[protection, validator, treasury]` for the interval. The treasury component measures room, never an automatic payment. |

The cycle arithmetic fixtures set `B=M=D=100`. Aggregate weights
are normalized inputs to the distribution function, including artificial
values above the two-job limit. They bypass no scheduler or proof rule.
The CPU example below uses actual profile limits and the annual schedule.

## Individual clocks and forfeiture

With a start at zero and weight 100, each complete eligible hour earns
6,000 raw units under the flat fixture budget. A stop does not revoke
an earlier hour.

| Stop in seconds | Complete slices | Paid hours | Raw payment |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 |
| 900 | 15 | 0 | 0 |
| 3599 | 59 | 0 | 0 |
| 3600 | 60 | 1 | 6000 |
| 3601 | 60 | 1 | 6000 |
| 7199 | 119 | 1 | 6000 |
| 7200 | 120 | 2 | 12000 |
| 32340 | 539 | 8 | 48000 |

If admission occurs at second 1, start is 60. A stop at 3,600 covers
only 59 whole slices. Two parallel devices cannot fill the missing one.
For the gap cases, the answer in slot 58 was sealed but missing at its
delivery cutoff (second 3,600). Slot 59 has already ended. The other
59 valid slices still count in W. With A at weight 40 and B at 60,
only B qualifies. B receives `59*100 + 60 = 5960` raw units. If the
network instead misses opening slot 20 entirely, the gap is known at
second 1,220. Cancel the unstarted remainder. Never assume 59 valid
slots in that earlier failure case.

If slot 20 opens at second 1,200 and only A loses its reservation with
no compatible replacement, B can continue. For the same weights, B gets
`20*100 + 40*60 = 4400`. The 40 later slots have no contribution from A.
If A has a second assignment that still qualifies, that job preserves
the minute with its own weight alone.

### Staggered starts

A covers `[0,3600)` at weight 40. B covers `[1800,5340)` at weight 60.
B stops one minute short. There are 30 A-only, 30 shared and 29 B-only
slots. A earns a base of `60*40 = 2400` raw units and a supplement of
`30*60 = 1800`. The 29 B-only slots have no qualifier. The total released
before eligibility is `30*40 + 30*100 + 29*60 = 5940`. Of 8,900 authorized
raw units 4,200 reach A, zero reach B and 4,700 expire.

A's base is ready at second 3,720 if a block finalizes then. B's stop at
5,340 settles the outstanding eligibility question for all shared slots
if all earlier evidence is closed. A receives the supplement even offline.
A different participant starting at 5,340 has no claim on earlier work.

## Integer rounding and carry

In the five-worker example the first 59 slots have weights 40, 25, 15,
10 and 10. The last two workers leave. In each shared slot `W=100`,
`S=80`, `P=100`. A, B and C receive final shares of 50, 31.25 and
18.75 raw units. The last slot releases only 80, split 40, 25 and 15.
Across the hour the entitlements are 2,990, 1,868.75 and 1,121.25.
Pay 5,979 whole units and keep the two distinct fractional claims.

With three qualified weights of 40, each gets
`floor(100*100*40/120) = 3333` subdivisions per slot. One subdivision
expires per slot. At 60 slots each has 1,999 raw units and 80 subdivisions.
At 120 slots each has 3,999 raw units and 60 subdivisions. Rounding the
entire hour would incorrectly give 2,000 each in hour one.

With weights 20, 40 and 60 where the last worker leaves, the first
worker's shared-slot supplement is `3333 - 1666 = 1667` subdivisions.
Rounding a fresh fraction of the forfeiture would give 1,666. Always
subtract the previously credited floor.

## Evidence, time jumps and renewal

For `[0,60)` the opening at 19 qualifies, at 20 it fails. Accept seals
at 40 or 59. A seal at 60 belongs to neither this seal window nor a
retroactive retry. Delivery at 120 is timely. At 121 it is late.
An objective contradiction at 180 invalidates the job before closure.
At 181 it cannot reopen the job. A report with no verifiable contradiction
does nothing. At 179 the positive result remains provisional.

After delivery at 120 the next finalized time may be 7,200. Close the
old slot from its committed evidence without filling intervening slots.
If the first delivery instead arrives at 7,200 it fails. A skipped opening
has no seal or credit. An admission attempt with only 59 eligible jobs
reserves nothing. A renewal queued at 3,540 can succeed at 3,600 but
cannot start the missed hour at 3,601.

## Policy and funding transitions

The illustrative upgrade has its first active height at
`5*17280 + 1 = 86401`, with the nominal five-second cadence. The
boundary at 86,400 still uses the old program. For this fixture only,
the successor changes AUDIT from 5 to 7 and M from 100 to 80. Use
`B=100` and a slot open for advance reservation, for example 7,201.
A slot first reserved at 86,399 retains 5 and 100 for a new assignment
at 86,401. Newly reserved under the new policy the same ordinary work
releases `floor(100*7/80)=8` instead of 5. Trigger slot 7,140 is exactly
60 slots old at 86,400. Its old weight is 10 even when the proof arrives
under the new verifier. New terms give 14 and a release of 17. These
examples authorize no alternative policy on a live network.

In year one the protection ceiling is 36,000,000,000,000 raw units.
Dividing by 525,600 slots gives first and second ceilings of 68,493,150
and 68,493,151 after cumulative differencing. The last slot of year one
keeps 68,493,151 when paid in year two. The first slot of year two gets
62,785,388. From year eleven the first slot gets 11,415,525. Delayed
payments cannot consume the new year's authority.

### A CPU hour at actual scale

At nominal height 720 (slot 60), take 60 distinct, compatible AUDIT
jobs for heights 658 through 717 inclusive, with prior finalized discovery,
no other compatible demand and an offer of one job per slot. Each trigger is
less than 60 slots old at reservation. Assume all evidence passes for
slots 60 through 119. For both possible year-one ceilings,
`floor(B*5/100)=3424657` raw units. One eligible worker therefore earns
`60*3424657=205479420` raw units under these test assumptions. With
sufficient reserve this is a debit of existing principal and zero issuance.
It is neither a promised rate nor a measurement of CPU performance.

If another valid payment is 10 raw units with 7 of principal available
and 3 of mint authority, transfer 7 and issue 3. With room for only 2,
reject the unfunded authorization. Never publish a partial payment.
A full 3,840-entry backlog drains in 60 finalized blocks including the
first service height. Later arrivals cannot delay that cohort.
