# Successor genesis and funding rules

Roadmap 1.19 freezes this **isolated reference profile** for
[ADR 0020](adr-0020-genesis-and-monetary-policy.md). The
[worked cases](genesis-funding-vectors.md) and
[fixed vectors](genesis-funding-vectors.json) are normative at the
decision and arithmetic level. Use the same outcomes before voting,
at finalization, on import and after a verified checkpoint. Production
parameters, proof systems, encodings, operator identities and a release
still require [qualification](../roadmap.md). No profile switch in V1
can enable this distribution.

## Genesis and operator eligibility

Use raw units throughout. One NODO is 100,000,000 raw units. Both
service principals and all locked funds are in supply at height zero.
Use exactly these origin lots, with globally distinct identifiers.

| Origin | Count | Raw units per lot | Raw units in total |
| --- | ---: | ---: | ---: |
| Protection reserve | 1 | 1200000000000000 | 1200000000000000 |
| Validator reserve | 1 | 960000000000000 | 960000000000000 |
| Creator lock | 1 | 120000000000000 | 120000000000000 |
| Founding stake | 24 | 4990000000000 | 119760000000000 |
| Operating balance | 24 | 10000000000 | 240000000000 |

The total `G = 2400000000000000` is immutable as the funding base.
The treasury, creator's liquid grant, prior mint, burns, claims and
release cursors start at zero. The only liquid funds are the operating
lots. Check each row, role, beneficiary, identifier and amount before
summing. Reject a compensating change between rows, a zero placeholder,
extra lot, second initialization or unassigned remainder. Every accepted
transition maintains the [independent lot identity](../economics/coin-lots.md#successor-genesis-and-reserve-audit).

The following are mandatory for this profile.

1. One author may assemble the public document offline. Pin the approved
   unsigned manifest independently, including chain, genesis time `O`,
   version, rule hash, registry, creator key and derived beneficiary,
   origin lots and restrictions. Authenticate the creator's network-bound
   signature over that exact input. Exclude the signature and resulting
   digests from its input. A valid signature under a substituted key
   fails the independent pin.
2. Require exactly 24 independently approved operators with no shared
   control, creator affiliation, reused owner, operating address,
   validator ID or credentials. Bind each public record, owner proof,
   proof of possession, payout and operating address to the same manifest
   terms and unique lots. Use ascending permanent validator ID. Reject
   cross-operator aliases, role substitution, duplicate lots and test keys
   from another profile. Each operator owns its full stake and operating
   balance. Verify the published control review independently. Key
   uniqueness alone cannot establish independence. Missing approval
   leaves an inert draft.
3. Both operator totals must divide exactly by the approved count.
   Set the minimum active stake `m = 1000000000000` raw units
   (10,000 NODO) for this reference. Each founding position backs
   49,900 NODO of weight. Under [ADR 0002](adr-0002-fault-model-and-quorum.md)
   the initial equal-weight quorum needs 17 signatures. The strict fault
   assumption permits at most seven equally weighted faulty operators.
   Keep ordinary delayed activation, churn, evidence holds and the
   voluntary four-member floor for later sets. The founder receives
   no slot. No protection worker needs this validator stake.
4. The reserves have no owner, key, approval or recovery path. Only
   verified native payments for the matching service can consume each.
   Neither service reserve nor the creator lock can fund fees,
   collateral, a contract, delegation, a governance spend or a vote.
   Check first-block operation costs at
   the actual qualified gas limits before approving the profile. A
   failed deployment or call funding test blocks activation.

## Clocks and restricted principal

Use [authenticated BFT time](adr-0006-bft-time.md) with positive signed
64-bit timestamps, checked differences and signer pacing. The first
block has time `O+T`. Later blocks use the exact historical parent QC.
The [1.18 clock](cooperative-protection.md#parameters) fixes `T = 5`
seconds and `L = 17280` heights per epoch. The nominal cadence is
immutable. Reject `dt = child.time - parent.time < T`. The header clock
drives service intervals and budget years. Use a separate progress clock
for both founding locks, starting with `v=0`. Neither an operating
system clock nor a timestamp supplied by a worker advances either clock.

```text
day_seconds = 86400
Y = 365 * day_seconds
v_next = v + min(dt,T)
day(v) = max(0,v - 4*Y) // day_seconds
limit(p,n) = (p * min(n,7300)) // 7300
```

Persist `v`, the last evaluated day, the creator's paid count `k`
and cumulative credits. Verify the parent against finalized progress
(`v = height*T` for this cadence), `last_day = day(v)`,
`0 <= k <= min(last_day,7300)` and `released = limit(grant,k)`.
Outstanding grant plus released principal must equal the original
grant, even after a sale or burn. Verify the parent history or its
authenticated continuation. A locally consistent pair of forged
counters is insufficient.

Only a new post-lock day and `k < 7300` trigger a coverage test.
For the signing height `h` take `e = (h-1) // L`. Verify both
[historical frozen sets](adr-0003-epoch-validator-sets.md) for `e-1`
and `e`, including their checked active weight totals. The first
opportunity is well after epoch zero. At an epoch boundary use the old
signing set and its predecessor before applying the next set. Missing
required evidence invalidates verification. Never substitute a current
registry, pending stake or a forecast.

```text
next_total = limit(grant,k+1)
covered = 4 * next_total <= min(previous_weight,current_weight)
credit = next_total - released if covered else 0
k_next = k + int(covered)
```

Without a test keep `k` and pay zero. Consume a tested day even on
failure. Never retry it at another height. A later successful day pays
one difference only. Credit the pinned beneficiary automatically, using
the installment number once. There is no fee, arrears, interest, expiry,
redirection or mint. Advance the clock even after the last installment.

For **each original founding stake lot** of principal `p`, sum actual
slashes `s` and cumulative withdrawn principal `w` across all descendants.
Require `0 <= s+w <= p` and `w <= limit(p,day(v))` in the parent.
Apply effective slashes and liability holds before any withdrawal.
The largest further withdrawal is

```text
min(ordinary_mature_unencumbered, min(limit(p,day(v_next)),p-s) - w)
```

A hold on the whole remainder gives zero. Require the ordinary exit,
unbonding and evidence rules independently. A service exit may remove
voting weight while withdrawal remains blocked. Keep surviving units
restricted through rotation, splits, merges, restarts and upgrades.
Later deposits have separate origins. The creator coverage test applies
only to the grant. A slash burns once and never increases a time limit.

## Authorization by interval

Use elapsed seconds `t-O`. For year `y = 1 + (t-O)//Y` take the
following constant integer limits. Branch before multiplying by the
year. For a half-open portion `[a,b)` in that year use offsets with
`0 <= a <= b <= Y`.

```text
bps = 300 - 25*(y-1) if y <= 10 else 50
annual = G * bps // 10000
C_protection = annual * 50 // 100
C_validator  = annual * 40 // 100
C_treasury   = annual * 10 // 100
window(C,a,b) = (C*b)//Y - (C*a)//Y
```

The three percentage products divide exactly. Difference of cumulative
floors makes adjacent windows telescope. Never round an average daily
rate or multiply a prior year's supply. Split at year boundaries.
At an upgrade preserve the entire original authorization for every
reserved interval. New service terms start only with the first
unreserved interval under [1.18](cooperative-protection.md#frozen-weights-and-budgets).
This profile disallows repricing the monetary schedule. A change in
future rates requires a separate version and a disjoint partition.

Key a source by network and genesis, service, original year and covered
interval, with its authorization ID, rule hash and proof commitments.
Check disjointness by **underlying interval within that service**, even
across versions or changed IDs. Consume each opportunity once. Per
source reconcile the original maximum with paid, still encumbered and
expired portions, including fractional subdivisions. A narrower outcome
can only reduce the encumbrance. No unearned remainder can be reassigned
to a later interval. Retain the original year through delayed proof,
settlement, restart and migration.

### Protection

Reserve the whole minute once before its first assignment, including
advance bookings crossing a year. Reuse that authorization for the
other lanes and any replacements. Apply the [complete-hour and
redistribution rules](cooperative-protection.md#eligibility-and-payment)
unchanged. Replace a provisional reservation by its closed pool, then
by earned shares plus any still possible supplements. Keep base and
supplement identities distinct. Never add a payable amount on top of
the same reserved principal. A previously served minute remains tied
to its original authorization when time jumps. Empty minutes expire.

### Validator service

For a positive non-boundary height `h`, reserve the validator allowance
for `[time(h),time(h)+T)` in the transition for `h`, before signing.
The next height cannot start earlier than the right endpoint. Discard
the uncovered tail of any jump. At height `h+1` the only participation
evidence is the exact verified PRECOMMIT QC for `h` under its frozen
set. Count each signer once under [ADR 0013](adr-0013-liveness-accountability.md#deterministic-window).
A boundary's own QC and height zero earn nothing. An invalid parent
certificate invalidates the block. A locally seen vote, proposer score
or stake balance cannot replace a missing signer.

For each year portion of this duty, let `B` be its authorized raw
amount and `W` the full frozen voting weight. A listed signer with
weight `w` earns `(B*w)//W` raw units. Other entries earn zero.
Expire omissions and rounding residue. Since signed weight is at most
`W`, the sum cannot exceed `B`. Do not renormalize over signers.
A missing signer alone proves no misconduct. Suspension is evaluated
separately. These amounts never enter the protection pool.

Fold the duty amounts into one running integer total per permanent ID
for the signing epoch. Commit per-duty source breakdowns in history
and a running commitment per ID. After consuming the last eligible QC,
verify the full `L-1` observations before resetting counters. At the
boundary enqueue only IDs with positive totals, one credit per ID
bound to its frozen owner, epoch authorization and source commitment.
Order by epoch start,
aggregate authorization ID, beneficiary then validator ID. Within a
credit consume source portions by duty height then original year.
Use a separate queue serving one such credit per finalized block,
starting at the boundary. With at most 9,619 entries it drains before
the next boundary (`9619 < L`). Preserve the previous queue and the
new running totals separately. Leave the 64 protection entries per
block intact. Unfunded duties still count for consensus and liveness.

### Treasury

Advance the elapsed treasury ceiling by the differences of floors for
`[parent.time,parent.time+T)` on each finalized transition, including
height one. Ignore `[parent.time+T,child.time)`. Charge a request at
the right endpoint to `y = 1 + (child.time-O-1)//Y`. At exact year
end process the last eligible request against that closing year's
elapsed room before retiring its unused allowance. One second later
only the new year is eligible. Use only the covered portion in y.
No scan over skipped years and no catch-up mint.
For a new positive request `x` in year `y` require both

```text
issued_y + pending_y + x <= eligible_elapsed_y
balance + pending_all_years + x <= 7200000000000
```

Use one previously finalized approval per public milestone, amount,
recipient and evidence commitment. Require a verified deliverable,
unfrozen execution, exact recipient and unconsumed ID. For the test
profile require `decision_epoch+2 <= current_epoch < expiry_epoch`
with the approved expiry fixed before voting. Reject reserved recipients,
self-payment and unsolicited credits. A funding approval does not
authorize a spend by itself. Admit at most one new mint commitment per
height. Process the oldest accepted commitment at the next height,
charging only its source year. Preserve a valid commitment over expiry
of the request window or a change of year. A spending freeze can hold
the resulting balance. Keep accepted funding distinct from unapproved
or expired requests.

Each spend requires its own matching authorization, maturity, evidence,
recipient, freeze and balance checks. Spend only unencumbered lots from
the parent. New funding is unavailable for spending in the mint height.
Cap aggregate spends per epoch at 7,200,000,000,000 raw units in this
profile. Spending frees balance space only. It cannot undo issued or
outstanding amounts charged to a year. The [governance controls](../treasury/treasury-policy.md#successor-treasury-limits)
remain mandatory.

## Canonical settlement

Stage changes against one authenticated parent. Use the following
ordering before publishing a single finalized transition.

1. Validate the pinned profile, parent history, time, liabilities,
   remaining backing and prior receipts. Resolve past expirations in
   [1.18 deadline order](cooperative-protection.md#clock-and-order-of-decisions).
   Account for the parent duty, treasury elapsed room, and any source
   year change. Apply the founder and bootstrap tests with the required
   historical sets. Use the parent supply plus gross mint until all
   authorizations have been checked.
2. Test new commitments in this order against a single provisional
   ledger. Check the current validator duty, protection requests in
   1.18 order, then an eligible treasury request. Order competing
   treasury requests by approval ID. Use the parent treasury balance
   plus all outstanding
   funding before this height's spending. At exact year end retire unused
   treasury room after this step. An expiring window still open
   to evidence at equality cannot release room early. Test every prefix.
3. Finish the 1.18 openings, deliveries, contests and inclusive cutoffs.
   Freeze readiness from finalized facts. Resolve all expired backing
   before debiting a service reserve. Retiring an unearned entitlement
   leaves principal locked. No retroactive admission at this height.
4. Settle protection, validator and previously accepted treasury funding
   in that order. The reserves and queues are independent. For each
   service sort ascending by readiness height, original interval start,
   authorization ID, phase (base 0 before supplement 1), beneficiary,
   then session and cycle or permanent validator ID. Compare numbers
   numerically and identifiers by unsigned bytes. A combined protection
   credit sorts as base and consumes both phases. Use phase 0 for
   validator credits. An earlier readiness height always wins over an
   older service interval discovered later. A batch boundary, restart
   or relay order never changes the order.
5. Reconcile all lot movements, effective slashes and charged fees.
   Burn every charged fee and each effective penalty exactly once.
   Returned unused gas was never charged. A burn frees numerical room
   only from the next height and never creates budget authority.
   Commit restrictions, approvals, source IDs, queues, carry, receipts,
   supply and roots in the [same transaction](../architecture/storage-and-reload.md#finalized-block-persistence).
   A rejected transition publishes nothing.

For a beneficiary's protection entry add its earned subdivisions to
prior carry. Consume oldest earned sources first (readiness and credit
order above), taking whole groups of 100. Leave the remainder, at most
99 subdivisions, attached to the original sources. A raw unit can span
up to 100 sources. Retain every contribution in the funding receipt. The
oldest whole groups consume principal first. A validator credit already
contains whole units and has no fractional carry. For each whole payment
`x` use `p = min(x, remaining_matching_principal)`, then mint `x-p`
under its reserved authority. Create a unique lot and receipt linking
both amounts to the credit and original sources. Consume every identity
once, including entries earning carry alone. Never net a later debt
against an earlier claim. A treasury mint uses its own authorization.

## Capacity proof for ongoing funding

### Membership and amounts

The reference uses checked unsigned 64-bit raw monetary values restricted
to `Amax = 2^63-1`, compatible with the [development amount range](../economics/monetary-policy.md#monetary-values-and-historical-data).
Keep the historical V1 unsigned range and codec separate. All products,
gross counters, cross-source sums and aggregate subdivisions use checked
unsigned 128-bit arithmetic. Check before converting. Use quotient and
remainder for ceiling division. Reject any underflow or unrepresentable
time, deadline, cursor, page, identifier or maturity before reserving.

Let `N=9619` and `m=1000000000000`. Set

```text
C = min(Amax,(N+1)*m - 1) = 9619999999999999
```

For a frozen set of `n` members, at the instant of selection
`n*m <= distinct backed active stake <= live supply <= C`. Thus
`n <= floor(C/m) = 9619`. Recheck stake and ownership independently
at every selection. Later slashing cannot change an old set. Never
truncate an eligible set or admit the next unit at `9620*m`.
Genesis alone permits at most 2,400 such members. The bound covers
adversarial splitting of **all** supply, including eventual withdrawals
and service distributions.

Retain [1.17's field widths](adr-0008-canonical-binary.md#size-limits)
for the membership calculation. A set requires `12 + 109*n` bytes,
or 1,048,483 at N and 1,048,592 at N+1 against 1,048,576. Even the
all-signature certificate takes only `218 + 108*N = 1039070`.
Priority and liveness values take `52 + 52*N = 500240` and
`68 + 52*N = 500256` bytes. Keep new funding data in separate
authenticated pages. These arithmetic bounds assume unchanged layouts.
2.15 must check actual encoded lengths, proof pages and the combined
work and message reserves with 1.18, including all mandatory payouts.
The [2.15 check](funding-evidence.md#encoded-lengths-and-capacity) finds
75 mandatory records of at most 309,078 framed bytes per block, which fit
the receipt limit beside 1.18 and 1.21 but not the body.
A larger entry requires a new proof and a versioned transition.

Positive signed header seconds admit fewer than `2^39` budget years.
Each annual maximum is below `2^47` raw units. Cumulative possible
issuance is below `2^86`, cumulative burns cannot exceed that plus G,
and even their individual totals scaled by 100 fit 128 bits.
Weight products and cumulative floor numerators use two checked
64-bit operands. Never multiply a lifetime counter by elapsed time.
A finite representation does not justify an unbounded promise.

### Admission invariant

For each service `s` keep remaining principal `R_s`, already in live
supply `S`. Keep `H_s` in hundredths of a raw unit. Include all still
possible payments under existing reservations, unsettled whole credits
and earned fractions exactly once. Convert whole validator obligations
to hundredths for this check. Reserve an upper bound even if fractions
held by unrelated recipients never combine. Let `F` be all pending
treasury mint commitments, including earlier years. Let J be zero
at a fresh genesis or the entire unissued historical treasury schedule
still required during an approved rehearsal.

```text
U_s = max(0, ceil(H_s / 100) - R_s)
S + U_protection + U_validator + F + J <= C
```

Check this inequality initially, for each proposed addition and after
every transition. Also require all purpose, interval, reserve, annual,
treasury, execution and queue bounds. The potential mint is pooled
only within its own service. No treasury balance, expected burn,
unreleased grant, unrelated reserve or forecast revenue offsets it.
Do not encumber every future year's unused ceiling.

**Induction.** At genesis `S=G<C` and all obligations are zero.
Converting a reservation to its earned subset or releasing expired
room cannot increase the left side. Paying `x` whole units reduces
`H_s` by `100*x` and `R_s` by `p=min(x,R_s)`. Since
`ceil((H_s-100*x)/100) = ceil(H_s/100)-x` and the original
obligation covers x, `U_s` drops by exactly `x-p`. Live supply
increases by the same amount. A treasury mint exchanges F or J for S
one-for-one under its original schedule. Transfers and lock releases
leave S unchanged. Burns
lower it. New commitments preserve the inequality by the admission
test. This argument covers every payment prefix in any allowed batch.

**Refusal.** At equality a fully backed commitment may still fit.
If any limit would fail, do not open that new duty reservation,
protection hour or treasury authorization. Record the capacity reason.
An hour either reserves all its new slots or none. An unfunded validator
duty has zero reward and remains mandatory for consensus. Never
downgrade an existing claim, discard a fractional source, waive a
receipt or stop finalizing because new issuance is unavailable. A
proposal that includes an over-limit obligation is invalid. An already
inconsistent parent needs verified recovery before signing. Resume new
admissions only when all checks pass. Before changing the stake floor,
layouts or arithmetic widths, prove all prior liabilities fit the new
profile and preserve their exact identities and terms.

## Historical boundary

Select rules from authenticated network and height. Under
[fixed-function V1](state-transitions-v1.md#evidence-and-epoch-work),
retain its finite inclusive issuance ranges, complete-schedule
membership proof, treasury lot identity and single scheduled payment
on the last height of each covered epoch. V1 never runs these clocks,
creates either reserve, pays a validator automatically or grants the
creator a lot. Keep the historical bytes, receipts, votes and roots.

Restoring, importing and upgrading never execute a fresh allocation.
A rehearsal from V1 must explicitly preserve the remaining scheduled
treasury obligations under their original terms and reserve their
full unissued amount separately in the capacity test. Never count them
as successor treasury room or service backing. Refuse an incompatible
migration before activation. A prior successor checkpoint must restore
the exact outstanding books, source order, history and cursors described
above. Only a distinct, approved fresh genesis can create the 51 lots.
The [2.15 codecs](funding-evidence.md) authenticate the records for
tests, and the [3.22 store](funding-persistence.md) persists the books,
their receipts and supply atomically. Live governance and independent
release tests remain open in 6.12–6.14, 7.9, 8.9 and 9C–10.
