# ADR 0020 — Genesis allocation and long-term funding

**Status.** Design selected for the successor. Qualify it first on an
isolated network with test assets. The [roadmap](../roadmap.md) requires
independent economic review, public testing and Phase 10 approval before
a fresh commercial V2 genesis. This decision changes no running network,
V1 schedule, historical balance or CLI command.

The [1.19 reference rules](genesis-funding.md) freeze the isolated
profile and prove its admission bound for ongoing funding. The
[worked decisions](genesis-funding-vectors.md) and
[normative vectors](genesis-funding-vectors.json) cover the release
clocks, operator checks, funding sources and capacity limits. Roadmap
2.15 fixes the [signed bytes and verification](funding-evidence.md) of
the terms, operator records, manifest, genesis, clocks, coverage tests,
releases, reservations and debits, with [independent vectors](funding-evidence-vectors.md).

## Genesis balance sheet

Create exactly **24,000,000 NODO** once at height zero. Reject either a
shortfall or an excess, including one raw unit. This is the genesis cap
and fixed reference `G` for all budgets. One NODO contains 100,000,000
raw units, so `G = 2,400,000,000,000,000` raw units. The denomination
allows small payments. The coin count alone establishes no market value.

The scale leaves room for small credits even at the long-term rate.
With a fully earned annual protection allocation and one million equal
contributors in every interval, the average per person per hour is
about 4,109.59 raw units in year one and 684.93 from year eleven.
These are division examples. Demand, eligibility, rounding and the
cost of using a small balance still need testing.

| Original holding | Share | NODO | Authority at genesis |
| --- | ---: | ---: | --- |
| Cooperative protection reserve | 50% | 12,000,000 | Native settlement of verified work |
| Validator service reserve | 40% | 9,600,000 | Native settlement of verified consensus duties |
| Creator grant | 5% | 1,200,000 | Locked in full for one named beneficiary |
| Initial validator principal | 4.99% | 1,197,600 | Separate self-owned, locked and slashable stake lots |
| Initial operating balances | 0.01% | 2,400 | Published liquid lots for the initial operators |
| **Total** | **100%** | **24,000,000** | **2,400 immediately spendable** |

The treasury opens at zero. There are no other allocations, private sale
lots, administrative balances or signing rewards. Count each row once.
The two reserves contain **21,600,000 NODO** already in supply. They have
no account key, owner, spending signature, recovery key, allowance, proxy,
administrator or withdrawal method. Their only outgoing transitions are
the two respective, independently verified service payments below.
Neither the creator nor a vote, contract, emergency procedure, migration
or treasury action can move this principal at discretion.

The remaining 5% outside the reserves and creator grant backs the first
votes and makes fee-paying transactions possible in the first user block.
Divide each operator row equally in raw units among the approved independent
initial operators, one validator per operator. Require exact divisibility
and the applicable minimum stake. For example, with 24 operators each gets
49,900 locked and 100 liquid. The liquid lots are ordinary transferable
funds. Publish their owners and test the first deployment and call at the
actual gas limits. Reject a shortfall instead of inserting a fee exemption.

Prove ownership and bind each validator to a unique stake lot under
[ADR 0001](adr-0001-validator-weight.md). Only active, backed stake votes.
Exiting removes weight under the ordinary set rules. Keep the original
bootstrap principal subject to the cumulative time ceiling below, applied
separately to each original lot, in addition to all unbonding and evidence
holds. An exit can stop service under the applicable safety rules while
the principal remains locked.
Cumulative withdrawals cannot exceed either the time ceiling or original
principal less actual slashes. The additional stake coverage test below
applies only to creator credits. Preserve the restriction on every surviving
fragment through splits, rotations, withdrawal requests and upgrades.
Ordinary later deposits remain separate.

## One author can prepare genesis

A single person can assemble the document offline. No joint key generation,
live meeting, group signature over genesis or shared seed is required.
The [operator workflow](../operations/networks-and-data-directory.md#single-author-genesis-for-the-successor)
separates assembly from independent verification and activation.

Pin the network identity, rules, opening time, public operator records,
allocations, creator public key and payout address in the approved manifest.
The creator wallet signs the canonical unsigned manifest under a dedicated
network-bound domain. Derive its beneficiary from that key. Exclude the
signature itself and derived hashes from its signing input. Verify the
signature and the approved manifest digest independently before deriving
the final document identity. Reject a substituted key even if the replacement
signs correctly. Rebuilding the file, initializing a directory, producing
block one or being first to broadcast never creates a second entitlement.

The creator receives no administrative key or founding validator slot.
Exclude the creator and related operators from the initial validator
and operating allocations. Check duplicate credentials in the protocol.
Review common control and operator independence publicly before activation.
Distinct keys alone cannot establish independence. Enforce the qualified
membership floor and the [weighted BFT fault assumption](adr-0002-fault-model-and-quorum.md).
A solo author cannot stand in for independent validators. An incomplete
manifest remains an inert draft.

## Creator release schedule

The grant compensates the original creator once. At launch the wallet has
**zero spendable NODO from the grant**. The grant pays no interest and
creates no continuing percentage of rewards, sales or fees.

- Lock the entire principal for four protocol years. Release nothing on
  the fourth anniversary, including any supposed arrears.
- Then release it automatically in **7,300 daily installments over at least
  20 years**. The first opportunity follows the first complete day after
  the lock. The earliest possible final release is at the end of year 24.
- The fixed beneficiary may receive credits offline. The protocol requires
  no claim, transaction fee or operator action. It never reassigns the grant,
  even after key loss. Back up and test the beneficiary key before approval.

Use a 365-day year `Y = 31,536,000` seconds and a day of 86,400 seconds.
Pin the reviewed launch time. Start the vesting clock at zero at genesis.
For each finalized successor block let `dt` be its authenticated header
time minus the parent's under [ADR 0006](adr-0006-bft-time.md). Enforce
positive, valid time and the qualified signer pacing rules. Add at most
one nominal block interval `T` per finalized block to the clock. Require
`0 < T <= 300` seconds. Freeze the vesting cadence in genesis. Continue
counting day boundaries while any installment remains. Downtime, a
backdated file, a forward timestamp jump, reimport or a local clock
change cannot release a backlog in one block.
Calendar dates can therefore be later than these minimum durations.

Use a second limit for the creator. Let `W` be the smaller of the current
and previous epochs' frozen active stake in raw units. Use the historical
set for the block crossing the day boundary, before any next-epoch update.
Missing required snapshots invalidate verification. At each new post-lock
day boundary test whether
**all creator principal released so far including the next installment**
would fit within one quarter of `W`. This deliberately counts funds even
if already sold. The quarter leaves a margin below the one-third BFT fault
threshold. There is no manual override.

```text
v = parent.v + min(dt, T)
day(v) = floor(max(0, v - 4 * Y) / 86400)
limit(principal, n) = floor(principal * min(n, 7300) / 7300)
bootstrap_time_ceiling = limit(original_stake_lot, day(v))
k = parent.paid_installments
if day(v) > day(parent.v) and k < 7300 and 4 * limit(original_grant, k + 1) <= W
    creator_credit = limit(original_grant, k + 1) - limit(original_grant, k)
    paid_installments = k + 1
otherwise
    creator_credit = 0
    paid_installments = k
```

Use checked wide products and saturating elapsed-time subtraction only at
the indicated lower bound. Check `0 <= k <= min(day(parent.v), 7300)` and
prior credits equal to `limit(original_grant, k)`. Consume the day even on
a failed coverage test. Keep unpaid principal locked and try only the next
installment on a later day. No backlog payment, confiscation or expiry is
permitted. Commit the clock, both cursors, coverage evidence and any lot
movement with its unique receipt atomically. Preserve them across upgrades.
The following example assumes uninterrupted progress and sufficient stake.

| Completed protocol time | Cumulative creator credit | Still locked |
| --- | ---: | ---: |
| 4 years | 0 | 1,200,000 |
| 4 years and 1 day | 164.38356164 | 1,199,835.61643836 |
| 5 years | 60,000 | 1,140,000 |
| 10 years | 360,000 | 840,000 |
| 14 years | 600,000 | 600,000 |
| 24 years | 1,200,000 | 0 |

The 5% grant makes the creator's total compensation explicit. Spreading
it over 20 years caps each full year of releases at **60,000 NODO**, or
**0.25% of genesis**. A single day releases at most 164.38356165 NODO.
The lock limits newly transferable principal. The owner can still save
and sell released coins together. No schedule guarantees liquidity or
price stability. The protocol cannot prevent a private key from changing
hands. The [OpenZeppelin vesting documentation](https://docs.openzeppelin.com/contracts/5.x/api/finance#VestingWallet)
illustrates why a transferable vesting entitlement would weaken a lock.

For example, if active stake stays at 1,197,600 NODO the threshold is
299,400. Installment 1,821 brings the cumulative release to 299,342.46575342.
Installment 1,822 would reach 299,506.84931506 and must wait. Full release
needs at least 4,800,000 active NODO in both snapshots. A persistent
shortfall can leave part locked indefinitely. This check limits exposure
at release time. Later stake withdrawals, linked owners and assets acquired
separately can still concentrate votes. Test these risks independently.

Without this test, 600,000 NODO could be available after 14 years. If the
only other stake were the initial 1,197,600 NODO, staking all 600,000
would give the creator about 33.38% of the resulting voting weight.
Even with the test, compare 60,000 of possible yearly releases with the
actual transferable supply, especially when protection demand is low.

The creator lock and both service reserves cannot fund fees, staking,
votes, collateral, deposits, delegation, VM balances or treasury payments.
Reject changes to the grant, beneficiary, dates and release rate through
all ordinary, privileged and recovery paths. Only released lots have
ordinary owner rights. The creator can perform verified work under the
same rules as anyone else.

## Annual authorization

Use consecutive half-open policy years of `Y` authenticated BFT seconds
from the pinned launch time. These windows govern service funding. The
separate, progress-limited clock above governs genesis locks. Neither
depends on a guessed block count per year. No service accrues during a
halt. Missed intervals expire without a catch-up payment.

For year `y`, starting at 1, use `300 - 25 * (y - 1)` basis points for
years 1 through 10 and 50 basis points from year 11 onward. Branch before
multiplication. Compute `A = floor(G * bps / 10000)` in raw units. Fix
50% of A for protection, 40% for validator duties and 10% for treasury.
The selected numbers divide exactly. All figures below are NODO.

| Year | Maximum rate on G | Total limit | Protection | Validators | Treasury |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 3.00% | 720,000 | 360,000 | 288,000 | 72,000 |
| 2 | 2.75% | 660,000 | 330,000 | 264,000 | 66,000 |
| 3 | 2.50% | 600,000 | 300,000 | 240,000 | 60,000 |
| 4 | 2.25% | 540,000 | 270,000 | 216,000 | 54,000 |
| 5 | 2.00% | 480,000 | 240,000 | 192,000 | 48,000 |
| 6 | 1.75% | 420,000 | 210,000 | 168,000 | 42,000 |
| 7 | 1.50% | 360,000 | 180,000 | 144,000 | 36,000 |
| 8 | 1.25% | 300,000 | 150,000 | 120,000 | 30,000 |
| 9 | 1.00% | 240,000 | 120,000 | 96,000 | 24,000 |
| 10 | 0.75% | 180,000 | 90,000 | 72,000 | 18,000 |
| 11 onward | 0.50% | 120,000 | 60,000 | 48,000 | 12,000 |

For a category limit `C` and offsets `0 <= a <= b <= Y`, allocate
`floor(C * b / Y) - floor(C * a / Y)` to interval `[a,b)`. Partition
at year and policy boundaries. Apply to service slices and validator
duty windows, and use the cumulative elapsed ceiling for treasury funding.
Disallow overlapping authorizations. Exclude missed intervals from each
category. Deduct both settled and outstanding amounts before granting
further authority. Keep the original window's commitments through delayed
evidence, epoch changes and restarts.

### Funding order

1. **Protection.** Use [ADR 0018](adr-0018-cooperative-protection.md) and
   [ADR 0019](adr-0019-protection-work.md) for assignments, full individual
   hours, proportional credit, forfeiture and redistribution. One pool
   covers all five services. Never pay for idle capacity, extra identities,
   unrequested work or an arrival after the interval.
2. **Validators.** Pay from independent finalized evidence of consensus
   duties under the historical participation rules. Stake alone earns
   nothing. The same proof cannot earn both categories.
3. **Treasury.** Fund only approved, timelocked, evidenced needs within
   the elapsed 10% allocation. Cap the outstanding treasury balance at
   72,000 NODO, one first-year allocation. Reserve room for commitments.
   Use a separate authorized mint. Reject unsolicited treasury credits.
   A spend transfers existing treasury lots without restoring mint capacity.
   Neither service reserve funds treasury activity.

For each service, consume its own genesis reserve first. Only the uncovered
part of a valid payment may use fresh issuance. Commit this order before
assignment. Reserve backing for open authorizations, earned fractions and
supplements without counting the same obligation twice. Allocate whole
payments that become ready at the same height by original interval,
authorization ID, credit phase and beneficiary in canonical order within
each service. Order heights by readiness, independently of processing batches.
Do not let a later batch exhaust an earlier reservation. Release expired
backing before computing a shortfall.
Debit available principal once, then mint only the difference under that
original ceiling. Bind fractional carry to the original sources and consume
the oldest earned fractions first. No other category can
use the funds or the mint allowance. Expired allocations never carry over.
Unused reserve principal stays locked for future **independently budgeted**
work. It cannot increase a later ceiling.

For example, with 7 NODO of remaining protection principal and a verified
10 NODO entitlement, transfer 7 and mint 3. With no eligible recipient,
transfer and mint zero. No payment can both release and mint the same unit.
A grant installment consumes existing supply separately from the annual
service budget. Burn 100% of charged fees, including overpayment and any
charged priority component. Unused gas returned to its owner is uncharged.
Burned fees and penalties never authorize extra issuance.

### Long-term bounds

Under full use, the first ten annual limits total 4,500,000 NODO.
Services draw 4,050,000 from reserves and treasury funding can mint at
most 450,000. Thereafter 17,550,000 of service principal covers another
162.5 years at 108,000 per year. At lower demand the corresponding reserve
lasts longer. After exhaustion the continuing authorization still has a
120,000 NODO annual ceiling across all three categories. The schedule
does not compound, depend on external sales or promise a return.

There is no fixed lifetime economic cap. Before accepting obligations,
prove that live supply plus possible new issuance, including outstanding
reservations, fits both the monetary representation and the qualified
validator membership and codec bounds. Count already issued backing once.
Stop new authorizations before exhausting headroom. Preserve funded claims.
A wider representation or new bound requires a reviewed, versioned
transition before the limit. V1's finite-schedule proof cannot justify
the successor's continuing authorization.

## Evidence required before launch

Publish the [lot reconciliation](../economics/coin-lots.md#successor-genesis-and-reserve-audit),
policy hashes, identities, beneficial-control review, vesting progress,
pending obligations and a separate breakdown of total, locked, staked
and transferable balances. Test first-block liquidity, low participation,
concentrated stake, accumulated sales, validator exits, fee burns, cost of
verified work, treasury limits and reserve exhaustion. Report whether the
proposed limits cover security costs under adverse assumptions. Failed
qualification blocks launch. Material parameter changes require a new
review and repeat qualification. A V1 upgrade rehearsal must preserve
existing liabilities without replaying the fresh distribution.
