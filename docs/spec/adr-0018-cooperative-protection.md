# ADR 0018 — Cooperative protection and complete hours

**Status.** Product decision for the successor to the fixed-function
[V1 rules](protocol-v1.md). The [successor specification](cooperative-protection.md)
freezes the Phase 1 reference parameters and [worked vectors](protection-vectors.md).
No live payouts, new V1 wire types or production activation are authorized.
The [evidence codecs](protection-evidence.md) fix the bytes, signing
domains and admission checks for roadmap 2.14 without enabling payment.
See [Proof of Protection](../overview/proof-of-protection.md) for the
participant experience, [ADR 0019](adr-0019-protection-work.md) for
service evidence and [the roadmap](../roadmap.md) for release gates.
The [hybrid archival decision](adr-0023-hybrid-archival.md) applies
the same hourly rules to custodians and temporary helpers. It preserves
closed results, prior credits and the single budget across a service
pause or a later review of unresolved work.

## Decision

Nodo will reward useful, attributable, independently verifiable services
to its own chain. Any capable device may contribute. The basic path must
work on a modest CPU with a new key and zero balance, without validator
stake, prepaid fees, a full archive, dedicated hardware or continuous
operation beyond the hours the participant elects to complete. Local
software enforces resource ceilings. Node count, account count, purchase
price, utilization, uptime declarations and hardware model carry no weight.

Every consecutive **3,600-second cycle** must qualify independently.
An exit after 8 hours and 59 minutes preserves eight hours and forfeits
the entire unfinished ninth hour. No partial time rolls forward. Allocate
the forfeited share only to other qualifying work from the same intervals.
If nobody qualifies, pay nothing for those intervals. Never debit a
settled balance for the loss of a provisional share.

BFT validators remain responsible for finality. Validator membership,
votes, proposer selection, score, staking returns and governance rights
are separate from cooperative protection. Validators may perform ordinary
protection tasks on the same terms. A vote, signature, stake position,
treasury grant or block proposal earns no cooperative credit by itself.
The service needs neither an external customer nor a token price oracle.
External networks would require a separate future decision.

## What counts as work

[ADR 0019](adr-0019-protection-work.md) separates custody and retrieval,
repair, continuous historical audit, execution proofs and publication
sampling. Each service has its own acceptance test. A successful local
audit, matching digest or proof of possession cannot stand in for the
other services.

A versioned task definition must specify the internal demand, assignment,
inputs, challenge, acceptance predicate, coverage rule, integer weight,
deduplication key, deadlines and maximum proof, verification and storage
costs. Check expected demand and verification capacity before every
cycle, including renewal. Defer the start while either is exhausted.
Show that status and release unused resources. A client may decline
work or stop without a debt or a stake penalty.

No generic proof of CPU usage is assumed. An unverified task has zero
payable weight. Require at least one demonstrated
CPU-only task before qualifying the feature. Replication earns additional
credit only for explicitly requested, independently verified copies.
Keep archive bonds and retrieval duties specific to custody. Reward
eligibility cannot authorize pruning.

Bind each assignment and response to the network, rule version, finalized
anchor, task, challenge, participant key, payout beneficiary, session,
cycle and covered intervals. Verify authorization and uniqueness against
canonical state before counting work. Record accepted units, coverage
and actual inclusion height. A receipt must remain verifiable after key
rotation and restart. A relay, contract, dashboard or caller-supplied
counter cannot create units. A bounded native admission path must protect
zero-balance participants without waiving ordinary transaction fees.

## Time and eligibility

Use [authenticated BFT time](adr-0006-bft-time.md) from finalized headers.
Use half-open service intervals. The [reference profile](cooperative-protection.md#parameters)
aligns `q = 60` seconds to the genesis timestamp. It requires an opening
and answer seal inside the slice, delivery by 60 seconds after its end
and final dispute closure at `G = 120` seconds after its end. Both
deadlines include equality. A batch retains the evidence for each slice.
The mandatory settlement queue drains at most 64 entries per finalized
block and guarantees service within 60 such blocks of readiness.

1. A finalized admission identifies a session and the first agreed slice
   boundary `a` at or after admission. Show this start and the next
   deadline. Local application launch cannot backdate either. Allow one
   active session per beneficiary. Devices can contribute distinct work
   to that session. Two devices working in parallel for 30 minutes
   contribute 30 minutes of coverage, never a complete hour.
2. Cycle `k` covers `[a + 3600*k, a + 3600*(k+1))`. Work at the right
   boundary belongs only to the next cycle. Participants can start at
   different offsets. Neither UTC clock hours nor validator epochs restart
   a session. If the next cycle cannot be admitted, end the session at
   the completed boundary. Waiting adds no time. A later admission
   establishes a fresh start. Use checked arithmetic for times and indices.
3. Require verifiable coverage for every slice of a cycle and positive
   accepted work. Coverage is a property of the assigned service. Never
   infer it from a heartbeat, wall clock, block count or one late response.
   A time jump, a chain halt or missing tasks cannot manufacture coverage.
   A resource limit change is harmless while the evidence still qualifies.
   Offer replacement work within the same limits if demand falls away.
   Record a network shortfall separately from a voluntary exit. A genuine
   gap leaves that cycle ineligible in either case.
4. An explicit stop ends the session at the recorded boundary. A genuine
   coverage gap breaks continuity. A reconnect or restart can resume only
   if evidence still covers the same continuous period and arrives by
   the canonical deadline. The inclusion window allows delayed delivery
   of existing proof, never free seconds. Missing evidence at expiry
   disqualifies the incomplete cycle. Start again from a fresh boundary.
5. Finalize work for slice `[s, s+q)` at its published evidence cutoff
   `s+q+G`, using only timely finalized records, including agreed dispute
   outcomes. Include records at the cutoff before
   processing expiry. If the clock skips the cutoff, close against the
   last eligible evidence. Reject later submissions for that slice.
   A participant can qualify at the end of a full hour once its evidence
   closes, even if already offline. A stop exactly at 3,600 seconds
   preserves the hour ending there. Prior completed hours remain intact.

A stopped or expired cycle retains only its verified, timely work for
computing the pool of its original slices. Invalid, duplicate, late or
uncovered work never enters that pool. Unrelated participants joining
after a slice cannot acquire any share of it.

## Reference accounting

### One bounded pool per slice

The successor must commit the budget schedule, work target, cost limits
and task weights to its genesis and subsequent versioned rules. Authorize
protection inside the total monetary limit, alongside any separately
authorized validator or treasury allocation. Do not reuse a validator
budget, divert burned fees or mint a second archival reward. Commit the
source of each slice's budget before work begins. Partition funding
windows deterministically even at a change of policy or cadence. Never
reserve the same raw unit twice. A stalled chain creates no catch-up
allowance for unserved time.

[ADR 0020](adr-0020-genesis-and-monetary-policy.md#funding-order) assigns
50% of the annual limit to this pool. Use protection reserve principal
before any fresh issuance. An expired authorization leaves any unused
principal locked. No future budget grows by the expired amount.

Use [finalized demand](adr-0019-protection-work.md#from-a-finalized-block-to-a-paid-service)
to adjust future service priorities and weights within this pool. A
change in priorities cannot reprice an existing assignment. The choice
of task, the proof of its result and the decision to pay are distinct.
Count the underlying units only once even when several proofs are
combined or passed to another verifier.

Use the following quantities for a single slice. All calculations use
checked integers and full-width intermediate products.

| Symbol | Meaning |
| --- | --- |
| `B` | Maximum authorized amount in raw units for this slice |
| `M` | Positive useful work target fixed before assignment |
| `w_i` | Accepted weighted units for participant-cycle `i` in this slice |
| `W` | Sum of accepted units, including valid service in subsequently incomplete cycles |
| `S` | Sum of units from the cycles that qualify for this slice |
| `D` | Fixed positive number of accounting subdivisions per raw unit |

At evidence close, reserve at most `P = floor(B * min(W, M) / M)`.
With zero work, zero budget or no qualifying recipient, pay zero.
Below target a lone qualifying contributor earns in proportion to useful
work. At or above target the full budget is shared. If all other work
is in incomplete cycles, the sole qualifier receives the entire released
pool. The difference between `B` and `P` expires unpaid.

### Hourly credit and redistribution

First close a participant's own cycle. After each qualifying hour,
credit the basic share for its closed slices. For each such slice use
`base_i = floor(P * D * w_i / W)`. An incomplete cycle receives zero,
including its first 59 minutes. Provisional values cannot be transferred,
staked, spent, used to pay fees or counted in supply.

Then close the overlapping cycles. A participant working in slice
`[s, s+q)` starts the relevant cycle no later than `s`. By
`s+3600+G`, every such cycle has either qualified or expired under
the time rule, assuming finality progresses. Resolve sooner when every
outcome is final. Recompute the eligible denominator for that slice only.

- If `S = 0`, cancel the reservation without payment. Never roll it into a
  different interval or allocate it to a proposer, treasury or future arrival.
- For each qualifier compute `final_i = floor(P * D * w_i / S)` and
  credit only `extra_i = final_i - base_i`. All other cycles receive zero.
  Since `S <= W`, an earned basic share never needs a clawback.
- When all outcomes are known at the hour boundary, combine the two
  entries. Otherwise credit the supplement automatically when ready.
  The participant never needs to stay online for another hour or claim
  with a paid transaction.

For example, A starts at 10:20 and B at 10:50. Only B's work from
10:50 onward can share intervals with A. A completes an hour at 11:20.
If B stops at 11:49, B's 59 minutes earn nothing. A can receive a supplement
for 10:50–11:20 even after stopping at 11:20. The later 29 minutes
go only to qualifiers present then, or expire unpaid. Waiting for
every overlapping hour before paying the basic share would delay payment
to A. Paying the whole provisional amount immediately could spend B's
allocation before eligibility was known.

### Conservation and scaling

For each slice, `sum(base_i + extra_i) <= P * D <= B * D`. Round once
per participant-cycle and slice after aggregating its accepted tasks.
Leave the final division residual unallocated. Keep fractional *earned*
credit by beneficiary in the native ledger. On each credit, add the
previous remainder, pay only whole raw units and persist the new
remainder below `D`. Reserve the fractional obligation against the
original authorization. Preserve it across restarts and later qualified
hours. An abandoned provisional amount can never become rounding credit.

A bounded settlement queue may batch many cycles. Commit the source
intervals, budget authorizations, eligible totals, proof and outcome
roots, payouts, unpaid obligations, residuals and next cursor. Each
credit has a unique identity including chain, rules, beneficiary, cycle,
slice and basic or supplemental phase. Apply each once. Couple every
payment to its reserve debit, any mint and unique lot in the same finalized
transaction. Offline receipt, retries, crashes and reimports must yield
identical credits. No expiry or retry can reopen a finalized allocation.

Settle against authenticated aggregates with independently available
evidence. Bound work per block, proof sizes, pending state, verification
cost, retention and delay. Never scan every participant on each block.
Reserve capacity for progress even without user transactions. Require
recovery of pending hours, fractional obligations and paid identities
from an authenticated checkpoint plus suffix. An upgrade must preserve
open liabilities under the original rules. A contract cannot authorize
the work, change a denominator, transfer a reservation or mint a credit.

## Review and activation

### Accounting checks

With one raw unit per example budget unit and `D = 100`, the following
vectors describe a single slice. Each row uses `B = M = 100`. Amounts in
the last three columns are in raw units, including fractional entitlements
before conversion to spendable whole units.

| Work by participant | Completed cycles | Basic shares | Supplements | Unpaid and unreserved |
| --- | --- | --- | --- | ---: |
| 10 | A | 10 | 0 | 90 |
| 100 | A | 100 | 0 | 0 |
| 100 | None | 0 | 0 | 100 |
| 40, 20 | A | 40, 0 | 20, 0 | 40 |
| 40, 25, 15, 10, 10 | A, B, C | 40, 25, 15, 0, 0 | 10, 6.25, 3.75, 0, 0 | 0 |
| 150, 50 | A, B | 75, 25 | 0, 0 | 0 |
| 100, 100, 100 | A, B, C | 33.33, 33.33, 33.33 | 0, 0, 0 | 0.01 |

The final row pays 99 whole units, reserves 0.99 for the three
beneficiaries and leaves 0.01 unallocated. Check conservation in
subdivisions before comparing whole-unit supply.

### Compatibility and open work

The product decision supersedes the archival payout proposal in
[ADR 0014](adr-0014-bounded-storage-and-proof-of-archival.md) and the
development budget split as future policy. Keep their historical readers,
identifiers, tests and replay behavior. V1 issues to its treasury as
specified. A separate successor devnet with test assets must establish
the design before [V2 qualification](adr-0017-programmable-l1.md).

Before activating the reference accounting, qualify the actual service
proofs, codecs, budget controls and recovery paths against the published
rules and bounds. Independently test assignment
fairness, censorship, selective exits, collusion, splitting work among
keys and rounding. In particular, incomplete work can increase `P` below
target. Quantify whether related participants could unfairly direct that
increase and require a reviewed mitigation before activation. Never count
self-generated demand or assume that distinct keys prove distinct owners.

[Roadmap](../roadmap.md) items 6.4, 6.9, 6.11 and 8.8 cover verification,
implementation and the client. Independent review, public trials and the
commercial release gates remain mandatory.
