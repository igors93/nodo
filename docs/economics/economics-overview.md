# Economics Overview

Nodo separates validator consensus from [cooperative protection](../overview/proof-of-protection.md).
Validators lock stake and participate in finality. The proposed rules
let anyone start with zero NODO on any compatible hardware, from a home
computer to specialized equipment. Each operator chooses local resource
limits. A participant who delivers less useful work under a lower limit
receives less weight. Hardware specifications and configured percentages
carry no weight by themselves. The software does not yet pay these rewards.

[Service demand](../spec/adr-0019-protection-work.md) comes from both new
blocks and existing obligations. For example, a missing replica can give
priority to repairs during a quiet period. Once the need is satisfied,
additional copies of the same result earn nothing. A waiting device
uses no protection budget.

## Everyday demand

NODO is the settlement asset for [direct transfers and merchant payments](../overview/everyday-payments.md).
It covers native fees and, under V2, metered contract execution. Eligible
holders use it for stake, deposits and service-specific bonds. The wallet
distinguishes spendable funds from locked principal and pending rewards.

Assess utility through the cost and reliability of real payment flows.
Measure small purchases, receiving a first payment, spending many small
credits and recovery after an interrupted checkout. Report aggregate
results without creating a registry of customer activity. Trading volume,
referrals and self-transfers confer no new rewards. The protocol sets no
exchange rate, price target or promised return.

## Which rules apply?

| Profile | Issuance and eligibility |
| --- | --- |
| Development `nodo/0.18` | The [epoch service](staking-rewards-and-penalties.md#rewards) pays validators from recorded consensus participation and scores. |
| [Protocol V1](../spec/protocol-v1.md) | The genesis schedule authorizes issuance to the treasury. V1 has no automatic protection payouts. |
| [Proposed successor](../spec/adr-0018-cooperative-protection.md) | Independent protectors qualify for each complete hour of verified coverage. Work determines relative shares within the authorized interval budget. |

An implementation must select the rules that governed the finalized
height. A later activation cannot reprice past work or grant retroactive
rewards for old validator records.

## Who can use the genesis funds?

The [successor allocation](../spec/adr-0020-genesis-and-monetary-policy.md#genesis-balance-sheet)
sets a genesis cap of 24 million NODO. The protocol holds 90% for verified
services without a withdrawal key. The creator wallet receives a 5% grant
with [four locked years and at least twenty years of daily releases](../spec/adr-0020-genesis-and-monetary-policy.md#creator-release-schedule).
Low active stake pauses the grant without a catch-up payment.
The other 5% covers initial locked validator principal and 2,400 liquid
NODO for startup. The treasury starts empty.

One author can [assemble genesis offline](../operations/networks-and-data-directory.md#single-author-genesis-for-the-successor).
The author receives no authority over reserves or consensus. Independent
operators verify the allocation before launch.

Of each [annual limit](monetary-policy.md#selected-successor-policy), 50%
supports all protection services, 40% supports verified consensus duties and
10% limits treasury funding. Release existing service principal first.
Only an authorized shortfall or approved treasury funding can grow supply.

## Economic domains

| Area | Runtime evidence | Open work |
| --- | --- | --- |
| [Coin lots](coin-lots.md) | Committed funding and consumption history with per-owner, stake, deposit and treasury checks. | Authenticated snapshot retrieval (5.3) and traceable protection credits (6.11). |
| [Monetary policy](monetary-policy.md) | Block supply delta, full fee burns, historical splits and development emission checks. | Genesis-bound issuance policy, epoch cadence and a receipt-level audit of effective slashes (6.10). |
| [Staking and rewards](staking-rewards-and-penalties.md) | Stake positions, epoch set projection, participation records, scores and penalty ledger. | Conflict classification, retained liability, jail expiry (6.3) and economic analysis. |
| [Cooperative protection](../spec/adr-0018-cooperative-protection.md) | The current runtime has no independent protector ledger. | Evidence, hourly eligibility, redistribution and settlement on the isolated successor network (6.11), then integration under V2 load (9B.4). |
| [Governance](../governance/governance-overview.md) | Proposal state, vote weights and decisions. | Frozen electorate, protocol-controlled thresholds and replay-safe changes. |
| [Treasury](../treasury/treasury-policy.md) | The reserved balance and individual payments reconcile with approved executions. | Destination restrictions (7.7), emergency controls and custody. |

## Core rules

Production acceptance requires traceable balances, authorized issuance,
measurable protection work, justified penalties and governed treasury
movements. The current evidence does not prove all five invariants.

## Current maturity

Before a public network, the [roadmap](../roadmap.md) requires reviewed
genesis supply, epoch length, inflation and reward caps, fees, minimum
validator stake, unbonding periods, penalties, score effects and treasury limits.
[Proof of Archival](../spec/adr-0014-bounded-storage-and-proof-of-archival.md)
has reference calculations. Its provider obligations belong to the
optional archival service in 6.9. A participant can offer computation
without assuming custody of an archive. The live state transition does
not mint archival rewards.

In the [hybrid design](../spec/adr-0023-hybrid-archival.md#who-earns-units)
the assigned worker can earn units for a verified repair. Ordinary
delivery, validation and required independent checks earn no separate
units. A new round retains the original consumption key. A service
pause cannot redirect unused authority or cancel settled claims.
Qualification must cover the cost of serving data and checking recovery
even when there is too little demand for a paid hour.
