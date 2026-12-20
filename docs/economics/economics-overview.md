# Economics Overview

The development node executes transfers, staking, burns, fee settlement,
governance actions, treasury spending, epoch rewards and evidence-driven
penalties. Its policy settings are provisional.

## Economic domains

| Area | Runtime evidence | Open work |
| --- | --- | --- |
| [Coin lots](coin-lots.md) | Committed funding and consumption history with per-owner, stake, deposit and treasury checks. | Safe archival retention and authenticated snapshot retrieval (3.17, 5.3). |
| [Monetary policy](monetary-policy.md) | Block supply delta, full fee burns, historical splits and development emission checks. | Genesis-bound issuance policy, epoch cadence and a receipt-level audit of effective slashes (6.10). |
| [Staking and rewards](staking-rewards-and-penalties.md) | Stake positions, epoch set projection, participation records, scores and penalty ledger. | Conflict classification, retained liability, jail expiry (6.3) and economic analysis. |
| [Governance](../governance/governance-overview.md) | Proposal state, vote weights and decisions. | Frozen electorate, protocol-controlled thresholds and replay-safe changes. |
| [Treasury](../treasury/treasury-policy.md) | The reserved balance and individual payments reconcile with approved executions. | Destination restrictions (7.7), emergency controls and custody. |

## Core rules

Production acceptance requires traceable balances, authorized issuance,
measurable protection work, justified penalties and governed treasury
movements. The current evidence does not prove all five invariants.

## Current maturity

Before a public network, the [roadmap](../roadmap.md) requires reviewed
genesis supply, epoch length, inflation and reward caps, fees, minimum
stake, unbonding periods, penalties, score effects and treasury limits.
[Proof of Archival](../spec/adr-0014-bounded-storage-and-proof-of-archival.md)
has reference calculations. The live state transition does not mint
archival rewards.
