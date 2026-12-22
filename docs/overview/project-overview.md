# Project Overview

Nodo is a security-first blockchain protocol foundation written in C++20. Its core design goal is to make important protocol activity measurable, auditable, and rebuildable.

## What Nodo is

Nodo is an experimental blockchain foundation for:

- deterministic state transition;
- verifiable finality;
- evidence-backed validator accountability;
- auditable monetary changes;
- treasury execution with policy and governance evidence;
- rebuildable state from canonical history;
- localnet and testnet-candidate operation.

The [development node](../status.md) runs its own binary protocol.
[Protocol V1](../spec/protocol-v1.md) limits execution to fixed operations
so the project can stabilize voting, coin-lot backing, treasury authorization
and recovery on noncommercial test networks.

The [roadmap](../roadmap.md) requires programmable V2 for commercial launch.
Independent operators must test V2 on a public testnet and external auditors
must review it before the project can approve a fresh mainnet genesis.

## What people will use NODO for

The [payment plan](everyday-payments.md) lets people send funds directly,
collect bills, buy goods and pay for applications. A merchant can verify a
sale without holding a customer's keys or operating a validator. Trading
and escrow are optional applications of the qualified V2 platform.
The [monetary policy](../economics/monetary-policy.md) sets the funding
limits. Trade volume never earns a protocol reward.

[Privacy](../spec/adr-0022-privacy.md) is a product requirement. The wallet
keeps customer records, labels and merchant receipts local by default. Addresses,
amounts and other evidence of a transfer remain public and linkable.

The planned [Proof of Protection](proof-of-protection.md) lets a participant
with a new wallet contribute useful work from a home computer or specialized
equipment. Users control resource limits. Each complete hour qualifies
separately for a share of a bounded budget. BFT validators retain finality
authority. The [work plan](../spec/adr-0019-protection-work.md) gives
priority to recovering history and auditing the state that it produced.
Demand can persist when transaction volume falls. Excess capacity can
stay idle. The [successor design](../spec/adr-0018-cooperative-protection.md)
still needs a verified CPU-only task and an independently audited payment path.

Under the planned [Proof of Archival](../spec/adr-0023-hybrid-archival.md),
archival work shares the protection budget. Bonded custodians keep assigned
history available until a verified handover. Part-time helpers can
recover, deliver or independently check data without taking custody.
Only distinct, assigned and verified work can earn a share. The network
also needs to preserve [the rules and tools for each historical version](../spec/protocol-archive.md)
so an independent operator can audit old blocks offline.

## What Nodo is not yet

Nodo is not yet:

- a production mainnet;
- a finished public blockchain economy;
- a wallet/custody product;
- a legally reviewed treasury system;
- a permissionless production validator network;
- a finalized Proof-of-Protection economic system.

## Design goals

Nodo is built around the following goals:

| Goal | Meaning |
| --- | --- |
| Rebuildable state | A node should be able to rebuild accepted state from genesis and finalized history. |
| Recoverable history | Verify recovery from independent custodians. Track unresolved losses across retries and isolate faults in a service without erasing earned credits. |
| Verifiable finality | Finalized blocks must carry enough evidence to verify quorum and validity. |
| Everyday payments | Verify exact recipient credits and make recovery safe across retries, lost connections and device changes. |
| Privacy by default | Minimize data collection, separate wallet and service roles and explain what public history reveals. |
| Auditable economics | New coins, rewards, burns, fees, penalties, and treasury movements must leave canonical records. |
| Evidence-backed governance | Governance decisions must be reproduced from proposal, vote, tally, decision, and execution records. |
| Accountable validators | Validator rewards and penalties must be tied to deterministic records. |
| Cooperative protection | Reproduce each eligible hour and each redistribution from shared evidence without requiring an initial balance. |
| Safe network evolution | Localnet, testnet, and mainnet must differ by configuration and safety policy, not hidden protocol shortcuts. |

## The central rule

Nodo should never accept important protocol state merely because it appears in a database. The state must be explainable by canonical history.

In simple terms:

```text
history + deterministic rules = accepted state
```

If the state cannot be rebuilt, the node should reject it instead of silently trusting it.
