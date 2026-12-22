# Glossary

| Term | Meaning |
| --- | --- |
| Block | A candidate unit of ordered transactions and protocol records. |
| Finalized block | A block accepted by the protocol with enough consensus evidence to be persisted as canonical history. |
| Quorum certificate | An aggregate over votes for a block at one height, round and step with strictly more than two thirds of the weight. PREVOTE justifies a proposal and PRECOMMIT certifies finality. |
| PREVOTE | First voting phase used to signal support for a candidate block. |
| PRECOMMIT | Final voting phase used to form finality evidence. |
| Validator | An active set member. The development runtime uses BLS consensus keys and separate Ed25519 peer identities. V1 specifies Ed25519 consensus signatures. |
| Proof of Protection | [Proposed native accounting](../spec/adr-0018-cooperative-protection.md) for useful, verified work on Nodo. BFT determines finality. |
| Protector | A participant contributing confirmed work under user-selected resource limits. Basic participation requires no initial balance or validator stake. |
| Protection assignment | A request for a specific [service](../spec/adr-0019-protection-work.md) with a purpose, input commitments, deadline, evidence requirement and maximum credit. |
| Persistent need | A missing replica or required checkpoint transition proof that still lacks a verified result. [Further rounds](../spec/adr-0023-hybrid-archival.md#a-persistent-need-can-outlive-a-work-round) retain one original identity and at most one accepted result. |
| Historical audit | Independent replay of a specified range from authenticated state under the rules in effect at each height. |
| Execution proof | Evidence that a specified computation maps committed inputs to outputs. Payment also requires an authorized assignment and coverage. |
| Retrievability | The ability to recover committed data under stated assumptions. Nodo also requires independent restore tests. |
| Data availability sampling | Checking a subset of published shares to gain probabilistic evidence about availability during a specified window. |
| Protection cycle | An individual period of 3,600 seconds of verified service in finalized time. Each hour must qualify independently. |
| Protection slice | A short shared interval for measuring work and distributing one bounded allocation among eligible cycles. |
| Redistribution | A supplement to the qualified participants in the original slice when another cycle fails to complete. With no qualifiers, the allocation expires unpaid. |
| Service reserve | [Successor genesis principal](../spec/adr-0020-genesis-and-monetary-policy.md) usable only by the protocol for earned payments in one category. It has no withdrawal key. |
| Creator grant | A single genesis allocation with a fixed beneficiary, a four-year lock and 7,300 daily installments subject to active stake coverage. |
| Payment request | A signed off-chain instruction describing one expected payment. Only the spending wallet can authorize a debit. |
| Payment proof | Evidence connecting the exact transfer and recipient credit to a trusted finalized block. |
| Merchant receipt | Optional off-chain acknowledgment of an order. The customer can verify the payment separately. |
| Pseudonymous transfer | A public transfer identified by accounts. Observers may link activity through timing, amounts and lot history. |
| Proof of Archival | [Evidence of retention](../spec/adr-0014-bounded-storage-and-proof-of-archival.md) combined with independent recovery checks for [cooperative protection](../spec/adr-0023-hybrid-archival.md). A spot check alone cannot establish full recovery. |
| Custodian | A bonded operator responsible for a recoverable replica until verified handover. Temporary helpers have no ongoing custody duty. |
| Protocol archive | [Historical rules and verification tools](../spec/protocol-archive.md) needed to reproduce each version offline alongside authenticated chain data. |
| Observer | A peer that runs without a consensus signer. Its RPC views still show the chain’s validators. |
| Validator weight | Linear voting power from the frozen set for a height. Genesis weight comes from [distinct locked stake lots](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations). |
| Coin lot | An identified amount with an owner and funding source. The [committed ledger](../economics/coin-lots.md) tracks consumption and reconciles spendable, locked and reserved amounts. |
| Ledger record | Canonical record describing economic movement or protocol accounting. |
| State root | Deterministic commitment to the protocol state after execution. |
| Manifest | Versioned data-directory file recording chain identity and latest finalized state. |
| Treasury execution evidence | Records used to audit treasury execution. [Current checks](../treasury/treasury-execution-evidence.md) leave open questions about policy and authorization. |
| Governance lifecycle | Proposal, voting, tally, decision, execution, and audit records for governance activity. |
| Slashing evidence | Canonical evidence of validator misbehavior that can trigger deterministic penalties. |
| Localnet | Development network profile intended for local testing. |
| Testnet candidate | Pre-public-testnet profile used to enforce stricter safety gates. |
| Protocol V1 | [Fixed-function protocol](../spec/adr-0011-fixed-function-v1.md) for stabilization on noncommercial test networks only. |
| Protocol V2 | Planned [programmable protocol](../protocol/protocol-overview.md) required for commercial launch. |
| Mainnet | Future commercial network with a fresh V2 genesis. Independent public testnet results, audits and [Phase 10 approval](../roadmap.md) are required. |
