# Glossary

| Term | Meaning |
| --- | --- |
| Block | A candidate unit of ordered transactions and protocol records. |
| Finalized block | A block accepted by the protocol with enough consensus evidence to be persisted as canonical history. |
| Quorum certificate | An aggregate over votes for a block at one height, round and step with strictly more than two thirds of the weight. PREVOTE justifies a proposal and PRECOMMIT certifies finality. |
| PREVOTE | First voting phase used to signal support for a candidate block. |
| PRECOMMIT | Final voting phase used to form finality evidence. |
| Validator | A member of the active set with a BLS consensus key. Peer authentication uses a separate Ed25519 identity. |
| Observer | A peer that runs without a consensus signer. Its RPC views still show the chain’s validators. |
| Validator weight | Linear voting power from the frozen set for a height. Bootstrap stake backing is still unproven. |
| Coin lot | A unit of coin lineage checked by the [optional preview registry](../economics/coin-lots.md). Live balances use the account view. |
| Ledger record | Canonical record describing economic movement or protocol accounting. |
| State root | Deterministic commitment to the protocol state after execution. |
| Manifest | Versioned data-directory file recording chain identity and latest finalized state. |
| Proof of Protection | Nodo's economic and audit model for rewarding measurable protection work. |
| Treasury execution evidence | Records used to audit treasury execution. [Current checks](../treasury/treasury-execution-evidence.md) leave open questions about policy and authorization. |
| Governance lifecycle | Proposal, voting, tally, decision, execution, and audit records for governance activity. |
| Slashing evidence | Canonical evidence of validator misbehavior that can trigger deterministic penalties. |
| Localnet | Development network profile intended for local testing. |
| Testnet candidate | Pre-public-testnet profile used to enforce stricter safety gates. |
| Mainnet | Future production network profile. It must remain blocked until readiness criteria are satisfied. |
