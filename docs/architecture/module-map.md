# Module Map

The directories below are relative to `src/` and `include/` unless an
entry gives a repository path. The executable starts in `apps/cli/`.

| Module | Current responsibilities |
| --- | --- |
| `app` | Command parsing, command policy, CLI execution, history and staking commands, password input. |
| `config` | Genesis documents and registry, network profiles, protocol version, network and history parameters. |
| `core` | Accounts, transaction and payload types, blocks, ledger records, execution routing, state preview, Merkle trees, validator registry and set history. |
| `consensus` | Votes, vote pool, quorum certificates, proposer selection, finalization records, evidence, penalty ledger, recovery store, V1 genesis derivation, deterministic execution and reference models. |
| `crypto` | Hashes, addresses, secure memory, key files, signer interfaces, the shared double-sign guard, signature providers and policy. |
| `economics` | Monetary policy, emission, score and reward calculations, governance and treasury evidence types, audits and policy validators. |
| `funding` | Reference verification of successor genesis, release conditions, reserve accounting, debit and slash evidence, and the isolated store of restricted principal and funding obligations. Payments remain disabled. |
| `ledger` | Committed rows, append-only pages and A/B manifests shared by the isolated successor protection and funding stores. |
| `mempool` | In-memory pending transactions, fee ranking and replacement rules. |
| `node` | Runtime, admission, daemon, data directory, block pipeline, persistent stores, replay, sync, RPC, governance execution, stake lifecycle, reward settlement and slashing transitions. |
| `node/consensus` | Runtime-dependent production, proposal, voting, finalization phases and `ConsensusEventLoop`. These classes use the `nodo::consensus` namespace. |
| `node/history` | Checkpoint and snapshot services, bootstrap verifier, retention policy, pruning engine, history messages, migration and storage status. The live node still requires finalized history for reload. |
| `p2p` | TCP, peer identities, handshake, encrypted sessions, gossip, discovery, rate limiting, peer reputation and reconnection. |
| `payment` | Off-chain payment requests, QR and link formats, payment matching, merchant acknowledgements and evidence verification. |
| `protection` | Cooperative protection evidence, work and settlement decisions, durable storage and recovery of pending obligations in the isolated successor model. |
| `archive` | Archive segments, provider registration, assignment, challenges, proofs and scoring for the [ADR 0014](../spec/adr-0014-bounded-storage-and-proof-of-archival.md) reference implementation. |
| `serialization` | Canonical reader and writer, runtime object and message codecs, key-value wrappers and separate V1 codecs. |
| `staking` | `SecurityWeight` helper. `StakingRegistry` and `ValidatorStakeWeightUpdater` live in `node`. |
| `storage` | Atomic file helper, exclusive file locks, schema version, account snapshot and evidence stores. `FinalizedBlockStore` lives in `node`. |
| `utils` | Amount and time utilities, text validation in `SafeScalar.hpp`, JSON text and logging. |

## Dependency direction

The node layer connects the protocol components to storage and transport.
Its [V1 verification profile](../protocol/v1-verification.md) owns the
authenticated history and passes typed inputs to the execution overlay.
The standalone `consensus` directory has no dependency on `node` headers.
The daemon and `node/consensus` supply the runtime-facing adapters. The
[architecture overview](architecture-overview.md) traces those calls.
The [V1 and V2 boundary review](programmable-l1.md#what-v1-must-preserve)
identifies which modules need version-aware validation, atomic state or
bounded reads as the fixed-function foundation is completed.

`crypto::taggedHash` in [Hash256.cpp](../../src/crypto/Hash256.cpp) hashes
domain-separated bytes. `economics::MonetaryPolicy` holds monetary settings,
while `node::MonetaryFirewallRule` checks inflation limits.
`node::ValidatorRiskEvidenceRecord` tracks risk signals.
`consensus::SlashingEvidenceRecord` represents cryptographic offenses.

## Tests and tools

`tests/` contains the C++ test cases and common fixtures, `fault_tests/`
contains fault-injection checks, and `fuzz/` contains decoder targets and
corpus tooling. `diagnostics/python/` contains Python diagnostics and tests.
See [testing](../getting-started/testing.md) for the commands and platform limits.
