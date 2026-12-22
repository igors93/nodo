<p align="center">
  <img src="assets/nodo-architecture.svg" alt="Nodo - Proof of Protection Blockchain" />
</p>

<p align="center">
  Security-first blockchain infrastructure for verifiable protection, auditable economics, controlled treasury execution, governance evidence, and rebuildable state.
</p>

<p align="center">
  <a href="https://github.com/igors93/nodo/actions/workflows/ci.yml"><img src="https://github.com/igors93/nodo/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <img src="https://img.shields.io/badge/C%2B%2B-20-blue" alt="C++20" />
  <img src="https://img.shields.io/badge/build-CMake-informational" alt="CMake" />
  <img src="https://img.shields.io/badge/status-in%20development-orange" alt="In development" />
  <img src="https://img.shields.io/badge/network-pre--mainnet-lightgrey" alt="Pre-mainnet" />
  <img src="https://img.shields.io/badge/security-first-success" alt="Security-first" />
</p>

<p align="center">
  <a href="#overview">Overview</a> |
  <a href="#features">Features</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#architecture">Architecture</a> |
  <a href="#documentation">Documentation</a> |
  <a href="#roadmap">Roadmap</a>
</p>

## Overview

Nodo is an experimental C++20 blockchain protocol foundation focused on making security work measurable, state auditable, economics controlled, and finalized history rebuildable.

The goal is a **programmable Layer 1** with native Proof of Protection,
Proof of Archival, governance and auditable monetary rules. First, qualify
a fixed-function V1 on noncommercial networks. Commercial mainnet requires
a tested, independently audited V2 with contract deployment and execution
available from the first user block. [EVM compatibility](docs/architecture/programmable-l1.md#execution-profile-selection)
is the preferred option pending evaluation.

The [everyday payment plan](docs/overview/everyday-payments.md) connects
direct account transfers, merchant checkout, bills and verifiable receipts.
Optional trading applications belong to V2. [Privacy by default](docs/spec/adr-0022-privacy.md)
keeps customer details and order records off chain. Native transfers,
fees and monetary history remain publicly verifiable. The wallet and
merchant tools are planned features.

The planned [cooperative protection service](docs/overview/proof-of-protection.md)
lets people start with zero NODO and choose how much of their equipment to
use. [Protection tasks](docs/spec/adr-0019-protection-work.md) include
preserving and repairing history, replaying assigned blocks, proving
execution and sampling published data. The client can wait when there
is no useful demand. Verified work in complete individual hours shares
a capped budget.
Leaving after 8 hours and 59 minutes preserves eight hours. The remaining
share goes to others who qualified during the same intervals, or expires
unpaid if nobody qualified. [ADR 0018](docs/spec/adr-0018-cooperative-protection.md)
describes the proposal. The current binary has no such earning mode. Its
[evidence formats](docs/spec/protection-evidence.md) exist for tests only.

Under the [hybrid archival design](docs/spec/adr-0023-hybrid-archival.md),
bonded operators keep recoverable copies and part-time helpers can take
assigned repairs or audits. Proof of Archival supplies evidence to the
same protection budget. The [protocol archive](docs/spec/protocol-archive.md)
also preserves the rules and tools needed to replay each historical
version offline.

The [successor funding plan](docs/spec/adr-0020-genesis-and-monetary-policy.md)
sets a 24 million NODO genesis cap. Two service reserves without withdrawal
keys hold 90%. The creator grant locks 5% for four years, followed by at
least twenty years of daily installments subject to active stake coverage.
Initial validator stake and operating lots account for the remaining 5%.
One author can prepare genesis from public records. Independent operators
must verify it before activation. These rules await implementation and review.

The repository currently provides a development runtime with localnet, testnet-candidate tooling, P2P transport, storage and replay checks, and governance and treasury evidence. Mainnet is blocked. The node does not run smart contracts.

## Why Nodo

Many blockchain systems treat protection as background infrastructure. Nodo treats protection as a protocol concern: validators, peers, treasury actions, governance decisions, rewards, penalties, storage, reload, and finality should leave evidence that another node can verify later.

The design target is simple:

- state should be rebuilt from history;
- balances should have origin;
- monetary changes should be authorized;
- treasury spends should be policy checked;
- governance decisions should be vote-evidence backed;
- penalties should require evidence;
- rewards should be tied to measurable protection work.

## Core Principles

The [roadmap](docs/roadmap.md) tracks gaps between these design goals and current behavior.

| Principle | Meaning |
| --- | --- |
| No inflation without authorization. | Monetary expansion must be explicit and auditable. |
| No balance without origin. | Account state must trace back to genesis, mint, transfer, reward, or slash history. |
| Verify payment before delivery. | A merchant checks the exact finalized transfer and recipient credit independently. |
| Minimize personal data. | Keep private order details, device settings and contacts outside consensus and public diagnostics. |
| No treasury spend without policy validation. | Treasury execution must satisfy limits, timelocks, approval, balance, and epoch checks. |
| No treasury approval without governance evidence. | Approvals must be reproduced from verified governance lifecycle records. |
| No governance decision without verifiable vote evidence. | Votes, tally, and decision must rebuild deterministically. |
| No reward without measurable protection work. | Reward foundations should be tied to auditable network protection. |
| No penalty without verifiable evidence. | Slashing and penalties must be idempotent and evidence-backed. |
| No state accepted if it cannot be rebuilt from history. | Reload and audit reject non-canonical or divergent state. |

See [Proof of Protection](docs/overview/proof-of-protection.md) for the deeper model.

## Features

| Area | What the development node does |
| --- | --- |
| Accounts and blocks | Executes transactions and protocol records, commits state and receipt roots, persists finalized artifacts and replays history. The current profile requires a [coin-lot ledger](docs/economics/coin-lots.md) for transfers, rewards and burns. |
| Consensus | Uses a frozen validator set, linear voting weight, PREVOTE and PRECOMMIT. Finality requires strictly more than two thirds of the weight in PRECOMMITs. Locks, vote admission, crash recovery and progress under faults still require work. |
| Networking | Runs authenticated TCP peer sessions, gossip, sequential block sync and a local RPC service. Public deployment, snapshot installation and bounded history remain open. |
| Economics | Meters block work, prices transactions from the parent and burns the entire offered fee. Includes development issuance, validator penalties, governance and treasury execution records. The supply, governance and penalty invariants have known gaps. |
| Keys | Uses Ed25519 user and peer identities and BLS12-381 validator signatures with proofs of possession. Localnet keys are deterministic. Production custody is unavailable. |

See [current capabilities and compatibility](docs/status.md) for operating limits.
The [V1 specification](docs/spec/protocol-v1.md) describes a separate fixed-function protocol.
Use [`nodo verify-v1`](docs/protocol/v1-verification.md) to execute and replay signed V1 data locally. V1 signing and advertisement remain disabled.
[ADR 0017](docs/spec/adr-0017-programmable-l1.md) explains the transition to V2 and the fresh commercial genesis.

## Quick Start

Follow the [build guide](docs/getting-started/build.md) to select a toolchain.
CMake verifies [locked dependencies](docs/development/dependencies.md) and
supports a [fully offline configure](docs/getting-started/build.md#offline-configuration).
From the repository root, use one of these single-configuration builds.

### Linux or macOS

```bash
./scripts/cmake_test_all.sh
./build/nodo help
```

### Windows PowerShell with MinGW UCRT64 and Ninja

```powershell
$env:CMAKE_GENERATOR = "Ninja"
.\scripts\cmake_test_all.bat
.\build\nodo.exe help
```

Both test wrappers configure and build before running CTest in `build/cmake`.
See [testing](docs/getting-started/testing.md) for direct CTest, diagnostics,
fuzzing and the executable documentation checks.

## CLI / Node Commands

1. [Initialize, submit, finalize, reload and audit one block](docs/getting-started/verified-commands.md#create-and-reopen-localnet).
   Keep the explicit test timestamps. The built-in genesis can be ahead of
   your machine clock.
2. [Check storage and compatibility](docs/architecture/storage-and-reload.md).
   Preserve older directories. The current migration command cannot upgrade them.
3. [Start an observer or validator](docs/operations/tcp-node-runtime.md).
   Both need an Ed25519 peer identity. A loadable default validator key can
   enable signing automatically. Use a separate user-only directory for an observer.
4. [Run the four-validator devnet](docs/operations/local-testnet.md) to exercise
   consensus across peers. The local `block produce` helper exercises a single node.

See the [CLI reference](docs/getting-started/cli.md) and
[network profiles](docs/operations/networks-and-data-directory.md).
Keep [JSON-RPC](docs/development/json-rpc-public-api.md) and
[health and metrics](docs/development/metrics-health-observability.md)
private. The service has no built-in operator authentication.

## Version sources

[VERSION](VERSION) supplies CMake's software version.
[ProtocolVersion.hpp](include/config/ProtocolVersion.hpp) controls wire compatibility.
[StorageSchemaVersion.cpp](src/storage/StorageSchemaVersion.cpp) controls data-directory
compatibility. The [version table](docs/status.md#compatibility) is checked against these sources.

## Architecture

```mermaid
flowchart TD
    CLI["CLI / App"] --> Daemon["NodeDaemon"]
    Daemon --> Orchestrator["NodeOrchestrator"]
    Orchestrator --> P2P["Transport, gossip and block sync"]
    Orchestrator --> Consensus["ConsensusEventLoop"]
    Consensus --> Pipeline["RuntimeBlockPipeline"]
    Pipeline --> State["Accounts and protocol domains"]
    Pipeline --> Storage["FinalizedBlockStore"]
    Storage --> Replay["RuntimeStateLoader and chain audit"]
```

The daemon ticks the orchestrator and consensus loop synchronously.
The execution pipeline checks candidate transitions. The finalized block
artifact includes the QC and finalization record. Reload and sync read those
artifacts. Separate `sync/qc/<height>.qc` files may be written on gossip
admission. They are optional. The [finalization journal](docs/architecture/storage-and-reload.md#finalized-block-persistence)
coordinates recovery of the committed state and indexes. Report and
retention maintenance can resume after publication.

Read the [architecture overview](docs/architecture/architecture-overview.md),
[module map](docs/architecture/module-map.md) and
[consensus description](docs/protocol/consensus.md) for the implementation paths.

## Documentation

Start with [docs/README.md](docs/README.md).

Key entry points:

- [Project Overview](docs/overview/project-overview.md)
- [Everyday use of NODO](docs/overview/everyday-payments.md)
- [Privacy and public verification](docs/spec/adr-0022-privacy.md)
- [Proof of Protection](docs/overview/proof-of-protection.md)
- [Quick Start](docs/getting-started/quick-start.md)
- [Build](docs/getting-started/build.md)
- [Testing](docs/getting-started/testing.md)
- [Architecture Overview](docs/architecture/architecture-overview.md)
- [Networking and Sync](docs/protocol/networking-and-sync.md)
- [Governance Vote Evidence](docs/governance/vote-evidence.md)
- [Treasury Execution Evidence](docs/treasury/treasury-execution-evidence.md)
- [Security Model](docs/security/security-model.md)
- [Roadmap](docs/roadmap.md)

## Roadmap

The roadmap orders every known problem, from the engineering base up to mainnet, into gated phases. A phase starts only when the previous phase's exit gate is met.

| Phase | Focus |
| --- | --- |
| 0 | Engineering base: license, CI (TSan, static analysis, fuzzing infrastructure), truthful docs, module boundaries, a real multi-validator devnet. |
| 1 | Protocol specification and design decisions: validator weight model, fault model, epochs and time, unbonding, block header, encoding, fees, upgrades. |
| 2 | Encoding, hashing and cryptography: binary canonical encoding, Merkle trees, signature malleability, BLS proof of possession, secret hygiene. |
| 3 | State, execution and storage engine: per-block cost independent of chain length, atomic storage engine, indexes, crash safety. |
| 4 | Consensus safety and liveness: lock/unlock, persist-before-vote, round synchronization, timeouts, simulation and model checking. |
| 5 | Networking, sync and light clients: asynchronous P2P I/O, standard transport handshake, QC-anchored state sync, header-only light clients. |
| 6 | Economics and validator accountability: genesis-defined monetary policy, correct time base, stake windows, simulations. |
| 7 | Governance, treasury and protocol upgrades. |
| 8 | Keys, self-custody wallet, payments, privacy, RPC and node operations. |
| 9 | Fixed-function V1 public testnet, scalability and external audits. |
| 9A–9B | V2 specification, engine selection, execution, state and monetary integrity. |
| 9C–9D | V2 integration, migration, public testing and independent audits. |
| 10 | Commercial mainnet readiness with programmable V2. |

The current phase is Phase 0. See [docs/roadmap.md](docs/roadmap.md) for every item, its evidence in the code, and the exit criteria of each phase.

## Security

Nodo is security-focused but not suitable for production use. Do not use the current code as a mainnet, custody, treasury, or production validator system unless a future release explicitly says those paths are ready and audited.

Security documentation:

- [SECURITY.md](SECURITY.md)
- [Security Model](docs/security/security-model.md)
- [Threat Model](docs/security/threat-model.md)
- [Key Management](docs/security/key-management.md)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [Development Guide](docs/development/contributing.md).

Contribution expectations:

- build and test before proposing code changes;
- do not disable tests to hide failures;
- do not weaken protocol, economics, or security validation;
- keep comments in English and useful;
- prefer small, auditable changes.

## License

Nodo is available under the [MIT License](LICENSE). Contributions follow the
same terms; see [CONTRIBUTING.md](CONTRIBUTING.md).
