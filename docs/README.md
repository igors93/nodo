# Nodo Documentation

Nodo is an experimental C++20 blockchain protocol foundation focused on verifiable protection, auditable economics, controlled treasury execution, governance evidence, and rebuildable state.

Use the [current status](status.md#compatibility) and operating guides
for the development binary. V1 defines the fixed-function foundation.
The [V2 architecture review](architecture/programmable-l1.md) covers
programmable execution and the requirements for commercial launch.
The [roadmap](roadmap.md) tracks gaps between the target and the runtime.
Nodo is unsuitable for production custody, public mainnet or real treasury value.

## Reading path

Start here if you are new to the project:

1. [Project overview](overview/project-overview.md)
2. [Everyday use of NODO](overview/everyday-payments.md) and [Proof of Protection](overview/proof-of-protection.md)
3. [Current status](status.md)
4. [Architecture overview](architecture/architecture-overview.md)
5. [Protocol v1 design contract](spec/protocol-v1.md) and [protocol overview](protocol/protocol-overview.md)
6. [Security model](security/security-model.md)
7. [Roadmap](roadmap.md)

## Documentation map

### Overview

- [Project overview](overview/project-overview.md)
- [Everyday use, checkout and privacy](overview/everyday-payments.md)
- [Proof of Protection](overview/proof-of-protection.md)
- [Glossary](overview/glossary.md)

### Getting started

- [Quick start](getting-started/quick-start.md)
- [Verified CLI walkthrough](getting-started/verified-commands.md)
- [Build](getting-started/build.md)
- [Testing](getting-started/testing.md)
- [CLI](getting-started/cli.md)

### Architecture

- [Architecture overview](architecture/architecture-overview.md)
- [From fixed functions to a programmable Layer 1](architecture/programmable-l1.md)
- [Module map](architecture/module-map.md)
- [Incremental state commitment](architecture/incremental-state-commitment.md)
- [Storage and reload](architecture/storage-and-reload.md)

### Protocol

- [Protocol v1 design contract](spec/protocol-v1.md)
- [V1 canonical vectors](spec/vectors-v1.md)
- [Validator weight decision](spec/adr-0001-validator-weight.md)
- [Fault model and quorum decision](spec/adr-0002-fault-model-and-quorum.md)
- [Epoch validator-set decision](spec/adr-0003-epoch-validator-sets.md)
- [Evidence and unbonding windows](spec/adr-0004-accountability-windows.md)
- [Compact block header](spec/adr-0005-compact-block-header.md)
- [BFT time](spec/adr-0006-bft-time.md)
- [Epoch cadence](spec/adr-0007-epoch-cadence.md)
- [Canonical binary encoding](spec/adr-0008-canonical-binary.md)
- [Resource fees](spec/adr-0009-resource-fees.md)
- [Protocol upgrades](spec/adr-0010-protocol-upgrades.md)
- [Fixed-function V1](spec/adr-0011-fixed-function-v1.md)
- [Proposer selection](spec/adr-0012-proposer-selection.md)
- [Liveness accountability](spec/adr-0013-liveness-accountability.md)
- [Bounded storage and Proof of Archival](spec/adr-0014-bounded-storage-and-proof-of-archival.md)
- [Consensus formal model decision](spec/adr-0015-consensus-formal-model.md)
- [Runtime binary profile](spec/adr-0016-runtime-binary-profile.md)
- [Programmable Layer 1 and commercial launch](spec/adr-0017-programmable-l1.md)
- [Cooperative protection and complete hours](spec/adr-0018-cooperative-protection.md)
- [Protection work, evidence and scheduling](spec/adr-0019-protection-work.md)
- [Cooperative protection successor specification](spec/cooperative-protection.md)
- [Service demand and proof requirements](spec/protection-services.md)
- [Worked protection vectors and independent checks](spec/protection-vectors.md)
- [Protection evidence codecs, signing domains and admission](spec/protection-evidence.md)
- [Protection evidence vectors and independent checks](spec/protection-evidence-vectors.md)
- [Persistent protection and settlement state](spec/protection-persistence.md)
- [Protection persistence fixture](spec/protection-persistence-vectors.md)
- [Genesis allocation, creator lock and long-term funding](spec/adr-0020-genesis-and-monetary-policy.md)
- [Successor genesis, funding and capacity proof](spec/genesis-funding.md)
- [Normative funding vectors and worked decisions](spec/genesis-funding-vectors.md)
- [Genesis and funding evidence codecs and verification](spec/funding-evidence.md)
- [Funding evidence vectors and independent checks](spec/funding-evidence-vectors.md)
- [Persistent restricted principal and funding obligations](spec/funding-persistence.md)
- [Funding persistence fixture](spec/funding-persistence-vectors.md)
- [Native payments, merchant settlement and exchange](spec/adr-0021-everyday-payments.md)
- [Privacy by default and public verification](spec/adr-0022-privacy.md)
- [Hybrid archival, unresolved work and selective suspension](spec/adr-0023-hybrid-archival.md)
- [Preserving historical rules and verifiers for offline replay](spec/protocol-archive.md)
- [Hybrid archival qualification profile](spec/hybrid-archival.md)
- [Hybrid archival worked cases and independent checks](spec/hybrid-archival-vectors.md)
- [Native checkout, order matching and refunds](spec/everyday-payments.md)
- [Payment privacy, service access and recovery](spec/payment-privacy.md)
- [Payment decisions and worked cases](spec/payment-decisions.md)
- [Payment request, carrier, acknowledgement and evidence formats](spec/payment-requests.md)
- [Payment request vectors and independent checks](spec/payment-request-vectors.md)
- [Protocol overview](protocol/protocol-overview.md)
- [Consensus](protocol/consensus.md)
- [Blocks and finalization](protocol/blocks-and-finalization.md)
- [Transactions and state](protocol/transactions-and-state.md)
- [Networking and sync](protocol/networking-and-sync.md)

### Economics

- [Economics overview](economics/economics-overview.md)
- [Monetary policy](economics/monetary-policy.md)
- [Coin lots and ledger](economics/coin-lots.md)
- [Staking, rewards and penalties](economics/staking-rewards-and-penalties.md)

### Governance and treasury

- [Governance overview](governance/governance-overview.md)
- [Vote evidence](governance/vote-evidence.md)
- [Lifecycle audit](governance/lifecycle-audit.md)
- [Treasury policy](treasury/treasury-policy.md)
- [Treasury execution evidence](treasury/treasury-execution-evidence.md)

### Security and cryptography

- [Security model](security/security-model.md)
- [Threat model](security/threat-model.md)
- [Key management](security/key-management.md)
- [Cryptography](crypto/cryptography.md)
- [Canonical serialization](serialization/canonical-serialization.md)

### Operations

- [Networks and data directory](operations/networks-and-data-directory.md)
- [Local testnet](operations/local-testnet.md)
- [TCP node runtime](operations/tcp-node-runtime.md)
- [Diagnostics and observability](operations/diagnostics-and-observability.md)
- [Certified block alarms](operations/certified-block-alarms.md)

### Development

- [Contributing](development/contributing.md)
- [Coding style](development/coding-style.md)
- [Python diagnostics](../diagnostics/python/README.md)
- [Native dependencies and system packages](development/dependencies.md)
- [Python tool locks](development/python-dependencies.md)
- [Testing strategy](development/testing-strategy.md)
- [JSON-RPC public API](development/json-rpc-public-api.md)
- [Metrics, health and observability](development/metrics-health-observability.md)
- [Sync, pruning and snapshots](development/sync-pruning-snapshots.md)

## Documentation conventions

- Within `docs/`, use lowercase kebab-case for Markdown files except `README.md`.
- Keep operational CLI examples in the marked walkthrough blocks so CI can execute the actual commands.
- Historical implementation-cycle notes are not part of the canonical docs.
- Concept documents must clearly distinguish implemented behavior from planned behavior.
- Protocol rules should be deterministic, replayable, and auditable.
