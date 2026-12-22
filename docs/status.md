# Current Status

Nodo is in pre-mainnet development. The repository contains a working localnet pipeline, networked node runtime foundations, consensus and finality foundations, governance and treasury evidence foundations, staking and reward foundations, storage/reload hardening, and a large automated test suite.

Treat Nodo as experimental software. Production custody and mainnet remain
blocked. Economic parameters are provisional and independent audits are pending.

Fixed-function V1 is for noncommercial test networks only. The
[roadmap](roadmap.md) puts V1 qualification in Phase 9 and programmable
V2 in Phases 9A–9D, including public testing and independent audits.
Only Phase 10 can authorize a fresh commercial genesis under V2.

[ADR 0020](spec/adr-0020-genesis-and-monetary-policy.md) selects a
successor allocation and annual limits for qualification. The
[1.19 reference rules](spec/genesis-funding.md) and
[worked vectors](spec/genesis-funding-vectors.md) specify operator
eligibility, releases, stake coverage and funding limits. Test-only
[funding evidence codecs](spec/funding-evidence.md) authenticate the
genesis author, operators and funding sources against independent
[vectors](spec/funding-evidence-vectors.md). An
[isolated store](spec/funding-persistence.md) persists the books, receipts
and supply atomically with the protection state. Settlement remains open.
No development command creates a commercial grant.

## Status matrix

### Compatibility

| Version | Current value | Authority and meaning |
| --- | --- | --- |
| Software | `0.2.0` | [VERSION](../VERSION) supplies the CMake project version. |
| Wire | `nodo/0.18` | [kProtocolVersion](../include/config/ProtocolVersion.hpp) identifies the development peer and genesis protocol. |
| Storage | `5` | [StorageSchemaVersion](../src/storage/StorageSchemaVersion.cpp) sets both the current and minimum supported directory version. |

The CLI prints the wire version in `status`. The software version is available
in `VERSION` and the configured CMake cache. The directory version is reported
by `storage status --json`. The schema wrapper's `V1` suffix, the network
parameter label `NODO_STORAGE_V3`, the key file format `NODO_KEY_FILE_V4` and
the runtime binary prefix version 0 are independent identifiers. None
selects the [V1 protocol](spec/protocol-v1.md).

Current [development genesis documents](operations/networks-and-data-directory.md#testnet-candidate-genesis-ceremony)
use `NODO_GENESIS_DOCUMENT_V3`. Each validator has an exact stake and a
distinct locked lot. These funds count once toward initial supply.
The current profile commits a [monetary ledger](economics/coin-lots.md)
for every debit, reward, stake, deposit and treasury payment. Earlier
balances cannot reconstruct the required consumption history.
The [domain commitments](architecture/incremental-state-commitment.md)
use fixed summaries and path updates. An earlier schema 5 directory
requires its matching binary. For the new
profile, start a separate development directory with its own genesis.

The [V1 verification command](protocol/v1-verification.md) requires explicit
network pins and a dedicated directory. It runs native execution and replays
signed artifacts locally. The daemon continues to use the development
profile. V1 signing, advertisement and snapshot bootstrap remain disabled.

Normal startup rejects schemas 1 through 4 and unknown newer versions.
A pinned schema 4 history supports read-only replay and
[offline migration](architecture/storage-and-reload.md#offline-storage-migration).
The V1 verifier can install and verify a storage rehearsal at a certified
upgrade boundary. Neither operation activates a successor.
Check [storage and reload](architecture/storage-and-reload.md) before
restarting. Localnet `status`, `node run`, `node reload` and `chain audit`
reject a stale manifest protocol. The saved local genesis copy does not
override the built-in genesis. Explicit `genesis inspect` validates the file itself.

See [what restart checks](architecture/storage-and-reload.md#what-restart-checks) for the different epoch report requirements of offline replay and audit.

### Development features

| Area | Status | Notes |
| --- | --- | --- |
| Localnet runtime | Implemented | Init, key creation, transaction submission, block production, reload, audit, and status inspection exist for development. |
| TCP node runtime | Implemented foundation | `node run` exposes peer networking and JSON-RPC. Public operation still requires runbooks and safety gates. |
| Consensus | Experimental | Weighted PREVOTE and PRECOMMIT votes, aggregated QCs and timeout rounds exist. Vote admission, re-proposal, lock recovery, nil votes and idle progress have open issues in Phase 4. |
| Finalized storage | Implemented foundation | Finalized block artifacts, manifest updates, state-root validation, storage schema checks, and reload rejection paths exist. [Certified execution alarms](operations/certified-block-alarms.md) block signing across restarts until offline reconciliation. |
| P2P networking | Implemented foundation | Gossip, TCP transport, peer authentication, peer exchange, rate limiting, banning/quarantine, reconnect policy, and eclipse-resistance foundations exist. |
| JSON-RPC | Implemented foundation | Public protocol API exists at `POST /rpc` and `POST /jsonrpc`. REST exposes operational data. |
| Governance | Implemented foundation | Proposal, vote, decision, execution, vote evidence, lifecycle persistence, and audit foundations exist. Public governance process is not final. |
| Treasury | Implemented foundation | Policy checks and execution evidence exist. Real treasury use is not allowed until governance, custody, and operations mature. |
| Staking | Implemented foundation | The [staking domain](economics/staking-rewards-and-penalties.md) commits the lots backing validator weight from genesis onward. Final validator economics are still subject to testnet hardening. |
| Resource fees | Development | The runtime measures transactions and mandatory work, commits block and receipt units and burns each accepted fee in full. See [block capacity](protocol/block-capacity.md). |
| [Everyday payments](spec/everyday-payments.md) | Phase 1 reference decisions and test-only document formats | [Worked cases](spec/payment-decisions.md) cover checkout, delivery and refunds. [Request, carrier, acknowledgement and evidence formats](spec/payment-requests.md) match across two decoders with [independent vectors](spec/payment-request-vectors.md). Verification on live histories and actual clients remain open in 5.12, 6.15, 8.10–8.12 and 9C.5. |
| [Privacy defaults](spec/payment-privacy.md) | Phase 1 reference policy | Public activity remains linkable. Provider consent, scoped access, retention and restore rules require implementation and trials under 8.12, 9C.5 and 9D. |
| Validator rewards | Development profile | Validator participation and epoch settlement use provisional parameters. V1 has its own treasury issuance rule. |
| [Protection work](spec/cooperative-protection.md) | Phase 1 reference rules and test-only evidence codecs | [Worked cases](spec/protection-vectors.md) cover demand, timing and credit arithmetic. [Evidence codecs and admission](spec/protection-evidence.md) authenticate and deduplicate records in tests, with [independent vectors](spec/protection-evidence-vectors.md). An [isolated store](spec/protection-persistence.md) persists their committed state, retention and pending settlement with atomic publication and checkpoints. No node path reads them, and no pending lot is spendable. The five services still need independent proofs, cost measurements and qualification under roadmap 6.4. |
| [Hybrid archival](spec/adr-0023-hybrid-archival.md) | Phase 1 qualification profile | The [1.21 profile](spec/hybrid-archival.md) and [worked cases](spec/hybrid-archival-vectors.md) freeze temporary assistance, persistent needs, scoped pauses and [historical protocol packages](spec/protocol-archive.md). Live custody, offline recovery and suspension remain open in 6.9, 7.1, 7.10 and 8.5. |
| [Cooperative protection payments](spec/adr-0018-cooperative-protection.md) | Planned successor only | The current node has no zero-balance work client, hourly qualification or redistribution. Roadmap 6.11 and 8.8 cover implementation and client access. |
| Slashing and penalties | Experimental | Compact proposer proofs and double-vote records can lead to penalties. See 4.9, 4.14 and 6.10 for evidence selection, offense classification and supply reconciliation. |
| Keys and custody | Development only | Signing on `testnet-candidate` requires keys meeting `TESTNET_SAFE`. `testnet` appears in policy code but is unavailable in the CLI. Production (mainnet) custody requires an external signer/HSM workflow, operator policy, and audit, and remains blocked. See [Key management](security/key-management.md). |
| Fast sync and pruning | Partial | Local checkpoint installation, suffix replay, RPC and epoch settlement resume from authenticated snapshots. [ARCHIVE and NORMAL](development/sync-pruning-snapshots.md#change-or-inspect-the-policy) publish indexed history windows and recover interrupted snapshot pruning. The read-only [archival rehearsal](development/sync-pruning-snapshots.md#rehearsing-archival-checks) grants no deletion authority. V1 retains every local body. |
| Public testnet | Planned | Requires public genesis, operator onboarding, validator instructions, monitoring, runbooks and sustained testing with valueless assets. V1 and V2 each require their own evidence. |
| Mainnet | Blocked | Requires a fully tested and independently audited programmable V2 release, final economic parameters, governance and custody policies, operational runbooks and Phase 10 approval. |

## Mainnet safety rule

Keep mainnet disabled until all roadmap gates pass.

- Independent operators have tested the programmable V2 release on a public testnet.
- Independent auditors have reviewed V2, including contract execution, and retested fixes for every Critical and High finding.
- Validators can run with production keys and safe custody.
- Finalized state can be rebuilt deterministically from genesis and canonical history.
- Consensus safety and liveness assumptions are documented and tested.
- Treasury execution requires governance-backed evidence.
- Monetary expansion follows explicit policy.
- Independent clients verify the correct payment and prevent duplicate
  fulfillment. Public reports and operator surfaces pass the privacy review.
- Slashing and penalties are evidence-backed and idempotent.
- Node operators have runbooks, metrics, alerts and recovery procedures.
