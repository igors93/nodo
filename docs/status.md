# Current Status

Nodo is in pre-mainnet development. The repository contains a working localnet pipeline, networked node runtime foundations, consensus and finality foundations, governance and treasury evidence foundations, staking and reward foundations, storage/reload hardening, and a large automated test suite.

Nodo should still be treated as experimental software. Production custody, public mainnet activation, economic finalization, and external audit remain blocked by design.

## Status matrix

### Compatibility

| Version | Current value | Authority and meaning |
| --- | --- | --- |
| Software | `0.1.3` | [VERSION](../VERSION) supplies the CMake project version. |
| Wire | `nodo/0.13` | [kProtocolVersion](../include/config/ProtocolVersion.hpp) identifies the development peer and genesis protocol. |
| Storage | `4` | [StorageSchemaVersion](../src/storage/StorageSchemaVersion.cpp) sets both the current and minimum supported directory version. |

The CLI prints the wire version in `status`. The software version is available
in `VERSION` and the configured CMake cache. The directory version is reported
by `storage status --json`. The schema wrapper's `V1` suffix, the network
parameter label `NODO_STORAGE_V3`, the key file format `NODO_KEY_FILE_V4` and
the runtime binary prefix version 0 are independent identifiers. None
selects the future [V1 protocol](spec/protocol-v1.md).

Schema 1–3 installations and unknown newer versions are rejected. The
`storage migrate` command only confirms an already current version.
Check [storage and reload](architecture/storage-and-reload.md) before
restarting. A successful reload alone does not check every file's wire
version. For example, with only the manifest protocol changed, localnet
`status` and `node run` reject the mismatch while `node reload` can still
replay the blocks. The saved local genesis copy does not override the built-in genesis. Explicit `genesis inspect` validates the file itself.

See [what restart checks](architecture/storage-and-reload.md#what-restart-checks) for the different epoch report requirements of offline replay and audit.

### Development features

| Area | Status | Notes |
| --- | --- | --- |
| Localnet runtime | Implemented | Init, key creation, transaction submission, block production, reload, audit, and status inspection exist for development. |
| TCP node runtime | Implemented foundation | `node run` exposes peer networking and JSON-RPC. Public operation still requires runbooks and safety gates. |
| Consensus | Experimental | Weighted PREVOTE and PRECOMMIT votes, aggregated QCs and timeout rounds exist. Vote admission, re-proposal, lock recovery, nil votes and idle progress have open issues in Phase 4. |
| Finalized storage | Implemented foundation | Finalized block artifacts, manifest updates, state-root validation, storage schema checks, and reload rejection paths exist. |
| P2P networking | Implemented foundation | Gossip, TCP transport, peer authentication, peer exchange, rate limiting, banning/quarantine, reconnect policy, and eclipse-resistance foundations exist. |
| JSON-RPC | Implemented foundation | Public protocol API exists at `POST /rpc` and `POST /jsonrpc`. REST exposes operational data. |
| Governance | Implemented foundation | Proposal, vote, decision, execution, vote evidence, lifecycle persistence, and audit foundations exist. Public governance process is not final. |
| Treasury | Implemented foundation | Policy checks and execution evidence exist. Real treasury use is not allowed until governance, custody, and operations mature. |
| Staking | Implemented foundation | Stake lifecycle and epoch weight projection exist. Final validator economics are still subject to testnet hardening. |
| Rewards | Implemented foundation | Epoch settlement and reward evidence foundations exist. Final monetary parameters are not locked. |
| Slashing and penalties | Experimental | Compact proposer proofs and double-vote records can lead to penalties. See 2.13, 4.9, 4.14 and 6.10 for incomplete admission, offense classification and supply reconciliation. |
| Keys and custody | Development only | Signing on `testnet-candidate` requires keys meeting `TESTNET_SAFE`. `testnet` appears in policy code but is unavailable in the CLI. Production (mainnet) custody requires an external signer/HSM workflow, operator policy, and audit, and remains blocked. See [Key management](security/key-management.md). |
| Fast sync and pruning | Partial | The daemon uses sequential block sync. Snapshot verification and pruning planning exist. Reload still needs full history and body deletion remains blocked. |
| Public testnet | Planned | Requires public genesis, onboarding process, monitoring, runbooks, validator instructions, and soak criteria. |
| Mainnet | Blocked | Must remain blocked until external security audit, custody policy, economic finalization, governance readiness, and operational runbooks are complete. |

## Mainnet safety rule

Mainnet must remain disabled until the project can prove the following:

- validators can run with production-shaped keys and safe custody;
- finalized state can be rebuilt deterministically from genesis and canonical history;
- consensus safety and liveness assumptions are documented and tested;
- treasury execution cannot occur without governance-backed evidence;
- monetary expansion cannot occur outside explicit policy;
- slashing and penalties are evidence-backed and idempotent;
- node operators have runbooks, metrics, alerts, and recovery procedures;
- external review has been completed.
