# Roadmap

This roadmap tracks release blockers and the evidence required to close them.
All source locations below refer to the reviewed revision unless stated otherwise.

> **Repository audit** · 2026-12-18 · `c5b788c` · development protocol `nodo/0.13`, storage schema 4.
> **Current phase** · Phase 0 — Engineering base. No production gate has passed.

**Release objective.** Complete and independently validate the entire
fixed-function V1 foundation on noncommercial networks. Then qualify
programmable V2 for commercial launch on Nodo's own Layer 1.
[ADR 0017](spec/adr-0017-programmable-l1.md) and the
[architecture review](architecture/programmable-l1.md) define the boundary.
EVM is the preferred candidate pending evaluation. This planning decision
opens no implementation phase and clears no safety gate.

**Cooperative protection.** [ADR 0018](spec/adr-0018-cooperative-protection.md)
defines open participation and payment by complete individual hours.
[ADR 0019](spec/adr-0019-protection-work.md) specifies the five
services, their evidence and how finalized history creates demand.
The [participant guide](overview/proof-of-protection.md) explains the
work and the 8h59 example. Item 1.18 fixes the
[reference rules](spec/cooperative-protection.md). Item 2.14 implements
the [evidence codecs and admission](spec/protection-evidence.md). Item
3.21 persists their [committed state](spec/protection-persistence.md).
Item 5.11 remains open for the isolated successor. Items 6.4,
6.9 and 6.11 implement and audit the economic rules. Items 7.1 and 8.8
cover migration and the client. Repeat qualification in 9A–10. Preserve
completed V1 work and historical replay. No V1 wire or reward change is
implicit in these additions.

**Hybrid archival.** [ADR 0023](spec/adr-0023-hybrid-archival.md)
pairs continuous bonded custody with temporary assistance under the
same protection budget. Item 1.21 freezes the [qualification profile](spec/hybrid-archival.md)
for unresolved needs, verification duties, selective pauses and the
[protocol archive](spec/protocol-archive.md).
Items 5.9, 6.9, 7.1, 7.10 and 8.5 must demonstrate independent recovery
and continuity. This adds no pruning authority.

**Genesis and funding.** [ADR 0020](spec/adr-0020-genesis-and-monetary-policy.md)
selects a 24,000,000 NODO genesis cap, two protocol-controlled reserves,
a staged creator grant and a declining annual ceiling. Item 1.19 fixes
the [reference profile](spec/genesis-funding.md). Item 2.15 implements
the [genesis and funding evidence](spec/funding-evidence.md). Item 3.22
persists the [books](spec/funding-persistence.md). Items 6.12–6.14, 7.9
and 8.9 are open. Rehearse single-author assembly
in 9C.4 and require independent verification before Phase 10. No amount
or release date constitutes a live payment or commercial authorization.

**Everyday use and privacy.** [ADR 0021](spec/adr-0021-everyday-payments.md)
selects native transfers, signed off-chain requests, verifiable receipts
and a separate V2 application path for trading. [ADR 0022](spec/adr-0022-privacy.md)
separates public settlement from private order and device data. Item 1.20
specifies [checkout](spec/everyday-payments.md) and
[data handling](spec/payment-privacy.md). Item 2.16 fixes the
[request, carrier and evidence formats](spec/payment-requests.md). Items
5.12, 6.15, 8.10–8.12 and 9C.5 are open. Keep the existing
V1 bytes, full fee burn, restricted principal and work eligibility rules.
Test the [checkout flow](overview/everyday-payments.md) with valueless
assets before any commercial use.

## How this roadmap works

- **Phases are strictly sequential.** Follow 0 through 9, then 9A, 9B, 9C, 9D and 10. Start a phase only after every earlier item and exit gate passes. Dependencies within a phase determine execution order. Reopen earlier gates for regressions.
- **Resolved** means the fix is merged with a regression test and the documentation is updated. A design item is resolved by a written, reviewed decision in the specification. An item is never resolved by deleting a test or weakening a check.
- **New problems** get the next free ID in the phase whose layer they affect. If that phase is already closed, the current phase's gate cannot close until the new item is fixed.
- **Severity:**
  - *Critical:* breaks consensus safety or liveness, supply integrity, or makes the node unusable at scale.
  - *High:* exploitable by a peer, user, or validator, or blocks a later phase.
  - *Medium:* a correctness or robustness gap.
  - *Low:* hygiene.
- **Item IDs** (`4.1`, `5.3`, …) are stable. Reference them in issues, commits, and pull requests.

## Phase overview

| Phase | Name | Why it sits here | Status |
| --- | --- | --- | --- |
| 0 | Engineering base | Build, CI, docs and code structure must be trustworthy before protocol code is rewritten. | Validated at [2a6b452](https://github.com/igors93/nodo/actions/runs/50488770876) |
| 1 | Protocol specification and design decisions | Several current design choices are unsafe; they must be decided on paper before bytes, state, consensus, or economics are re-implemented. | Current, external BFT review required |
| 2 | Encoding, hashing and cryptography | Every higher layer hashes, signs, and stores these bytes. | Blocked by 1 |
| 3 | State, execution and storage engine | Consensus validates and commits through this layer; today it costs O(chain length) per block. | Blocked by 2 |
| 4 | Consensus safety and liveness | The BFT protocol runs on top of state and storage and must be proven safe and live. | Blocked by 3 |
| 5 | Networking, sync and light clients | Sync and light clients must be anchored to the finality evidence produced in Phase 4. | Blocked by 4 |
| 6 | Economics, protection and validator accountability | Verifiable work needs finality, authenticated time and a bounded supply. | Blocked by 5 |
| 7 | Governance, treasury and protocol upgrades | Governance changes parameters and rules that Phases 1–6 define. | Blocked by 6 |
| 8 | Keys, wallets, payments, privacy, RPC and operations | Clients and operators need stable rules for signing, verification and recovery. | Blocked by 7 |
| 9 | V1 public testnet and external audits | Qualify native safety, stability, economics, recovery and scale. | Blocked by 8 |
| 9A | V2 profile and specification | Select the engine and freeze the security and compatibility contract. | Blocked by 9 |
| 9B | V2 execution, state and economics | Prove deterministic execution and native invariants together. | Blocked by 9A |
| 9C | V2 network, clients and migration | Rehearse both upgrade and fresh genesis end to end. | Blocked by 9B |
| 9D | V2 public qualification and audits | Test the integrated release independently under hostile load. | Blocked by 9C |
| 10 | Commercial mainnet readiness | Launch with programmability available from the first user block. | Blocked by 9D |

## Audit of the implementation at `c5b788c`

The review covered the 43 previously checked items, the [V1 contract](spec/protocol-v1.md),
ADRs 0001–0016, source paths from admission through replay, tests, vectors and
CI configuration. Twelve items were reopened and eleven were added. The
31 retained checks are scoped below. These counts refer to that review.
Later resolutions appear under their item IDs. Problem statements under
completed items describe the original findings. See the
[compatibility table](status.md#compatibility) for current versions.
This is a source and test review. Prior test counts below
record historical runs. They do not establish the missing cases, independent
BFT review, live deployment, crash tolerance or performance at scale.
A design check records a bounded decision. Each phase still needs its own
exit evidence. The version-0 BLS runtime and version-1 Ed25519 target have
different encodings, signatures and state machines. Keep V1 activation disabled.

### Highest-priority blockers

| Risk | Where the release is blocked |
| --- | --- |
| Voting weight affects locks before full authentication, and honest votes from different steps can satisfy the penalty predicate. | 4.13, 4.14, 6.10 |
| The runtime and voting model must preserve one locked value across scheduled signers, restarts and epoch changes. The V1 schedule and wire identity were resolved in 1.13 and 1.16. | 1.15, 4.1, 4.8 |
| Signing, recovery, evidence selection and empty heights can prevent safe progress across rounds and restarts. | 4.2–4.6, 4.9, 4.15 |
| The ledger covers all monetary flows. Independent receipt-level slashing review, jail expiry and treasury destination policy remain open. | 3.18, 6.1–6.3, 6.10, 7.7 |
| Governance can change the acceptance rule used by the running node without equivalent historical replay. | 7.2, 7.3, 7.8 |
| Keep the verified block and transfer bounds when activating live V1 consensus and snapshot sync. | 4.8, 5.3 |
| Recovery, pruning and light proofs lack a common durable, authenticated base. Portable archives and standalone V1 positional insertions can still require work proportional to their inputs. | 3.1–3.9, 3.17, 3.19, 5.3, 5.6, 5.10 |
| Synchronous peer I/O, gossip floods and transaction admission can still delay the validator. | 5.1, 5.5, 8.3 |

### Scope of retained checks

The reopened entries below describe the failed criterion and the regression
needed for closure. These checks retain only the following scope.

| Items | Evidence reviewed and limit of the conclusion |
| --- | --- |
| 0.1, 0.3, 0.4, 0.9–0.11 | `LICENSE`, contributor terms, tracked files and ignore rules, `VERSION` and CMake, source comments, named network configuration and compiler checks. See 0.5 for dependency verification and 8.5 for outstanding release provenance. |
| 0.6–0.8, 0.13, 0.14 | Logging, shared scalar utilities, dependency direction in `src/consensus`, orchestration in `src/node/consensus`, module test runners and `FourValidatorDevnetTests`. The network harness exercises TCP finality. CI breadth and sustained progress remain separate gates. |
| 1.2–1.5 | ADRs 0001–0004, linear weights, strict quorum arithmetic, epoch projection and dual withdrawal deadlines in `ConsensusWeight`, `ValidatorSetSchedule` and `StakingRegistry`. Item 3.16 verifies collateral. Valid vote admission, actual offense classification, inclusion and release require 4.8–4.9, 4.13–4.14 and 6.3. |
| 1.6–1.8 | ADRs 0005–0007, compact `BlockHeader`, `BftTime` and `EpochCadence` reference tests. Full header commitments, mandatory time checks and economic cadence remain in 4.8, 5.6 and 6.2. |
| 1.9–1.12, 1.14 | The canonical wire and joint resource bounds, upgrade schedule, closed registry and participation have reference tests. Items 3.10 and 3.12 enforce capacity, fees and burns. Live V1 signing, liveness accounting and upgrade rehearsal remain in 4.8, 6.3 and 7.1. |
| 2.2–2.5 | Typed chain hashes and parents, checked SHA-256, ordered Merkle paths and cached SMT updates are present in `Hash256`, `hash.c`, `MerkleTree`, `AccountStateView` and `ValidatorRegistry`. Item 3.19 adds bounded development commitments. End-to-end light-client proof composition remains in 5.10. |
| 2.6–2.10 | Signature timestamp removal, PoP checks in the registry and BLS provider, aggregated QCs, secure buffers and versioned KDF migration have focused tests. Aggregates still carry one timestamp per signer. Network binding, authorization before counting, operator custody and durable replacement require 4.13–4.14, 8.1–8.2 and 3.7. |
| 4.7 | `NodeRuntime::advanceConsensusRoundIfTimedOut`, `NodeDaemon`, `RuntimeBlockPipeline`, `RuntimeStateLoader` and `LocalArtifactImportService` select from the scheduled height's frozen set. This addresses set selection only. V1 priority and authenticated set transitions remain open. |

Dependencies in each entry describe prerequisites within the phase or earlier
phases. Later-phase references identify consumers or activation gates. A fixture
that calls a reference helper alone cannot close an integration requirement.

---

## Phase 0 — Engineering base

**Goal:** a repository whose build, CI, documentation and module structure can be trusted, so every later protocol change is reviewed and tested on solid ground.

- [x] **0.1 · High · No license.**
  The repository has no `LICENSE` file, and the README says redistribution rights are undefined. Outside operators, auditors and contributors cannot legally rely on the code.
  *Fix:* choose and add a license and contributor terms.

- [x] **0.2 · Medium · Align documentation with the running node.**
  The [build and test guides](getting-started/testing.md), [module map](architecture/module-map.md),
  [consensus](protocol/consensus.md), [storage and restart guide](architecture/storage-and-reload.md)
  and [node roles](operations/tcp-node-runtime.md) describe the development
  runtime separately from the V1 target and historical ADR decisions.
  The [compatibility table](status.md#compatibility) follows the sources in 0.4.

  [CI](../.github/workflows/ci.yml) checks local Markdown links and anchors
  and runs the [marked examples](getting-started/verified-commands.md)
  against built executables on Linux GCC, macOS and Windows. The
  [command tests](../scripts/check_documented_commands.py) compare versions,
  persist and reopen a transaction and block, check the candidate genesis
  ceremony, and restart an observer and validator with live RPC queries.
  They verify rejection without rewriting a [schema 3 installation](../tests/fixtures/storage/schema-3)
  from `b785d4b` and copies with historical, invalid or future schema files.
  They also exercise obsolete key, artifact and genesis formats.

  Local Windows validation passed the command and link checks, enabled
  CTest suite and Python diagnostics. The platform evidence is in
  0.12. Differences between replay, CLI audit and profile checks are
  documented in [storage and reload](architecture/storage-and-reload.md#what-restart-checks) and [offline migration](architecture/storage-and-reload.md#offline-storage-migration).

- [x] **0.3 · Low · Build artifacts are committed.**
  `diagnostics/python/dist/*.whl`, `*.tar.gz` and `diagnostics/python/src/nodo_diag.egg-info/` are tracked.
  *Fix:* remove them and ignore them.

- [x] **0.4 · Low · Separate software, wire and storage versions.**
  [VERSION](../VERSION) supplies the software version to CMake.
  [ProtocolVersion.hpp](../include/config/ProtocolVersion.hpp) supplies
  `config::kProtocolVersion`. [StorageSchemaVersion.cpp](../src/storage/StorageSchemaVersion.cpp)
  controls the current and minimum supported directory versions.
  The changelog, network storage label and file wrapper suffixes are
  independent of these compatibility checks. See [current status](status.md#compatibility).

- [x] **0.5 · Medium · Verify and trace external dependencies.**
  The [native lock](../cmake/dependencies.lock.json) and [Python locks](development/python-dependencies.md)
  pin downloads by SHA-256. [CI](../.github/workflows/ci.yml) pins Actions
  by full commit and verifies the cppcheck source archive. The
  [system package policy](development/dependencies.md) identifies the trusted
  host tools and explains how to enforce a reviewed fingerprint.

  [CMake](../cmake/NodoDependencies.cmake) builds BLST from the same verified
  extraction as its headers, runs a [link probe](../cmake/DependencyProbe.c)
  and rechecks staged files before compilation. [Regression tests](../scripts/test_dependencies.py)
  reject missing or altered archives, shadow headers, incompatible libraries,
  changed tool fingerprints and altered reports. [Python tests](../scripts/test_python_dependencies.py)
  also reject a substituted wheel.

  Two clean [offline builds](getting-started/build.md#offline-configuration)
  on each of Ubuntu 24.04 and Windows UCRT64 produced identical SHA-256
  digests within each pair for the CLI, BLST and libcrypto. Each CLI signed,
  finalized and reloaded a local block. Ubuntu ran in a network namespace
  without external interfaces. See the complete CI matrix in 0.12. Independent
  release reproducibility remains open in 8.5.

- [x] **0.6 · Medium · No structured logging.**
  `src/` outside `src/app` contains 30 writes to `std::cout`/`std::cerr`, including `[DEBUG]` prints in `NodeDaemon`, `NodeOrchestrator`, `NodeRpcServer`, `Mempool` and `MempoolBlockProducer`. `ConsensusEventLoop` still has `// debug loop` leftovers.
  *Fix:* add a leveled logger with component tags, and remove stdout writes from library code.

- [x] **0.7 · Medium · Protocol helpers and concepts are duplicated.**
  There are 24 local copies of `isSafeScalar` with diverging limits (for example, the one in `consensus/SlashingEvidence.cpp` takes a `maxSize`), and 16 local `hashString` helpers. Some concepts exist twice:
  - `node::MonetaryPolicy` and `economics::MonetaryPolicy`, whose inflation constant "must stay in sync";
  - `node::SlashingEvidenceRecord` and `consensus::SlashingEvidenceRecord`.

  *Fix:* one shared validation and hashing utility, and one type per concept.
  *Implemented:* scalar and hash implementations are centralized; the two
  differently shaped monetary and slashing records now have distinct names.

- [x] **0.8 · Medium · Layering violations and oversized files.**
  `src/consensus` and `include/consensus` include `node/` headers, which reverses the dependency direction in the module map. They include `NodeRuntime`, `RuntimeBlockPipeline`, `EpochRewardSettlementService`, slashing gossip and more, 23 includes in total. Some files are very large: `CommandLineInterface.cpp` (4.1k lines), `FinalizedBlockArtifactCodec.cpp` (3.7k), `RuntimeBlockPipeline.cpp` (2.1k), `NodeRpcServer.cpp` (2.0k).
  *Fix:* define the narrow interfaces consensus needs from the runtime, and split the files by responsibility. Phases 3 and 4 rewrite these paths.
  *Implemented:* runtime orchestration moved into `node/consensus`, leaving
  `consensus` independent of `node` headers. CLI parsing and stake commands,
  artifact state and codec, RPC transport and handlers, and pipeline execution
  and result validation are split into separate translation units. The large
  codec and CLI methods will be redesigned in later phases.

- [x] **0.9 · Low · Non-English comments.**
  Eight source and header files have Portuguese comments (for example `include/utils/Amount.hpp` and `include/crypto/PrivateKey.hpp`), which breaks the English-only rule in `CONTRIBUTING.md`.

- [x] **0.10 · Low · Swap-prone configuration constructor.**
  `NetworkParameters` is built from 24 positional arguments (see `NetworkParameters::developmentLocal`). Two swapped integers compile silently.
  *Fix:* use a named-field struct or a builder.

- [x] **0.11 · Low · Non-portable arithmetic.**
  `unsigned __int128` is used in consensus math (`ConsensusWeight`, `QuorumCertificateBuilder::requiredVotingWeight`), which builds on GCC and Clang only.
  *Fix:* use a portable checked 128-bit helper, or document the supported compilers.

- [x] **0.12 · High · Validate concurrency, memory safety and integration across the CI matrix.**
  [CI](../.github/workflows/ci.yml) requires
  clean external Debug and Release builds with warnings as errors on Linux
  GCC and Clang, macOS AppleClang and Windows UCRT64. [The driver](../scripts/ci_native.py)
  checks each enabled CTest result, per-case directories, both Unix permission
  masks and the documented CLI workflow. [Legacy key checks](../tests/crypto/KeyEncryptionServiceTests.cpp)
  cover successful migration, invalid KDF parameters and rejection of unsafe
  POSIX permissions.

  [ThreadSanitizer](../scripts/run_tsan.py) exercises the consensus and
  P2P suites, daemon proposals, discovery, RPC, transport and live finality.
  [Coverage reports](development/python-dependencies.md#module-coverage)
  include native modules and Python diagnostics. Require passing ASan, UBSan,
  static analysis, fuzzing, offline verification, documentation and vector
  checks on the same revision. Preserve the [four-validator devnet](../tests/node/FourValidatorDevnetTests.cpp)
  results and [matrix evidence](development/testing-strategy.md#ci-coverage)
  on each change. Depends on 0.5 and 0.13.

  [All 18 jobs](https://github.com/igors93/nodo/actions/runs/50488770876)
  passed on [2a6b452](https://github.com/igors93/nodo/commit/2a6b4528803a5a744ff6d9b2dfbc72a58ec6c91f).
  The [ASan and UBSan run](https://github.com/igors93/nodo/actions/runs/50488770876/job/155786702766)
  passed all 395 enabled cases, including the four-validator TCP devnet.
  [TSan](https://github.com/igors93/nodo/actions/runs/50488770876/job/155786703077)
  passed its 80 cases. The [coverage job](https://github.com/igors93/nodo/actions/runs/50488770876/job/155786703063)
  records native modules and Python diagnostics.

- [x] **0.13 · Low · No shared test framework.**
  All 327 test files define their own `main` and ad-hoc assertion helpers, and each builds a separate executable.
  *Fix:* adopt one test framework with shared fixtures and fewer binaries.
  *Implemented:* CMake groups tests into module runners with stable CTest
  names; source-level `main` functions become named runner entries. Shared
  integration fixtures and the common `require` helper live in `tests/common`.
  Release tests keep assertions enabled.

- [x] **0.14 · Medium · The "local testnet" is not a network.**
  `scripts/testnet_local_multi_node.sh` runs `block produce` independently on each node. The result is N isolated chains with no consensus between them.
  *Fix:* build a real multi-validator devnet (`node run` with `--peer`, for example with docker compose) and run it in CI.
  *Implemented:* `node_FourValidatorDevnetTests` launches four processes over authenticated TCP and checks common finality and audits persisted chains using `auditLoadedRuntime`, including the CLI epoch report checks (3.6). Linux and macOS CTest jobs include it. The fork-based harness is POSIX-only. Archive CI evidence under 0.12.

**Exit gate:**
- CI is green on Linux (GCC, Clang, ASan/UBSan, TSan), macOS and Windows, with `-Werror` and static analysis.
- The docs link check passes, documented CLI examples run, and the docs describe actual behavior.
- A license is present, dependencies are pinned, and logging is in place.
- A devnet with at least 4 validators runs real networked consensus in CI.

**Gate status** · Passed at [2a6b452](https://github.com/igors93/nodo/actions/runs/50488770876). Reopen on any regression.

---

## Phase 1 — Protocol specification and design decisions

**Goal:** write the rules of the L1 down so later phases implement a specification instead of evolving code. Several current design choices are unsafe and must be decided here, because they change data formats and the consensus security model.

The [v1 design contract](spec/protocol-v1.md) defines a future network.
A checked decision still requires independent external review before the
phase gate. Each unresolved contradiction below blocks that gate.

- [x] **1.1 · Critical · Define deterministic V1 state transitions.**
  [Protocol V1 §§3–4](spec/protocol-v1.md#3-state-machine) incorporates the
  [execution rules](spec/state-transitions-v1.md) for genesis allocation,
  lot ownership and IDs, locked deposits, self-bonding, pending changes,
  cancellations, rotation, partial slashes, issuance, integer rounding,
  governance snapshots, ordering, receipts and first rejection.
  The [published cases](spec/v1-transition-vectors.json) cover 58 accepted
  and 56 rejected inputs across all 13 transaction types, five governance
  actions, ten system tags and epoch boundaries. The independent
  [table-based](../scripts/v1_transition.py) and [typed](../scripts/v1_replay/__init__.py)
  implementations reproduce canonical leaves, records, receipts, commitments
  and first errors. [CI checks](spec/vectors-v1.md#state-transition-vectors)
  include an uninterrupted 7,201-height replay and comparison with the C++
  codec. The verification profile in 2.1 supplies historical context.
  Items 3.16 and 3.18 enforce stake backing and monetary lineage.
  Governance activation rules remain in 7.2.

- [x] **1.2 · Critical · The validator weight model is Sybil-amplifiable.**
  `nodo/0.1` used `floor(sqrt(stake))`, so splitting stake across `k` validators
  multiplied voting power by approximately `√k`. The minimum was 0.01 NODO.
  *Decision and implementation:* [ADR 0001](spec/adr-0001-validator-weight.md)
  proves the split invariant and rejects square-root weight, per-validator
  weight caps and naive top-K active-set caps. [Protocol v1](spec/protocol-v1.md)
  requires linear weight backed one-to-one by locked stake. The development
  runtime now uses linear weight, the existing 0.01 NODO minimum, checked
  aggregate weight and version separation. Regression tests cover split stake,
  historical snapshots, minimum stake and overflow. Item 3.16 binds these
  weights to locked principal. Genesis migration, epoch timing and
  active-set resource design remain open.

- [x] **1.3 · Critical · The fault model and quorum are unspecified.**
  The development runtime used `ceil(2W/3)`, which allowed exactly two thirds
  when `W` was divisible by three, contrary to the v1 contract. Parameter
  validation already rejected fractions below two thirds, but accepted higher
  fractions with different liveness assumptions; QC verification accepted
  noncanonical required-weight metadata.
  *Decision and implementation:* [ADR 0002](spec/adr-0002-fault-model-and-quorum.md)
  and [protocol v1](spec/protocol-v1.md) define Byzantine weight `B < W/3`,
  safety before and after GST, and conditional liveness under partial
  synchrony. `nodo/0.3` accepts only the canonical 2/3 parameter pair and
  requires exactly `floor(2W/3)+1` signed weight from the height's validator
  set. QC metadata, construction and vote-pool progress use the same checked
  rule. Boundary and intersection tests cover the decision. System-wide
  safety and liveness still require Phase 4 locking, persistence and formal
  verification; this checkbox records the Phase 1 rule and arithmetic.

- [x] **1.4 · Critical · The validator set changes every block.**
  Previously, replay, commit, reload and import copied the mutable economic
  registry into the next height, so stake and status changes could alter
  consensus membership in the middle of an epoch.
  *Decision and implementation:* [ADR 0003](spec/adr-0003-epoch-validator-sets.md)
  freezes consensus sets for the genesis-defined epoch length (43200
  heights in the development schedule). The final block
  deterministically projects the next set with two-boundary activation delay
  and at most 3333 basis points of voluntary changes in voting weight.
  Excess changes are staged. Mandatory penalty removals take precedence. Proposal and QC paths use the historical set. History stores full
  registries only when the selected set changes. Boundary, staged-churn and
  Sybil-split tests cover the policy. Item 3.16 verifies the collateral of
  the selected set. Light-client transition proofs and dynamic-set formal
  verification remain separate production gates.

- [x] **1.5 · Critical · Unbonding is shorter than any evidence window.**
  [ADR 0004](spec/adr-0004-accountability-windows.md) fixes the development
  evidence limit at 21 validator epochs and unbonding at 28 epochs **and** at
  least 28 days plus the current future-block margin. Execution checks both
  deadlines and retains stake backing every still-slashable historical vote;
  key rotations preserve liability against the successor account. Canonical
  and gossip admission reject expired evidence. New nodes require an
  out-of-band checkpoint no older than 14 days under the v1 design decision.
  BFT time (1.7), guaranteed evidence inclusion (4.9) and automated
  checkpoint enforcement (Phase 5) remain production gates.

- [x] **1.6 · High · The block header is not a header.**
  [ADR 0005](spec/adr-0005-compact-block-header.md) fixes the v1 header layout,
  canonical hash domain, ordered body roots, genesis and parent-QC rules, and
  validation obligations. In the incompatible `nodo/0.6` development format,
  `Block::headerPayload` is compact and contains the ordered record Merkle root,
  record count, receipt and state roots; the serialized body carries records
  separately. Snapshot parsing, block decoding and indexed light-client record
  proofs use the new split. Reordering or substituting records changes the block ID
  or fails decoding. The V1 verifier checks chain ID, protocol version,
  proposer, active and next set roots, parameter root, parent QC and
  evidence root. Live consensus (4.8) and light clients (5.6) must still
  enforce them.

- [x] **1.7 · High · There is no time model.**
  [ADR 0006](spec/adr-0006-bft-time.md) fixes v1 time as a checked function of
  genesis time or the verified parent PRECOMMIT QC's historical-weight lower
  median, with an exact parent-QC hash, timestamp and overflow rules. It
  separates replayable consensus validity from bounded local future-message
  holding, monotonic signing delays and timeout clocks; economic deadlines
  use authenticated BFT header time. An executable `BftTime` reference and
  adversarial median/QC tests anchor the decision. In the incompatible
  `nodo/0.9` development protocol, PRECOMMIT construction and finalized
  artifact matching reject votes timestamped before their block. Exact time
  enforcement across production, voting, import and replay remains in 4.8;
  monotonic adaptive timeouts remain in 4.6, and migration of all economic
  deadlines remains in 6.3. The current proposer-clock path is not a
  production-safe BFT time implementation.

- [x] **1.8 · High · Epoch and block cadence are inconsistent.**
  [ADR 0007](spec/adr-0007-epoch-cadence.md) fixes one v1 model: genesis-bound
  height epochs of `L` blocks with a BFT-time floor of `T` seconds per height.
  Genesis must commit `L`, `T` and exact per-epoch issuance; `T <= 300` and
  `86400 <= L*T <= 604800` seconds. Epoch membership and boundaries use checked height
  arithmetic, while seconds-based accountability uses authenticated BFT time.
  There is no independent epoch-duration field or assumed 365 epochs per year
  in v1. The checked `EpochCadence` reference and boundary/overflow tests
  anchor the rule. The development runtime still has an unused
  `epochDurationSeconds`, 43,200-block validator epochs, 525,600-block
  issuance windows and unenforced target cadence. Genesis parameter wiring,
  exact time enforcement and replay/import parity remain Phase 4 gates;
  replacing economic constants and annualized assumptions remains in 6.1–6.3.
  The current development runtime does not implement this v1 cadence.

- [x] **1.9 · High · Binary format and validation context disagree.**
  Every V1 proposal above height 1 now carries the exact parent PRECOMMIT
  certificate that its header commits to. [ADR 0008](spec/adr-0008-canonical-binary.md#the-exact-parent-certificate)
  fixes how it is obtained and authenticated, the deadline before PREVOTE,
  its bounded cache and what is stored before a vote. The certificate verifies
  against the frozen set of the **parent** height, also across an epoch
  boundary. [Protocol V1 §5](spec/protocol-v1.md#admission-before-prevote)
  orders the rejection codes so that time follows the certificate it needs.
  One table gives the [caps of all 15 kinds](spec/adr-0008-canonical-binary.md#size-limits),
  and nested caps follow from it.

  [V1ProposalAdmission](../src/consensus/V1ProposalAdmission.cpp) and a
  standard-library [Python verifier](../scripts/verify_v1_proposal_vectors.py)
  decide the [published proposals](spec/vectors-v1.md#proposal-and-certificate-vectors):
  alternative certificates, missing data, epoch transitions and nested
  objects. The verifier also compares the documented caps with the ones it
  enforces and requires both documents to state the same container schemas.
  `verifyObjectSignatures` resolves the set of each height. The node's
  [validation context](../src/node/V1ValidationContext.cpp) provides that
  history and checks the executed commitments. Live voting and recovery
  (4.2, 4.8) and network bootstrap (5.3) remain open.

- [x] **1.10 · Critical · Prove mandatory work and user capacity together.**
  **Reference limits implemented. 1.9 and 1.17 are resolved.**
  [ADR 0009](spec/adr-0009-resource-fees.md#joint-capacity-invariant)
  derives the joint minimum from the encoded body, all 32 maximum proofs
  and slash records, 132 settlement records, one full user and its longest
  execution record. Reserve `max_tx_bytes + 64034` body bytes, up to
  1577278 non-user units and the framed receipt budget for singleton sync.
  [V1ResourceFee](../src/economics/V1ResourceFee.cpp) checks the complete
  limits. [V1CanonicalCodec](../src/serialization/V1CanonicalCodec.cpp)
  checks genesis, scheduled rows, action previews, locally executed
  candidates and the aggregate receipt budget. Both reference transitions
  check proposed and executed changes. [Capacity fixtures](spec/vectors-v1.md#joint-capacity-cases)
  cover exact and over-limit cases, including full epoch work.

  The proof reserves two entire legal 1 MiB certificates and charges up
  to 9619 entries. 1.17 proves that every eligible set can produce those
  certificates, and 1.9 supplies the exact parent before validation. The
  figures above include the larger signed header. The
  [maximum settlement](../scripts/test_v1_maximum_settlement.py) executes
  from a certified test checkpoint in both reference engines with 9619
  historical and current validators, 32 maximum proofs and one 128-input
  transaction. The two results match at 68407 body bytes, 166 receipts
  and 1613615 units. The [native check](../scripts/check_v1_capacity.py)
  validates both full certificates, exact metering and rejection of a
  re-signed proposal carrying a corrupt parent signature. Item 3.10 covers
  [block capacity](protocol/block-capacity.md). Item 3.12 preserves these results
  through native execution and replay.

- [x] **1.11 · High · There is no protocol upgrade mechanism.**
  [ADR 0010](spec/adr-0010-protocol-upgrades.md) fixes a governance-approved,
  content-addressed rule schedule, sequential versions, four full future
  epochs of notice, first-height-of-epoch activation, an old-rule boundary
  commitment, governed cancellation, advisory client signalling and
  fail-closed historical replay. The `V1UpgradeSchedule` reference and vectors
  test the arithmetic and commitments. The development network has no
  V1 upgrade runtime. Item 3.15 covers recoverable installation. Item
  7.1 must enforce activation and replay on every validation path before V1
  is advertised or launched.

- [x] **1.12 · Medium · Define the V1 execution boundary.**
  [ADR 0011](spec/adr-0011-fixed-function-v1.md) fixes v1 as a
  fixed-function L1 with exactly 13 transaction types, five typed governance
  actions and thirteen state domains. There is no VM, contract deployment,
  arbitrary calldata execution, plugin fallback or user-defined storage in
  V1. The `V1FixedFunctionPolicy` reference rejects unknown types,
  noncanonical action shapes and extra bytes. Its tests cover the closed
  registry. This closes the Phase 1 **decision**. The V1 codec has typed
  decoding. The verifier and its pending queue enforce closed dispatch.
  Live V1 signing remains in 4.8. Programmable V2 requires a
  separate rule set under 1.11 and must pass 9A–9D before commercial use.

- [x] **1.13 · High · V1 defines two proposer schedules.**
  [Protocol V1](spec/protocol-v1.md) and [ADR 0012](spec/adr-0012-proposer-selection.md)
  now define one ranking per height using the frozen set from 1.4.
  [The C++ schedule](../src/consensus/V1WeightedProposerSchedule.cpp)
  restores normalized priorities, adds stake, breaks ties by ascending
  raw ID and cycles through that order. [Admission](../src/consensus/V1ProposalAdmission.cpp)
  checks creator and signer separately. Debit the old primary only once,
  carry surviving IDs across key and weight changes, initialize entrants
  and normalize for the next height, including after consecutive failures.

  [Shared vectors](spec/vectors-v1.md#weighted-proposer-vectors) compare
  14 schedules and 58 accepted transitions with two Python engines and
  native ranking, domain-12 bytes and recomputed state roots. The
  [bounded models](spec/adr-0015-consensus-formal-model.md#what-the-tests-establish)
  derive the rank independently. TLC checks the 13 small projections
  and exhausts 155 distinct states across five multi-height scenarios.
  The full-width case runs in Python and C++. The same value survives
  four scheduled signers under 1.16. Consensus progress and runtime
  activation remain separate gates in 1.15 and 4.8.

- [x] **1.14 · Medium · Liveness faults have no accountability.**
  [ADR 0013](spec/adr-0013-liveness-accountability.md) defines a complete
  epoch window from verified parent QCs, authenticated per-validator counts,
  a strict 75% participation threshold, bounded reversible inactivity
  suspension, re-entry and resource reservation. QC absence cannot prove
  operator fault, so it never slashes stake. The development penalty and
  score codecs now reject `MANUAL_REVIEW` and unimplemented penalty reasons.
  The `V1LivenessAccountability` reference and adversarial tests cover
  missing, duplicate, subquorum and wrong-set QCs, boundary resets and set
  transitions.
  This closes the Phase 1 **decision**. Item 2.1 verifies V1 state and
  records. Live consensus (4.8), sync proofs (5.3) and suspension/score
  execution (6.3–6.4) remain mandatory before activation.

- [x] **1.15 · High · Model checks do not establish the claimed progress property.**
  [ADR 0015](spec/adr-0015-consensus-formal-model.md) records the bounded
  result, reductions and assumptions. The [C++ model](../src/consensus/V1ConsensusFormalModel.cpp)
  now executes independent deliveries, journal writes, crashes, restarts
  and real PREVOTE, PRECOMMIT and decision steps. The
  [signed trace](../tests/consensus/V1ProposalAdmissionTests.cpp) binds
  1.3 quorum arithmetic and the 1.13 ranking to the immutable 1.16 value.
  [Negative controls](../tests/consensus/V1ModelCounterexampleTests.cpp)
  reproduce failures of the signing and lock rules.

  [Pinned TLC](../scripts/check_v1_models.py) explored 113069 distinct
  states for asynchronous safety and 6028 and 450 for the two fair
  recovery configurations. The [decision witness](spec/adr-0015-consensus-formal-model.md#decision-witness)
  reaches unanimous decision at state 45. Removing fairness admits
  indefinite stuttering. The required CI job publishes bounds, counts,
  input hashes, logs and available traces even on failure. This closes
  the single-height reachability check. It assumes synchronization and
  leaves general progress, changing sets and daemon behavior to 4.8 and
  4.11.

- [x] **1.16 · Critical · Locked V1 values have no stable identity across rounds.**
  The header is now the immutable value. Its round and proposer record who
  created it, and kinds 7 and 15 carry a separate round and proposer that
  authorize it. [One value across rounds](spec/adr-0008-canonical-binary.md#one-value-across-rounds)
  binds votes, locks, both certificate types, evidence, kind 12 and the
  child's parent to the same block ID and network. A certificate states its
  network and target once, so it cannot mix targets. Evidence names the
  authorizing signer.

  The published `round_trace` keeps one value through two proposers and two
  rounds to finality. It rejects another value under the same proof, a header
  with a rewritten round and a false offense. Both codecs and both
  [transition references](../scripts/test_v1_transition_invariants.py) check
  it. [ADR 0015](spec/adr-0015-consensus-formal-model.md#how-model-values-map-to-v1-objects)
  maps model values to these fields.

  The 1.13 ranking authorizes the creator and each later signer at their
  respective rounds. The [boundary vectors](spec/v1-proposal-vectors.json)
  keep one block ID through rounds 0, 1, 6 and `u64::MAX`, rejecting
  an unscheduled signer or creator without changing the wire format.
  Runtime locks and reproposals remain in 4.1.

- [x] **1.17 · Critical · Membership and snapshot sizes exceed the specified formats.**
  Genesis is valid only if its complete supply divided by the minimum stake
  is at most 9,619. Distinct stake backs every member, so no later set can
  pass the bound and [no validator is selected away](spec/adr-0001-validator-weight.md#membership-bound).
  Certificate entries keep only voter, time and signature. A certificate
  signed by all 9,619 members takes 1,039,070 bytes with the longest chain
  ID, so every quorum and weight distribution fits the 1 MiB cap. The codec,
  the state value cap and both schedules use the same bound.

  Kind 13 is now a [state page](spec/adr-0008-canonical-binary.md#state-pages)
  with a complete range proof. [V1SnapshotReader](../src/serialization/V1SnapshotReader.cpp)
  verifies the canonical page sequence as a stream. A CHECKPOINT carries the
  header, the set that certifies it and its certificate, so a path can cross
  epochs.

  [V1SizeLimitTests](../tests/serialization/V1SizeLimitTests.cpp) and the
  Python encoder agree on the bytes of 1,024, 1,025 and 9,619 members, the
  smallest quorum of 6,413, the largest proposal and artifact, 256 receipt
  effects and a state over 4 MiB. 9,620 members, 257 effects and one effect
  above the artifact reserve fail. Mandatory evidence removals can leave one
  to three members. The C++ window and both transition references accept them
  and keep the four-member floor for genesis and voluntary changes.

  No V1 message requests a snapshot page yet. 5.3 must add that request
  within the closed message registry or through a new version.

- [x] **1.18 · Critical · Review the cooperative protection rules.**
  Turn [ADR 0018](spec/adr-0018-cooperative-protection.md) and
  [ADR 0019](spec/adr-0019-protection-work.md) into a testable
  successor specification. Freeze individual 3,600-second cycles, service
  coverage, slice origin and length, proof cutoffs, deadline equality,
  dispute resolution, work weights, targets, budget partition, rounding
  and settlement bounds. Specify a zero-balance CPU path with no stake or
  prepaid fee. Publish independent worked vectors for incomplete hours,
  staggered starts, departures, time jumps and policy changes. Specify
  which finalized facts open, renew, expire or cancel each task. Define
  admission before every hour, replacement work when demand disappears
  and treatment of a network shortfall without fabricated coverage. Review
  what each proof establishes and prevent duplicate demand. Depends on
  1.7–1.12 and 1.17. Keep V1 closed.

  *Completed for Phase 1 design only.* The [reference profile](spec/cooperative-protection.md)
  fixes 60 consecutive one-minute slices per individual hour,
  admission and renewal, exact evidence windows, redistribution,
  fractional carry and bounded settlement. The [service catalogue](spec/protection-services.md)
  identifies each underlying need, its lifetime, replacements and the
  limits of each proof. The [worked cases](spec/protection-vectors.md)
  and [55 fixed vectors](spec/protection-vectors.json) have an
  [independent checker](../scripts/verify_protection_vectors.py) in CI.
  The review identified a benefit from related participants leaving
  early below target. Keep live payments disabled pending 6.4–6.5,
  6.9 for custody and 6.11–6.14. Apply the 1.19 funding limits.

- [x] **1.19 · Critical · Specify successor funding and genesis.**
  Publish normative vectors for [ADR 0020](spec/adr-0020-genesis-and-monetary-policy.md).
  Freeze the exact allocation, release and coverage tests, time sources,
  service and treasury limits, funding order, operator eligibility and
  canonical credit order. Prove membership and amount bounds with an
  ongoing budget. V1 relies on a finite schedule. Define refusal of new
  commitments before capacity runs out. Preserve prior claims and the
  historical V1 treasury schedule. Depends on 1.17–1.18.

  *Completed for Phase 1 design only.* The [successor rules](spec/genesis-funding.md)
  fix the 51 original lots, operator checks, two clocks, coverage tests,
  duty and treasury windows, credit order and source accounting.
  The [capacity proof](spec/genesis-funding.md#capacity-proof-for-ongoing-funding)
  reserves possible issuance before accepting a commitment and preserves
  existing claims, including fractions. The [worked examples](spec/genesis-funding-vectors.md)
  and [100 fixed vectors](spec/genesis-funding-vectors.json) have an
  [independent checker](../scripts/verify_genesis_funding_vectors.py)
  in CI. The isolated profile keeps V1 issuance and replay separate.
  Codec, persistence, settlement, governance and launch gates remain open.

- [x] **1.20 · High · Specify everyday use and privacy boundaries.**
  Define the off-chain request, receipt, refund and order lifecycle under
  [ADR 0021](spec/adr-0021-everyday-payments.md). Separate addresses,
  chain identity and transaction rules by profile. Specify when a client
  can prove a credit or must show an unresolved payment. Document public
  fields, private stores, service disclosures, recovery and retention
  under [ADR 0022](spec/adr-0022-privacy.md). Include remote queries,
  merchant devices and customer, operator and worker data. Preserve
  canonical evidence. No V1 extension. Depends on 1.17–1.19.

  *Completed for Phase 1 design only.* The [reference rules](spec/everyday-payments.md)
  separate profiles and native credits from requests, order matching,
  delivery and refunds. Missing history leaves payment unresolved.
  The [privacy policy](spec/payment-privacy.md) defines role access,
  remote disclosure, retention and recovery without altering evidence.
  The [worked decisions](spec/payment-decisions.md) and
  [104 synthetic cases](spec/payment-decisions.json) have an
  [independent checker](../scripts/verify_payment_decisions.py) in CI.
  Actual codecs, proof verification, client trials and privacy controls
  require 2.16, 5.12, 6.15, 8.10–8.12 and 9C–9D. The external Phase 1
  review remains a separate exit requirement.

- [x] **1.21 · Critical · Qualify hybrid archival and service continuity.**
  Review [ADR 0023](spec/adr-0023-hybrid-archival.md) and the
  [protocol archive](spec/protocol-archive.md) against 1.17–1.20.
  Keep the 1.18 vectors reproducible. Publish separate, independently
  checked cases for exhaustion, missed discovery, review at the exact
  cutoff, repeated failures, concurrent restoration, forfeiture and
  consumption across workers, services and versions. Test helper costs,
  operator independence and a missing checker. Bound review latency,
  capacity, storage and verifier overhead under sustained deficits.
  Freeze pause evidence, approval and resource limits. Cover threshold
  equality, time jumps, pending disputes, prior credits and resumption.
  Test version inventories, missing dependencies, recovery window
  equality and offline replay. Reject activation without evidence of
  affordable continuous custody, including periods with no paid hours.
  No change to V1.

  *Completed for Phase 1 design only.* The [qualification profile](spec/hybrid-archival.md)
  records the review against 1.17–1.20 and freezes rounds, reviews,
  helper units, checker independence, review latency, storage, checker
  overhead and an added capacity reservation. A supermajority pause of a
  9,619-member set needed one record of about 641 KB, beyond the 1.18
  reservation. Approvals now arrive in batches of 128 within at most 127
  heights. The profile fixes package inventories, recovery windows,
  offline drills and an activation test that requires committed
  continuity funding without counting paid hours. The [worked cases](spec/hybrid-archival-vectors.md)
  and [132 fixed vectors](spec/hybrid-archival-vectors.json) have an
  [independent checker](../scripts/verify_hybrid_archival_vectors.py) in
  CI. The 1.18 vectors and the published joint capacity table are
  unchanged. Profile 2 of the [2.14 codecs](spec/protection-evidence.md)
  adopts the pause batches. Live custody, recovery, suspension and
  offline builds remain in 5.9, 6.9, 7.1, 7.10 and 8.5.

**Exit gate:**
- Specification v1 is published under `docs/spec/` with test vectors.
- Decisions 1.2–1.15 are recorded as architecture decision records.
- The model checker runs reproducibly under the assumptions in 1.15. The model and normative bytes agree on re-proposal identity and the schedule.
- At least one external reviewer with BFT experience has reviewed the specification.

---

## Phase 2 — Encoding, hashing and cryptography

**Goal:** implement the byte-level base defined in Phase 1. Every higher layer hashes, signs, and stores these bytes.

- [x] **2.1 · Critical · Integrate V1 codecs with node admission and historical replay.**
  Resolved in the [verification-only node profile](protocol/v1-verification.md).
  The [typed context](../src/node/V1ValidationContext.cpp) starts from a
  pinned chain, genesis and rule digest. [Genesis derivation](../src/consensus/V1GenesisState.cpp)
  reconciles lots, balances and validator backing. Only executed and certified
  history advances the parent, sets, parameters, proposer order and upgrade
  schedule. The node uses the offense, parent and current heights separately.
  Snapshot pages require an exact finalized header and a valid range proof.

  [Production, PREVOTE checks and finalization](../src/node/V1BlockPipeline.cpp)
  and [storage, reload, import and sync](../src/node/V1ArtifactStream.cpp)
  share the selected validator and [native execution](../src/consensus/V1Execution.cpp).
  The [peer receiver](../src/node/V1NetworkAdmission.cpp) checks sessions,
  requests and nested objects. The closed registry retains all 15 kinds,
  13 transaction types, five actions, 21 messages and 13 state domains.

  [Two reference engines](../scripts/generate_v1_node_vectors.py) generate
  2881 consecutive certified heights. [Native replay](../tools/V1EpochReplay.cpp)
  and [CLI integration](../scripts/test_v1_node.py) exercise key rotation,
  delayed QCs, old-key evidence, wrong parents, invalid signatures, false
  execution commitments, atomic batch failure and restart. The
  [activation test](../tests/node/V1ActivationTests.cpp) executes a governed
  successor announcement through height 2592, rejects a false digest and
  stops at the unsupported version before and after durable reload.

  Dependencies 1.1, 1.9 and 1.16–1.17 are resolved. Keep V1 signing and
  advertisement disabled. The development daemon stays on [ADR 0016](spec/adr-0016-runtime-binary-profile.md).
  Item 3.10 uses this path for capacity checks. Live consensus, fast sync
  and migration remain open in 4.8, 5.3 and 7.1.

- [x] **2.2 · High · Hashes are strings.**
  Hashes travel as 64-character hex `std::string`. `MerkleTree::hashNode` hashes the concatenation of two hex strings, which doubles the input. The magic strings `"GENESIS"` and `"SNAPSHOT"` stand in for hashes.
  *Fix:* add a fixed 32-byte hash type and remove the string sentinels.
  *Implemented:* `crypto::Hash256` holds 32 raw bytes, parses only canonical
  lowercase hex and renders hex only at text boundaries (headers, RPC, CLI,
  logs, file names). Block, transaction, Merkle, state-root, consensus,
  storage, snapshot and sync types carry it. Merkle and sparse-Merkle nodes
  and pruner proofs hash the raw child digests, and binary codecs write fixed
  32-byte hash fields. `core::BlockParent` uses the all-zero ID at genesis
  and a nonzero parent ID above height zero. Phase 3.5 separates pinned
  headers from blocks. Nil votes and absent roots are `std::nullopt`. Roots and IDs
  change, so the runtime is `nodo/0.8` and refuses `nodo/0.7` peers, genesis
  documents and data directories. The binary codec and schema versions are
  bumped. The separate runtime commitments and signing interfaces are covered by 2.12.

- [x] **2.3 · High · Hash failures are silent.**
  `nodo_hash_bytes` ([`hash.c`](../src/crypto/hash.c)) returns `void` and writes an empty string when OpenSSL fails. Callers can compare two empty "hashes" as equal.
  *Fix:* make hashing failure fatal or propagated.
  *Implemented:* both hexadecimal helpers return explicit success or failure,
  clear stale output on failure, and publish a complete 64-character digest
  only after the checked binary SHA-256 operation succeeds. The OpenSSL context,
  algorithm, initialization, updates, finalization and 32-byte result length
  are checked. C++ callers propagate failures or, for P2P evidence capture,
  record the failure and skip persistence. Discovery uses the 32-byte digest
  directly instead of decoding hex with a zero-byte fallback. Known V1 vectors,
  invalid arguments, provider failure injection and caller propagation pass;
  the full Windows CTest run passed all 349 applicable tests. Eight POSIX-only
  real-TCP tests remain disabled on Windows by the existing test configuration.

- [x] **2.4 · High · The Merkle tree is mutable.**
  `MerkleTree::buildRoot` sorts leaves, so their order is not committed. It also duplicates the last node on odd levels: `[a,b,c]` and `[a,b,c,c]` produce the same root (the CVE-2012-2459 class). The tree size is not committed either.
  *Fix:* an RFC 6962-style tree with ordered leaves, no duplication, and the size in proofs.
  *Implemented:* the development tree preserves leaf order, splits every
  subtree at the largest power of two below its size, uses distinct leaf and
  interior-node domains over raw 32-byte digests, and commits the nonempty
  tree size in a separate root domain. The current binary profile writes
  a four-byte big-endian count in `MerkleTree::countedRoot`.
  Ordinary and block-record inclusion proofs bind the leaf index and tree
  size and reject malformed paths, directions, placeholder hashes and header
  count mismatches. Sparse-tree proofs retain their fixed 256-bit key paths;
  the normative V1 binary Merkle implementation and vectors remain intact.
  The incompatible development commitments advance the runtime to
  `nodo/0.9`, rejecting `nodo/0.8` configurations and data. Order, duplicate,
  structural-ambiguity and invalid-proof regressions pass, including the
  CVE-2012-2459 class. The full Windows CTest run passed all 350 applicable
  tests; eight preexisting POSIX-only real-TCP tests remain disabled.

- [x] **2.5 · Medium · The sparse Merkle tree is rebuilt for every root.**
  `StateRootCalculator` builds a new 256-level pointer tree (`std::vector<bool>` keys) from all accounts and validators on every call.
  *Fix:* use an incremental authenticated structure (compact SMT or JMT). Phase 3 persists it in the storage engine.
  *Implemented:* a persistent compact binary Patricia SMT keeps one leaf per
  live 32-byte key and one branch per divergence, with cached sibling hashes
  and the prior development root and 256-step proof semantics. Account and
  validator mutations update only affected paths; deletions collapse branches,
  while immutable snapshots share unaffected nodes. Root calculation is
  constant-time, and key-bound inclusion and absence proofs reject malformed
  paths and placeholder leaf hashes. The live tree uses at most `2n - 1`
  reachable nodes for `n` leaves, and storage remains a separate Phase 3
  concern. Reference full-depth rebuilding, mutation-cost and node-count tests
  pass. The normative V1 Merkle vectors remain unchanged. The full Windows
  CTest run passed all 350 applicable tests; eight preexisting POSIX-only
  tests remain disabled by the existing configuration.

- [x] **2.6 · High · Signed objects are malleable.**
  `crypto::Signature` carries `createdAt`, which is serialized with the signature but not signed: both providers sign `bindMessage(message, domain)` only. A relayer can change the bytes of a transaction, vote or QC without invalidating any signature. Byte comparisons of finalized records, as in `PersistentBlockStateSync`, then become unreliable.
  *Fix:* remove `createdAt` from signatures, or bind it into the signed message.
  *Completed:* removed `createdAt` from `crypto::Signature`, `SignatureProvider::sign`, `KeyPair::sign`, `Signer`, `SignatureBundle`, and `ArchiveSignature`; all required temporal fields remain inside the authenticated message payloads (`Transaction.timestamp`, `ValidatorVoteRecord.createdAt`, `QuorumCertificate.voteTimestamps`, `SignedBlockProposalMessage.proposedAt`, `PeerHelloMessage.createdAt`, and archive heights). Enforced strict canonical lowercase hex on all public keys, signatures, and bitmaps; included `reasonHash` in V3 aggregatable vote payloads (`NODO_VALIDATOR_VOTE_PAYLOAD_V3`) and `QuorumCertificate.voteReasonHash` (with per-reasonHash quorum grouping in `BlockFinalizationPhase`) so no serialized byte of a vote or QC is unauthenticated; enforced exact field counts and canonical round-trip in `SignedBlockProposalMessage::deserialize`; upgraded archive registration/proof binary schemas to V2 without unsigned timestamps; and advanced the development protocol to `nodo/0.11`, rejecting legacy `Signature{...;createdAt=...}` encodings, V1 archive binaries, and `nodo/0.10` peers/data fail-closed while leaving the normative V1 binary codec untouched. Tampering, Ed25519 high-S and hex-case malleability, legacy rejection, and `PersistentBlockStateSync` byte-consistency tests pass; the full Windows CTest run passed all 353 applicable tests (eight preexisting POSIX-only real-TCP tests remain disabled).

- [x] **2.7 · High · No BLS proof of possession.**
  `VALIDATOR_REGISTER` and `VALIDATOR_KEY_ROTATE` carry a BLS public key authorized only by the owner's Ed25519 signature (`TransactionBuilder::buildSignedValidatorRegistration`), so anyone can register someone else's key. `Bls12381SignatureProvider::aggregateSignatures` adds public keys without proof of possession, which allows a rogue-key attack if aggregation is ever used.
  *Fix:* require a proof of possession under a dedicated DST at registration and at rotation.
  *Completed:* the development BLS path now requires a canonical, key-bound
  96-byte PoP under its dedicated DST in validator registration, key rotation,
  genesis, registry restoration and aggregation. The owner-signed transaction
  commits to the proof; invalid or missing proofs fail closed. Development
  payload, genesis and state-codec versions were advanced while the normative
  Ed25519 V1 codec and vectors remain unchanged. Rogue-key, tampering,
  authorization, canonical encoding and propagation tests pass. The complete
  Windows CTest run passed all 351 applicable tests; the eight existing
  POSIX-only tests remain disabled by the unchanged configuration.

- [x] **2.8 · Medium · Quorum certificates are O(n).**
  A QC carries every individual vote and is verified signature by signature.
  *Fix:* once 2.7 is in place, switch to an aggregate signature plus a signer bitmap.
  *Completed:* `QuorumCertificate` now carries a single 96-byte compressed
  BLS12-381 G2 aggregate signature, a canonical LSB-first signer bitmap
  indexing `ValidatorRegistry::eligibleValidatorAddresses()` with exact byte
  length and zero padding bits, and the ordered per-signer vote timestamps
  committed under the aggregate signature for BFT-time calculation. Every
  participating key must carry a `VerifiedBlsPublicKey` PoP witness verified
  under item 2.7; votes use V2 aggregatable payloads authenticating block
  height, block/parent hashes, round, decision and timestamp, and
  `Bls12381SignatureProvider` uses single-pairing verification for identical
  timestamps and grouped multi-pairing verification across distinct timestamps.
  Individual `ValidatorVoteRecord` and `DoubleVoteEvidence` accountability and
  slashing paths remain intact. Development protocol advances to `nodo/0.10`,
  rejecting legacy `votes=[...]` QCs and `nodo/0.9` peers/data while keeping
  the normative Ed25519 V1 codec and vectors untouched. Security, insufficient
  quorum, forged signature, bitmap-manipulation, storage/sync, V1-isolation and
  performance tests pass; the full Windows CTest run passed all 352 applicable
  tests (eight preexisting POSIX-only real-TCP tests remain disabled).

- [x] **2.9 · Medium · Secrets are not wiped.**
  Private keys are hex `std::string` values (`PrivateKey`) that get copied freely and are never wiped. `OPENSSL_cleanse` is used nowhere, and the `memset` calls in `KeyEncryptionService` can be optimized away.
  *Fix:* a non-copyable secure buffer type that cleanses on destruction.
  *Completed:* `crypto::SecureBuffer` (`SecureMemory.hpp`) is a non-copyable,
  movable buffer whose cleansing allocator wipes every block it releases with
  `OPENSSL_cleanse`: on destruction, growth, shrinking resize and `wipe()`.
  A `ScopedWipe` guard covers stack secrets on every exit, and secret digests
  are written straight into secure memory (the hash boundary also cleanses its
  stack digest copies). `PrivateKey` holds raw key bytes in a `SecureBuffer`
  and is move-only; `KeyPair` copies share one immutable `PrivateKey` instead
  of duplicating it. The Ed25519 and BLS providers sign from those bytes and
  wipe `blst_scalar` temporaries. `KeyEncryptionService` keeps the derived
  AES key and all decryption output, including the unauthenticated GCM
  plaintext of a failed decryption, in secure memory and borrows passwords and
  plaintext as `std::string_view`. `KeyStore` reads, assembles, writes
  (unbuffered) and canonically compares key files in secure memory through a
  view-based `KeyValueFileCodec` parser. `OutofProcessSigner` keeps its key
  in a `PrivateKey`, the CLI reads passwords into secure memory, and peer
  sessions keep X25519 ephemeral keys, ECDH and HKDF output and the session
  AES key in secure memory without retaining the shared secret. Key files,
  envelopes, derived keys, session ids and encrypted frames are byte-for-byte
  unchanged against vectors captured before the change. Wipe-on-release, move,
  key-sharing, golden-vector and fault-injection tests (every OpenSSL failure
  stage of key encryption and decryption) pass; the full Windows CTest run
  passed all 359 applicable tests (eight preexisting POSIX-only real-TCP tests
  remain disabled).

- [x] **2.10 · Medium · The key-file KDF is weak.**
  Key files use PBKDF2-HMAC-SHA256 with 200,000 iterations (`KeyEncryptionService::PBKDF2_ITERS`).
  *Fix:* Argon2id (or scrypt) with versioned parameters and a migration path.
  *Completed:* replaced PBKDF2-HMAC-SHA256 with Argon2id v1.3 (RFC 9106) in `KeyEncryptionService` (`NODO_ENC_V2:argon2id;v=19;m=<KiB>;t=<iters>;p=<lanes>:<lower_hex>`), using OpenSSL 3.2+ `EVP_KDF("ARGON2ID")` natively with a bit-for-bit verified RFC 9106 portable fallback for OpenSSL 3.0 toolchains, 32-byte CSPRNG salt, 12-byte CSPRNG GCM nonce, and length-prefixed GCM AAD binding both `keyId` and the versioned KDF header. Default parameters are `v=19, m=65536 KiB (64 MiB), t=3, p=1`, with strict minimum/maximum resource bounds (`m` in `[19456, 262144]` KiB, `t` in `[2, 16]`, `p` in `[1, 8]`, `MAX_ENVELOPE_BYTES = 16384`) enforced before any KDF allocation; all derived keys and working buffers live in `SecureBuffer` and are cleansed via `OPENSSL_cleanse`. New password-encrypted key files use Argon2id (`NODO_ENC_V2`). Local development keys can be plaintext. A legacy `NODO_ENC_V1` PBKDF2 envelope inside a supported `NODO_KEY_FILE_V4` file can be migrated in place via `KeyEncryptionService::migrateEnvelope`, `KeyStore::migrateKeyEncryption` (with pre-commit constant-time private-key verification and atomic file replacement), and the CLI command `nodo keys migrate --key-id <id>`. RFC 9106 reference vector, cross-backend equivalence, wrong-password, tampering, corruption, DoS-parameter resistance, legacy compatibility, safe migration, and secure-wipe tests pass; the full Windows CTest run passed all 360 applicable tests (eight preexisting POSIX-only real-TCP tests remain disabled).

- [x] **2.11 · High · Verify decoder coverage and independent signatures.**
  [Decoder coverage](development/decoder-coverage.md)
  maps corpus files to observed production calls and limits. The
  [boundary review](development/decoder-boundaries.md) includes indirect
  decoders. Preserve the truncated and header-only cases, canonical round
  trips, signed inconsistent certificates, compact evidence and atomic replay.
  [ADR 0016](spec/adr-0016-runtime-binary-profile.md) documents the independent
  BLS signatures, proofs of possession and aggregate PREVOTE and PRECOMMIT
  certificates. [Instrumented fuzzing](https://github.com/igors93/nodo/actions/runs/50488770876/job/155786703208)
  and [sanitizer replay](https://github.com/igors93/nodo/actions/runs/50488770876/job/155786702766)
  each verified 542 inputs across 14 targets on commit
  `2a6b4528803a5a744ff6d9b2dfbc72a58ec6c91f`. The archived reports
  refer to that revision. CI checks the expanded corpus on each new commit.
  Depends on 0.12, 2.1 and 2.7–2.8. Continuous fuzzing
  remains in 9.5.

- [x] **2.12 · High · Separate authenticated fields from presentation.**
  [ADR 0016](spec/adr-0016-runtime-binary-profile.md) fixes the typed
  development profile and the read-only migration from schema 4 to the
  schema 5 representation. [Governance](../src/node/GovernanceExecutor.cpp)
  commits numeric actions, typed outcomes, tallies, votes and execution
  fields. [Presentation](../src/node/GovernancePresentation.cpp) renders
  labels in the CLI and RPC. The authored motion commitment is a semantic
  input. [Artifact validation](../src/node/GovernanceArtifactValidator.cpp)
  reconstructs the complete treasury section from replay.
  [Signing coverage](crypto/cryptography.md#signing-and-replay-coverage)
  distinguishes fixed identifiers, typed digests, optional vote targets
  and local key aliases. External signer metadata has a separate version.

  The [independent vectors](spec/governance-profile-vectors.json) cover
  16 composite roots and signed headers across both profiles, actual
  treasury payment and eight malformed states. [C++](../tests/serialization/GovernanceProfileVectorTests.cpp)
  reproduces execution, migration and BLS verification.
  [CLI](../tests/app/CommandLineInterfaceTests.cpp) and
  [presentation tests](../tests/node/GovernancePresentationTests.cpp)
  preserve signed bytes and roots across wording changes. [Replay tests](../scripts/check_documented_commands.py)
  verify the pinned old installation without rewriting it and reject
  incompatible versions, pins and roots. Windows Debug and Release each
  passed 389 enabled tests and replayed 591 inputs across 14 targets.
  Eight POSIX-only cases require hosted runners.

  Depends on 1.9, 2.1 and 2.2. Item 3.15 stores both images. Production
  activation remains gated by 7.1. The projected root cannot replace a certified
  root. Keep V1 signing and advertisement disabled. Durable signing and
  remote custody remain in 4.2–4.3 and 8.1.

- [x] **2.13 · High · Complete proposal admission and compact evidence.**
  The two-header proofs under ADRs 0008 and 0016 remain fixed at 1,459 bytes
  in V1 and 954 bytes in the metered runtime. They need only both signed headers and
  the authenticated validator set of the offense height. The signature binds
  the supplied certificate bytes even if the certificate is inapplicable.

  *Completed:* every complete proposal is tied to the local network and tip,
  and [any attached PREVOTE certificate](protocol/consensus.md#proposals-and-locks)
  must certify that block, height and parent in an earlier round with the
  historical set, whatever the local lock.
  [One runtime check](../src/consensus/ProposalJustification.cpp) serves
  ingress, unlocking and the local proposer before it signs.
  [V1 admission](../src/consensus/V1ProposalAdmission.cpp) and the object
  verifier share the equivalent codec check and run it before execution.

  [Eighteen signed attachments](spec/vectors-v1.md#signed-prevote-attachments-and-detached-evidence)
  at a key rotation cover network, height, round, value, both parent
  commitments, step, set, weight and signature. Python and C++ decide them
  independently, and each rejected proposal still yields a valid proof.
  The [TCP test](../tests/node/RealTcpProposalTests.cpp) sends two 1 MiB
  proposals between two nodes. Both sign a genuine certificate that
  certifies only one of them. It
  follows the proof through detection, gossip, restart, key rotation,
  inclusion, finality, replay and block sync to one 10% penalty, and shows
  that an unlocked validator votes only for the certified proposal.

  That test exposed two defects, both fixed. `TcpTransport` waited for a
  whole frame in the kernel buffer, so a maximum proposal never arrived on
  Windows or Linux. [Authenticated reads](../src/p2p/TcpTransport.cpp) are
  now incremental within the same frame limit. Restoring a pending proposer
  proof rewrote its detection time, conflicted with the stored file and
  stopped the node from starting.

  Linux GCC and ASan with UBSan each passed all 398 tests, including the
  eight process-based TCP scenarios, and TSan passed its 81. Windows Debug
  passed all 390 enabled tests. Each of two Release runs passed 389, with
  one intermittent file replacement error in a different test that passed
  alone (3.7). Reverting each of 16 checks or fixes made a test fail.

  Queue selection and expiry remain in 4.9, reproposals in 4.1 and blocking
  writes in 5.1. Depends on 1.16, 2.1 and 2.8.

- [x] **2.14 · Critical · Authenticate protection evidence.**
  Specify and test separate successor codecs and signing domains for
  enrollment, session start and stop, assignments, challenges, responses,
  coverage proofs, finalized outcomes, interval summaries and credits.
  Version the exact public inputs for replay ranges, proof aggregation,
  encoding metadata, fragment recovery and sampling. Reject proofs from
  the wrong task or program even when the final digest matches.
  Bind the chain, rule hash, anchor, task, beneficiary, key, session,
  cycle and slice. Define canonical deduplication across workers, relays
  and task types. Reject stale, oversized, replayed or ambiguous records
  before counting them. Require independent positive and negative vectors,
  decoder limits and fuzzing. Bind the persistent key, round, attempt,
  independent checker, verifier dependencies and fallback. Specify
  authenticated pause decisions, package manifests, handovers and
  recovery records. Depends on 1.18, 1.21 and 2.1–2.13.

  *Completed.* The [specification](spec/protection-evidence.md) fixes
  prefix `0x5001` for the 1.18 profile and `0x5002` for the profile
  frozen by [1.21](spec/hybrid-archival.md), 18 record kinds,
  a `PROT/SIGN/` domain per signing role and typed leaves for system
  records, whose signing names are reserved. Records bind chain, genesis,
  rule hash, anchor, need, program, public inputs, beneficiary, key,
  session, cycle and slot. Versioned inputs cover replay ranges,
  aggregation, encodings, fragment recovery and sampling. Profile 2 binds
  round, original trigger, verifier dependencies, fallback and the
  reserved checker, and accumulates pause approvals in batches of at most
  128 until the decision's effective height. The [test-only gate](../src/protection/ProtectionEvidenceGate.cpp)
  checks authentication, windows, uniqueness and consistency before any
  accounting. It has no payment path and settlement throws.

  [1,156 decisions and 190 codec cases](spec/protection-evidence-vectors.md)
  are stated by hand. The [independent checker](../scripts/verify_protection_evidence_vectors.py)
  and the [C++ tests](../tests/protection/ProtectionEvidenceVectorTests.cpp)
  reproduce every decision and transcript. A [probe](../fuzz/ProtectionProbe.cpp)
  agrees with the checker on 2,820 mutated inputs. Cases include a wrong
  task with the matching output digest, stale and forked anchors, replays,
  duplicate work across workers and task types, the CPU hour from 1.18,
  redistribution, pause batches at exactly two thirds, rounds and
  protocol packages.
  [Restart tests](../tests/protection/ProtectionEvidencePersistenceTests.cpp)
  resume every scenario from durable snapshots, interrupt each atomic
  write and reject damaged, foreign and reordered snapshots. The
  `protection_evidence` [fuzz target](../fuzz/ProtectionEvidenceFuzzer.cpp)
  covers both codecs, snapshot restore and admission. V1, the runtime
  codec and both signing registries refuse the new prefixes and domains.
  On Windows Release with GCC 16.2, 431 of 440 enabled tests passed and
  cppcheck found nothing in the new sources. The nine others exceed 300
  seconds identically on the unchanged parent revision. Hosted CI has not
  run this change.

  Any later change to profile 2 takes a new profile number. Real service
  proofs, persistence of
  committed state, transport and settlement remain in 6.4, 3.21, 5.11
  and 6.11. Keep payments disabled.

- [x] **2.15 · Critical · Authenticate the genesis author and all funding sources.**
  Specify network-bound signing inputs for the creator and independent
  operators without self-referential hashes. Pin the approved manifest
  independently. Encode principal types, lots, clocks, coverage evidence,
  reservations, source debits and release receipts. Reject substitutions,
  test keys, aliasing, duplicate owners, malformed schedules, rounding
  overflow and extra allocations. Compare independent encoders and
  negative vectors. Depends on 1.19 and 2.14.

  *Completed.* The [specification](spec/funding-evidence.md) fixes prefix
  `0x5101` and nine record kinds: terms, operator records, the approved
  manifest, genesis, vesting clocks, coverage tests, release receipts,
  reservations and source debits. Records before genesis bind chain ID,
  genesis time and rule hash. Records after genesis bind chain ID, genesis
  ID and rule hash. Operators sign with the owner key and prove possession
  of the consensus key. The creator signs the manifest once. Terms and
  operator records name no manifest or genesis hash, so changing the
  creator signature changes only the genesis ID. The manifest must hold
  exactly the 51 derived lots. The [test-only verifier](../src/funding/FundingVerifier.cpp)
  checks a genesis against independently published pins. It refuses
  another network, a substituted creator, an unpinned document, bad
  signatures, terms an operator did not sign, an unreviewed operator or
  control entity, published test keys and shared keys, accounts or
  control entities. Its books admit clocks, coverage tests, installments,
  bootstrap withdrawals, reservations and debits only with exact derived
  amounts and checked 128-bit sums. The creator holds no key or record
  after genesis, and payments stay disabled.

  Checking the 1.19 capacity requirement showed that validator and
  treasury credits draw on thousands of five-second reservations. Their
  debits therefore name per-epoch and per-year aggregates, while
  protection debits keep at most 100 reservations. The
  [largest encodings](spec/funding-evidence.md#encoded-lengths-and-capacity)
  give 75 mandatory records and 309,078 framed bytes per block. That fits
  the receipt limit beside 1.18 and 1.21 but not the body, so funding
  data stays out of the body.

  [36 genesis cases, 67 codec cases and 92 book decisions](spec/funding-evidence-vectors.md)
  are stated by hand. The [independent checker](../scripts/verify_funding_evidence_vectors.py),
  which has its own Ed25519 verifier and encoder, and the
  [C++ tests](../tests/funding/FundingEvidenceVectorTests.cpp) reproduce
  every decision and transcript and rebuild the terms, operators and
  manifest from their fields. A [probe](../fuzz/FundingProbe.cpp) agrees
  with the checker on decoding and record IDs for 2,002 mutated inputs.
  The `funding_evidence` [fuzz target](../fuzz/FundingEvidenceFuzzer.cpp)
  covers the codec, genesis verification and admission, and its corpus
  replay passes. V1, the runtime codec and the protection decoder refuse
  the new prefix, and no other registry knows a `FUND/SIGN/` domain. On
  Windows Release with GCC 16.2, 433 of 442 enabled tests passed and
  cppcheck with the CI options found nothing in the new sources. The nine
  others are the same pre-existing 300-second timeouts recorded for 2.14.
  Hosted CI has not run this change.

  Persistence of the books, settlement queues, reservation timing against
  chain time and real operator independence remain in 3.22, 6.12–6.14,
  7.9, 8.9 and 9C–10.

- [x] **2.16 · High · Publish interoperable request and receipt vectors.**
  Encode the [1.20 request and receipt decisions](spec/everyday-payments.md).
  Freeze a bounded off-chain format and dedicated signing context. Match
  QR, link and file decoders across two implementations. Bind issuer,
  fresh ID, purpose, network, genesis, native recipient, exact raw amount,
  opening anchor and last height. Reject ambiguous numbers, duplicates,
  extra fields, unsafe links, changed keys, namespace confusion and
  noncanonical encodings. Keep request signatures unusable as spending
  authority. Include standalone payment evidence fixtures. Depends on
  1.20, 2.1–2.5 and 2.12. Leave V1 registries unchanged.

  *Completed.* The [specification](spec/payment-requests.md) fixes prefix
  `0x5201` for three off-chain documents. The signed request binds the
  1.20 tuple: version, purpose, profile, chain, genesis, native asset,
  destination, exact raw amount, random 16-byte ID, opening height and
  block, last height and issuer key, in at most 313 bytes. The optional
  merchant acknowledgement names the request, credit identity, amount,
  status and a linked revision. The evidence bundle carries V1 headers
  from the agreed anchor, the final certificate, the frozen set, the
  transfer, its receipt and the recipient lot with Merkle proofs. Each
  signature has its own `PAY/SIGN/` domain. The request key can never
  control the destination, and no document verifies as a transaction.
  One canonical `NODO-PAY:` base32 text serves links and QR codes. The raw
  bytes serve files. All three carriers yield the same document, and
  every alternate spelling or unsafe link is refused.

  The [vectors](spec/payment-request-vectors.md) state 61 document, 67
  carrier, 24 opening, 20 evidence, 8 match, 18 acknowledgement and 30
  decimal cases by hand. The evidence is built from the published
  [V1 node vectors](spec/v1-node-vectors.json), and the writer checks that
  re-running them reproduces every block. The [independent checker](../scripts/verify_payment_request_vectors.py)
  and the [C++ tests](../tests/payment/PaymentRequestVectorTests.cpp)
  reproduce every decision. A [probe](../fuzz/PaymentProbe.cpp) agrees
  with the checker on carriers, document bytes and IDs for 2,344 inputs,
  and the `payment_documents` [fuzz target](../fuzz/PaymentDocumentFuzzer.cpp)
  replays its corpus. V1, the runtime, protection and funding decoders
  refuse the prefix, and their signing registries stay unchanged. On
  Windows Release with GCC 16.2, 435 of 444 enabled tests passed and
  cppcheck with the CI options found nothing in the new sources. The nine
  others are the pre-existing 300-second timeouts recorded for 2.14.
  Hosted CI has not run this change.

  Successor evidence awaits its native proof rules. Verification against
  live histories, spendability, wallet storage, device trials and the
  external review remain in 5.12, 6.15, 8.10–8.12 and 9C–9D.

**Exit gate:**
- Publish a per-version matrix linking every signed object to its producer, verifier, negative vectors and durable consumers. Keep development and V1 fixtures separate.
- All consensus objects use the specified encoding and pass the published vectors.
- Hash binary protocol objects with typed digests. Keep defined text fields canonical and exclude diagnostic renderings from commitments.
- Proof of possession is enforced.
- The fuzzers run in CI with a defined CPU budget and no open crashes.

---

## Phase 3 — State, execution and storage engine

**Goal:** a state machine and storage layer whose cost per block does not grow with chain length, and that survives a crash at any instruction.

- [x] **3.1 · Critical · Stage commits without copying the whole runtime.**
  [Certified commits](../src/node/RuntimeBlockPipeline.cpp) now stage a
  runtime whose growing collections share immutable entries. Publication
  follows validation and, when configured, successful persistence. Full
  fast-sync snapshots are built automatically at validator epoch boundaries.
  [V1 execution](../src/consensus/V1ExecutionState.cpp) shares unchanged
  state and Merkle paths. [V1 storage](../src/node/V1ArtifactStream.cpp)
  appends verified batches with a recovery journal.
  *Remaining verification* includes profiling large live account sets and
  long histories with the [commit benchmark](development/testing-strategy.md#certified-block-benchmark)
  and independent replay. Items 3.3 and 3.19 cover restart and per-domain
  updates respectively.

- [x] **3.2 · Critical · Bound the memory used by finalized history.**
  The [persistent store](../src/storage/PersistentChainStore.cpp) backs
  block, hash, finality, validator-set, state-root and supply lookups with
  bounded caches. Staged versions share immutable history and publish
  pending entries before the manifest. Normal restart streams verified
  artifacts. Explicit full artifact audits can retain the complete list.
  [V1 verification](protocol/v1-verification.md) uses private temporary
  files for older headers, proposer orders and validator sets.
  [Regression tests](../tests/node/BoundedHistoryStorageTests.cpp) exercise
  eviction, historical reads, interrupted publication, reload and sync.
  *Remaining verification* includes the Phase 3 long-history run. Track
  checkpoint representation and safe retention separately in 3.5 and 3.17.

- [x] **3.3 · Critical · Hot paths replay from genesis.**
  [PersistentChainStore](../src/storage/PersistentChainStore.cpp) now persists
  an authenticated, SHA-256-checksummed tip protocol state
  ([PersistedTipState](../include/storage/PersistedTipState.hpp)) in
  crash-safe A/B double-buffered slots (`tipstate.a` / `tipstate.b`) alongside
  the five history tables from 3.2, reusing 3.1's incremental domain encodings.
  [NodeDataDirectory](../src/node/NodeDataDirectory.cpp),
  [FinalizedBlockStore](../src/node/FinalizedBlockStore.cpp) and
  [LocalArtifactImportService](../src/node/LocalArtifactImportService.cpp)
  commit the tip state together with the staged indices and bind the tip
  artifact file SHA-256; interrupted publications roll back uncommitted slots
  above the manifest height while preserving the prior committed slot.
  [RuntimeAccountStateBuilder](../src/node/RuntimeAccountStateBuilder.cpp),
  [NodeRuntime::cachedAccountStateAtTip](../src/node/NodeRuntime.cpp),
  [RuntimeStateVerifier](../src/node/RuntimeStateVerifier.cpp),
  [ProtocolInvariantChecker](../src/node/ProtocolInvariantChecker.cpp),
  [ProtocolStateTransition::replayNextBlock](../src/node/ProtocolStateTransition.cpp),
  [GovernanceArtifactValidator](../src/node/GovernanceArtifactValidator.cpp)
  (reusing `StateArtifactValidator`'s verified incremental execution via
  `FinalizedArtifactValidationContext`), CLI submission paths and
  [RuntimeStateLoader](../src/node/RuntimeStateLoader.cpp) now operate from the
  persisted, cryptographically authenticated tip state and apply only
  incremental deltas when needed. Full replay from genesis is preserved for
  [ChainAuditor](../src/node/ChainAuditor.cpp),
  `RuntimeStateLoadMode::FULL_REPLAY_AUDIT`, `verifyHistorical`,
  `replayAccountStateViewFromGenesis`, `calculateLatestStateRootFromGenesis`
  and controlled recovery.
  Normal opens check synchronized index metadata and boundary records.
  Sparse or unclean tables and full audits retain the index scan.
  [IncrementalStateHotPathTests](../tests/node/IncrementalStateHotPathTests.cpp)
  and [PersistentChainStoreTests](../tests/storage/PersistentChainStoreTests.cpp)
  check bounded opening reads, state, receipts and fee parity, recovery of
  damaged slots after verified replay, and preservation of published indices
  during interrupted catch-up. [Local import](../tests/node/LocalArtifactImportServiceTests.cpp)
  and [CLI tests](../tests/app/CommandLineStakeTests.cpp) cover duplicate
  older blocks and tip-only rewards and slashing queries. Decoding the live
  accounts and typed registries still depends on their size. Item 3.19
  pages the historical monetary rows. Item 3.6 covers atomic publication.

- [x] **3.4 · Critical · Index finalized history by absolute block height.**
  [Blockchain](../src/core/Blockchain.cpp) and the
  [persistent store](../src/storage/PersistentChainStore.cpp) distinguish
  genesis, a pinned checkpoint, the available body range and the finalized
  tip. A checkpoint at B supplies the parent hash and state for B + 1.
  [Replay](../src/node/ProtocolStateTransition.cpp) authenticates that
  starting state. [Reload](../src/node/RuntimeStateLoader.cpp) preserves
  the lower bounds of the five history indices even when the cached state
  lags the manifest. The V1 verifier tracks the last accepted header height
  across batch rollback and journal replay.

  - [Storage and isolation](../tests/node/HistoryVersionIsolationTests.cpp)
    cover a nonzero base, cold lookups, bounded caches and a durable suffix
    beyond the replay cursor.
  - [Snapshot consumers](../tests/node/SnapshotHeightConsumerTests.cpp)
    exercise BlockProductionPhase, the NodeOrchestrator proposal and
    finalization callback, BFT time, fork choice, gossip, sync recovery,
    light headers and RPC by height and hash at heights 8 and 9.
  - [Authenticated restart](../tests/node/history/AuthenticatedHeightTests.cpp)
    covers pin and genesis mismatch, missing proofs and bodies, catch-up,
    invariant checks, independent suffix audits and a change in voting
    weight at the 950,400 to 950,401 epoch boundary.
  - [Epoch participation and settlement](../tests/node/EpochRewardSettlementServiceTests.cpp)
    cover a complete 43,200-block window above a large base. Missing
    participation or prior scores prevent settlement.
  - [Local installation and audit](../tests/app/CommandLineHistoryTests.cpp)
    distinguish verification, explicit installation and the scope of
    partial-history audits. See [operator instructions](development/sync-pruning-snapshots.md#installing-an-authenticated-base).

  Item 3.17 enforces the local retention rules. Provider evidence and
  recovery under failure remain in 6.9 and 9B.4.

- [x] **3.5 · High · Separate authenticated checkpoint headers from block bodies.**
  [AuthenticatedCheckpointHeader](../include/core/AuthenticatedCheckpointHeader.hpp)
  holds the original header and its verified checkpoint evidence. The
  [local installer](../src/node/AuthenticatedReplayBase.cpp) recomputes the
  block ID, verifies the independent pin, certificate, validator window and
  full state, then saves the canonical header separately. Restart checks the
  same proof even when a newer tip cache exists. The manifest binds the exact
  certificate because its vote timestamps determine BFT time.

  [Blockchain](../src/core/Blockchain.cpp) counts and enumerates only real
  bodies. The first successor must extend the authenticated parent and carry
  both protocol commitments. Storage rejects the obsolete frame type.
  [Fork choice](../src/consensus/ForkChoice.cpp) checks finality and conflicting
  pins even when the retained range is empty.

  - [Local installation and restart](../tests/node/history/AuthenticatedHeightTests.cpp)
    cover modified headers, votes, state, receipts, missing files, catch-up
    and an epoch transition.
  - [Consensus and RPC](../tests/node/SnapshotHeightConsumerTests.cpp) cover
    an alternate valid certificate, finalization and queries at the boundary.
  - [Storage](../tests/storage/PersistentChainStoreTests.cpp) checks both
    opening modes. [Manifest-only import](../tests/node/FastSyncImportTests.cpp)
    rejects activation without changing the live state or sync cursor.

  [Operator instructions](development/sync-pruning-snapshots.md#installing-an-authenticated-base)
  explain how to reinstall older checkpoint directories. Authenticated
  snapshot retrieval over the network remains open in 5.3.

- [x] **3.6 · Critical · Publish finalized history in one durable transaction.**
  [Single and batch publication](../src/node/FinalizationTransaction.cpp)
  validates the staged state, linked blocks, exact QCs and supply deltas
  against the parent and authenticated checkpoint. A checksummed journal
  records the previous table boundaries, index metadata, signed consensus
  slots and summary. The manifest selects the complete version after the
  artifacts, indices, state and next-height cursor have been synchronized.
  [Recovery](architecture/storage-and-reload.md#finalized-block-persistence)
  rolls back preparation or checks the published version and retries
  maintenance. Uncertain outcomes stop signing. The [vote writer](../src/node/consensus/DurableVote.cpp)
  reserves the intent and stores each exact vote before exposure.

  [Epoch reports](../src/node/CommittedEpochReports.cpp) derive from
  confirmed supply deltas and treasury executions. [Parity tests](../tests/node/CommittedEpochReportsTests.cpp)
  cover CLI, daemon, sync, audit, nonzero checkpoints and failed maintenance.
  [Crash tests](../tests/node/FinalizationCrashTests.cpp) kill the writer
  after each observed write, flush, rename and journal removal for a single
  block and a two-block batch. Both authenticated reload and full replay
  must agree on one tip, the exact QC per block, indices, consensus cursor
  and pending transactions. [Storage tests](../tests/storage/PersistentChainStoreTests.cpp)
  also interrupt recovery and exercise torn table writes and hash index resizing.
  The Windows run covered 96 single-block and 123 batch process terminations,
  eight live I/O faults and sixteen interrupted vote writes. All 403 enabled
  CTest cases passed. The eight POSIX multi-process cases remain platform-specific.
  Depends on 3.1–3.4. Required by 3.7, 3.14–3.17 and 4.2.

- [x] **3.7 · High · Validate durable file replacement on Windows.**
  [File publication](../src/storage/AtomicFile.cpp), [chain storage](../src/storage/PersistentChainStore.cpp)
  and [V1 appends](../src/node/V1ArtifactStream.cpp) now flush the original
  writing handle with `FlushFileBuffers` on Windows. A write-through rename
  publishes a sibling temporary file. [Bounded retries](../src/storage/FileReplacement.hpp)
  distinguish sharing and byte-range locks from permanent permission errors.
  Local readers coordinate with replacement. An inaccessible journal or
  state slot cannot be classified as corrupt solely because opening it failed.

  Windows NTFS tests cover [concurrent readers and read-only destinations](../tests/storage/AtomicFileSecurityTests.cpp),
  [locked tables and state slots](../tests/storage/PersistentChainStoreTests.cpp),
  [pruning recovery](../tests/node/history/PruningTests.cpp),
  [interrupted V1 appends](../tests/node/V1ActivationTests.cpp) and
  [finalized single and batch commits](../tests/node/FinalizationCrashTests.cpp).
  The Windows trace covered 101 forced process terminations for a single
  block and 132 for a batch. [Storage loss tests](../tests/node/StoragePowerLossTests.cpp)
  recover five simulated disk images and reject four that lost acknowledged
  data. The [CI comparison](../scripts/check_storage_recovery.py) requires
  matching commitments from 14 native runs on the same revision.

  **Verification scope.** Windows Debug and Release produced identical
  commitments for all four outcomes. Ten process-interruption rehearsals
  covered five barriers for both batch sizes. The [native matrix](getting-started/testing.md#storage-durability-checks)
  still needs to run on this revision. Physical power-loss qualification remains pending
  for each device, filesystem and cache configuration. Use the
  [external lab procedure](getting-started/testing.md#external-power-interruption-checks)
  to collect that evidence, including metadata durability on Windows.

- [x] **3.8 · High · Index retained transactions and blocks.**
  [Block hashes](../src/storage/PersistentChainStore.cpp) resolve to absolute
  heights. [Transaction and record IDs](../src/storage/RecordIndex.cpp)
  resolve to a height and a position within that block. The store verifies
  both mappings during append and flushes them before manifest publication
  under 3.6. [Recovery](architecture/storage-and-reload.md#block-and-transaction-indexes)
  checks retained bodies and indexed occurrences, rebuilds missing or damaged tables
  and respects the authenticated base from 3.4. A checkpoint has no body row.

  [RPC and light proof queries](../tests/node/IndexedRpcTests.cpp) use the
  committed view from 3.9 for all indexed reads.
  Tests cover CLI production, local import, sync, checkpoint installation,
  restart, staging and damaged tables. With caches disabled, hits decoded one
  body and misses decoded none at heights 4, 8, 12 and 32. The same read
  counts held for [storage queries](../tests/storage/PersistentChainStoreTests.cpp)
  with 8 to 2,600 bodies, including table growth. The [Windows run](getting-started/testing.md#indexed-history-checks)
  passed all 404 enabled tests, including 101 single-block and 132 batch
  process terminations with lookup and mempool checks after recovery.

  In the [disk benchmark](development/testing-strategy.md#certified-block-benchmark)
  on Windows Debug at height 512, median times over 15 reads were 319.4 µs
  for block 1 by hash, 224.2 µs for its transaction and 63.5 µs for an absent
  ID. These are local storage measurements with application caches disabled.
  The RPC tests measure work and lock scope independently.

- [x] **3.9 · High · Isolate RPC reads from consensus.**
  The [publisher](../src/node/NodeRpcView.cpp) checks the authenticated
  base, finalized tip, certificate and state root. Disk-backed publication
  also requires a matching manifest and completed transaction from 3.6.
  Each [read](../src/node/NodeRpcServerHandlers.cpp) retains one immutable
  version with shared state trees and a fixed upper bound for the 3.8
  indexes. Readers never acquire the runtime mutex. Transaction admission
  stays serialized and returns a retryable error under contention.

  The [concurrency checks](getting-started/testing.md#rpc-concurrency-checks)
  completed 1,370 reads with eight clients and a tip check across ten
  certified commits. The [daemon](../tests/node/DaemonRpcProgressTests.cpp)
  finalized four blocks under 1,536 reads from six clients and served the
  previous version at all eight manifest boundaries. Tests also covered a
  paused reader, rollback, uncertain durability and authenticated restart.
  All 406 enabled tests passed on Windows and both load tests passed three
  additional runs. RPC authorization and request costs remain in 8.3.

- [x] **3.10 · Critical · Enforce deterministic block capacity before signing.**
  The [development meter](../src/core/BlockCapacity.cpp) and
  [V1 codec](../src/serialization/V1CanonicalCodec.cpp) enforce the
  [capacity rules](protocol/block-capacity.md) from 1.10, 1.17 and 2.1.
  Production reserves the complete mandatory suffix before selecting users.
  Execution charges local receipts, lots, effects, proofs and historical
  membership. The [signing check](../src/node/consensus/BlockSigningValidation.cpp)
  runs before a proposal, vote or durable vote reservation. The
  [transport check](../src/node/BlockTransportCapacity.cpp) reserves a full
  certificate and measures the actual finalized singleton response.

  [Development](../tests/node/BlockCapacityPathsTests.cpp) and
  [V1](../tests/node/V1CapacityPipelineTests.cpp) fixtures compare production,
  voting, finalization, replay, sync, import and restart. The
  [boundary tests](getting-started/testing.md#block-capacity-checks) cover
  inclusive limits, zero signing calls for oversized candidates, epoch work
  with and without user transactions and the last byte of the signed response.
  The development ledger reserves space for 795 participants at 5,000,000
  units. V1 retains 9,619 and remains verification-only. All 411 enabled
  Windows tests passed. Item 3.12 adds fee and mempool pricing checks.

- [x] **3.11 · Medium · Use checked, nonnegative monetary amounts.**
  [Amount](../include/utils/Amount.hpp) checks the original sign and width
  before conversion, stores unsigned units and checks every debit and credit.
  Proportional calculations use 128-bit intermediates. Only `AmountDelta`
  represents a signed change in supply. The [historical encoding](economics/monetary-policy.md#monetary-values-and-historical-data)
  retains the previous eight bytes and rejects the reserved high bit.
  The [regression tests](getting-started/testing.md#monetary-arithmetic-checks)
  cover malformed input, aggregate overflow, rejected operations with
  unchanged state, issuance, stake, penalties, fees, rewards and treasury.
  A signed transfer spends the maximum balance including its fee. Replay
  and audited restart reproduce the balances and supply after the burn.
  All 414 enabled Windows tests passed. The V1 verifier completed 226
  invocations through height 2,881. Item 3.16 adds genesis collateral and
  effective slashing burns. Item 3.18 reconciles live supply and lots.
  Receipt-level slashing review remains in 6.10.

- [x] **3.12 · High · Implement deterministic resource metering and full fee burns.**
  [Block capacity](protocol/block-capacity.md) applies the 1.10 schedule
  to executed receipts and reserves the mandatory records, slash steps,
  epoch settlement and both consensus updates. The parent and historical
  rules determine the price. The development profile `nodo/0.15` commits
  resource fields and burns the complete offer, including overpayment.
  Both queues simulate nonce prefixes, limit sender work and compare
  fee rates by exact multiplication. A failed preview publishes no state.

  [Regression checks and measurements](getting-started/testing.md#resource-metering-measurements)
  cover production, voting, certified commit, import, sync and replay,
  including fee changes and restart. All 415 enabled Windows tests passed.
  Native V1 execution reproduced the two reference engines at 9,619
  validators, 32 proofs, 166 receipts and 1,613,615 units. Indexed
  maturity and membership queries skip unrelated history. The treasury
  traverses the live prefix it must spend. Keep the V1 reference for
  upgrades. Item 3.19 keeps V1's exact positional root. Activating
  a new commitment on an existing chain requires 7.1. Live V1 signing
  remains in 4.8.

- [x] **3.13 · Medium · Publish persistent ARCHIVE and NORMAL retention policies.**
  [Storage modes](development/sync-pruning-snapshots.md#retention-and-pruning)
  preserve the installed proof, headers, QCs, checkpoint records, archive
  commitments and local history needed for replay, settlement and audit.
  ARCHIVE keeps every local body queryable and preserves available
  checkpoint snapshots. NORMAL limits historical queries and can retire
  eligible snapshots. **Body deletion stays blocked under 3.17.**

  The [retained history view](../src/node/history/RetainedHistory.cpp)
  applies one interval to height, hash and transaction lookups. The 3.6
  manifest moves the upper bound and a journaled policy publication can
  resize the window at the same height. The 3.8 tables retain all local
  positions, including repeated record aliases. [RPC](development/json-rpc-public-api.md#historical-availability)
  distinguishes a known excluded entry from a local miss or an unavailable
  prefix. A reader already in progress keeps its original interval.

  [Recovery tests](getting-started/testing.md#storage-mode-checks) cover
  eight forced process interruptions on Windows, a 27-block batch with
  both journals pending, loss of both indexes, widening and restoration
  of snapshots from verified history. Replay rejects a substituted QC
  even when the checkpoint ID is unchanged. All 416 enabled Windows tests
  passed. Eight multi-node tests are disabled on that platform.

- [x] **3.14 · Critical · Retain operator alarms for locally rejected certified blocks.**
  [Certified execution](../src/node/CertifiedBlockAlarm.cpp) authenticates
  the exact parent, next height and historical PRECOMMIT quorum before
  staging a transition in the runtime, synchronization or artifact import.
  The consensus loop checks a rejected proposal against individual votes
  and complete gossip certificates. Invalid peer input cannot arm the
  barrier. Rejections retain the canonical block, QC, unpublished prefix,
  commitments, failure stage and reason across restarts. Local I/O errors,
  missing history and interrupted execution have distinct diagnostics.

  [Offline reconciliation](operations/certified-block-alarms.md) requires
  approval of the exact evidence ID, successful execution and verified
  replay of the committed result. It uses the 3.6 transaction and archives
  the evidence before permitting a restart. Unresolved incidents block
  signing, publication, pruning and replacement of the replay base.

  [Recovery checks](getting-started/testing.md#certified-block-alarm-checks)
  cover eleven execution stages, ten forced process terminations, an
  unpublished two-block batch, invalid certificates, conflicting evidence,
  stale signers, a pinned checkpoint and recovery after publication.
  All 419 enabled Windows tests passed. Eight multi-node tests are
  disabled on that platform.

- [x] **3.15 · High · Recoverable storage migration at a finalized boundary.**
  [StorageMigration](../src/node/history/StorageMigration.cpp) derives
  both generations from authenticated replay. For schema 4 it requires
  independent genesis and tip pins and preserves the original signatures,
  certificates, proposal IDs, codecs and governance evidence. The typed
  projection has a separate root. Historical profiles use genesis-bound
  fingerprints because their headers predate V1 rule-set commitments.

  The [V1 adapter](../src/node/history/V1Migration.cpp) verifies the
  finalized version and rules, boundary QC, approved schedule and exact
  bundle, vector and migration hashes. It restores the pages independently
  and checks all leaves, roots, validator set and supply. Unknown transitions
  fail closed. The [journal](../src/node/history/MigrationJournal.cpp)
  binds each immutable image and receipt to the preceding manifest. Recovery
  replays the source before publication. A completed retry verifies the same
  bytes without reapplying the transition. See the
  [operator procedure](architecture/storage-and-reload.md#offline-storage-migration).

  The [interruption tests](../tests/node/history/StorageMigrationTests.cpp)
  covered 63 forced process exits across both generations and three more
  during recovery on Windows. The [V1 tests](../tests/node/V1ActivationTests.cpp)
  exercised approved and unsupported transitions through height 2592.
  All 422 enabled Windows Debug tests and six focused Release tests passed.
  Eight POSIX cases were disabled on Windows. Live successor execution,
  authorization of a new consensus root and signing remain gated by 7.1.

- [x] **3.16 · Critical · Bind voting power to unique locked stake lots.**
  The [genesis builder](../src/config/NetworkParameters.cpp) validates the
  exact amount, owner, validator and deterministic lot ID before assigning
  weight. The locked issuance enters initial supply once, separately from
  liquid balances. The [development profile](spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
  introduced genesis document V3 and staking kind 323 at `nodo/0.16`. A legacy
  weight cannot establish ownership. The pinned 0.13 replay reader
  reproduces the old bytes solely for historical verification.

  [Stake lots](../src/node/StakingRegistryLots.cpp) use unique funding
  transaction IDs after genesis. Restoration replays each movement,
  including partial debits, withdrawal holds, activations and key changes.
  [Verification](../src/node/StakeBacking.cpp) checks conservation per lot
  and reconciles liquid balances plus locked stake with live supply.
  Slashing burns the principal actually consumed by each proof. A frozen
  set uses collateral reserved at the start of its epoch. Mandatory
  removals apply at the next boundary even when voluntary churn is full.
  Voting and withdrawal checks follow one validator's key history.
  Validators with the same owner cannot borrow each other's principal.

  The [backing tests](../tests/node/StakeBackingTests.cpp) exercise signed
  registrations and deposits, cross-validator substitution, authenticated
  replay and rehashed snapshots. The [lot tests](../tests/node/StakingRegistryLotsTests.cpp)
  cover duplicate IDs, maturity, spending, rotation and saturated penalties.
  The [governance tests](../tests/node/GovernanceStakeBackingTests.cpp)
  check duplicate votes across rotations. The [checkpoint tests](../tests/node/history/AuthenticatedHeightTests.cpp)
  cover restart and reject retroactive collateral. The [slashing pipeline](../tests/consensus/CanonicalSlashingPipelineTests.cpp)
  rejects omitted and mistimed penalty burns. Item 3.18 links each
  locked position to the signed debit or pinned genesis allocation.

  All 425 enabled Windows Debug tests passed. Eight POSIX cases were
  disabled. The V1 verifier completed 238 invocations through height
  2,881. C++ and Python agreed on 17,376 inputs. The documented command
  checks passed for 234 CLI calls and eight daemon sessions with live RPC.

- [x] **3.17 · Critical · Bound normal-node history and recover from authenticated checkpoints.**
  [ADR 0014](spec/adr-0014-bounded-storage-and-proof-of-archival.md)
  defines the retention rules for the following local operations.

  - [x] [Checkpoint continuation](../src/node/history/FullProtocolStateSnapshot.cpp)
    binds prior validator scores, unsettled participation, the evidence
    window and the archive frontier to an independently trusted checkpoint.
    Verify the original header, state, stake and QC. Reject obsolete kind
    313 snapshots and incompatible or incomplete continuations.
  - [x] [Local installation](development/sync-pruning-snapshots.md#installing-an-authenticated-base)
    publishes the proof, state, indexes, signing cursor and up to four
    verified successors with one manifest. Stream longer verification
    requests. Test [process death and interrupted retries](../tests/node/history/CheckpointInstallCrashTests.cpp),
    [voting, production, settlement and restart](../tests/node/history/AuthenticatedHeightTests.cpp)
    and [HTTP queries](../tests/node/NodeRpcServerHttpTests.cpp).
  - [x] [Exercise the planner](../tests/node/history/PruningTests.cpp) with
    a verified recovery replay, retention floors, signed responses from
    distinct operators and segment membership in an isolated history.
    Recheck the publication, pin and surviving snapshots after proof
    collection. Reject changes during the trial. Rehearsal results cannot
    authorize deletion. Interrupt each permitted snapshot, page and cache
    removal. Repeat recovery after a second interruption and compare
    surviving bytes with an uninterrupted release.
  - [x] [Measure one million linked bodies](development/bounded-history-benchmark.md)
    from genesis and above a pin. Across [24 reopenings](development/bounded-history-windows-317.csv)
    the Windows reader retained at most eleven resident bodies and
    sixteen cached hashes. Both runs removed their temporary stores.

  **Enforced V1 limits.** The measured memory bound applies to history access.
  Item 3.19 bounds development tree updates and pages old monetary rows.
  Live state, retained obligations and immutable disk history can still grow.
  V1 keeps every local body and reports zero authorized body deletions.
  Its journal accepts only scheduled snapshots and derived caches.
  A successor must prove operator independence, assignments, sufficient
  finalized replicas and retrieval under failure before enabling deletion.
  Provider proofs belong to 6.9, cooperative settlement to 6.11 and
  recovery drills to 9B.4. A paid hour grants no deletion authority.
  Network acquisition of authenticated snapshots remains in 5.3.

- [x] **3.18 · Critical · Require authenticated monetary lots at every transition.**
  The [development profile](spec/adr-0016-runtime-binary-profile.md#monetary-lot-ledger-kind-325)
  commits `coin_lots` in `nodo/0.17`. The [ledger](../src/node/MonetaryLots.cpp)
  reconstructs ownership and consumed IDs from genesis, signed orders,
  epoch evidence, deposit decisions and slashes. Each transaction and
  its funding check share a rollback boundary. The final balance sheet
  includes liquid accounts, the treasury reserve, active and pending
  stake, unbonding and open deposits. It must match issuance less burns.
  The [V1 reference](../src/consensus/V1ExecutionState.cpp) retains its
  own canonical lot rows and verifies original allocations, scheduled
  issuance, treasury movements and deposit outcomes.

  [Runtime tests](../tests/node/MonetaryLotsPipelineTests.cpp) exercise
  missing, repeated, spent, unauthorized and insufficient inputs during
  admission, production, voting, finalization, restart, checkpoint
  recovery and peer import. [Governance tests](../tests/node/MonetaryGovernanceLotsTests.cpp)
  check approval, rejection and expiry through replay and snapshots.
  [V1 tests](../tests/node/V1CapacityPipelineTests.cpp) exercise certified
  blocks and compare all execution paths. Earlier development roots
  cannot be upgraded by inferring lots from balances.

  All 428 enabled Windows CTest cases passed, including failure recovery
  and the 3,750,000-unit boundary. Eight POSIX multi-process tests are
  disabled on Windows. C++ and Python agreed on 17,376 inputs. The
  command suite passed 234 CLI calls and eight daemon sessions with
  RPC checks. V1 verification reached height 2,881 in 238 invocations.

  Depends on 1.1, 2.1, 3.6 and 3.16. Items 6.3, 6.10 and 7.7 retain their
  separate requirements. Item 3.19 changes the commitment to this ledger.

- [x] **3.19 · Critical · Incremental state commitments and restart limits.**
  The [development profile](architecture/incremental-state-commitment.md)
  `nodo/0.18` commits six keyed trees, the account and validator-weight
  SMT roots and the supply object. A row change touches a single path
  with at most 256 branches. The outer positions and summary lengths
  remain fixed. Normative V1 vectors and ordered, rank-bound leaves are
  unchanged. The [0.17 projection](development/commitment-migration.md)
  keeps its source and journals both roots without reusing old finality
  for a new commitment. Live activation on an existing chain requires 7.1.

  The [store](../src/storage/TipPages.hpp) appends changed rows and
  ancestors, flushes the pages and publishes a bounded A/B directory
  under the 3.6 journal. [Boundary and rollback tests](../tests/storage/IncrementalTipStateTests.cpp)
  cover the 16 MiB object and 64 MiB image limits, larger paged states,
  corruption, restart and repeated recovery. Segmented snapshots retain
  their own transport limits. A deferred export cannot authorize pruning.

  [Measurements and independent replay](architecture/incremental-state-commitment.md#measurements)
  cover equivalent signed operations after 16, 256 and 4,096 burns.
  Insertions at the beginning, middle and end of one million rows used
  at most 26 hashes and 23 proof branches in the measured sample. All
  433 enabled Windows CTest cases passed. Eight platform-specific cases
  were disabled. Depends on 1.17, 2.5, 3.1 and 3.6. Item 3.17 retains its
  replica and deletion gates. Network authentication remains in 5.3.

- [x] **3.20 · Critical · Scale finalization and scheduled checkpoints.**
  Routine publication reuses verified history and immutable pages.
  Recovery and audit independently check the retained evidence. The
  phase exit gate below still requires separate large-scale measurements.

  - [x] **3.20.1 · Verify a locally built snapshot once per publication.**
    [CheckpointService](../src/node/history/CheckpointService.cpp) binds
    immutable snapshot bytes to the verified checkpoint. Read back the
    actual files, compare the body and snapshot bytes, and verify the
    stored QC, predecessor and archive commitments. A different QC requires
    full snapshot verification against that certificate. Standalone checks,
    audit, import and pruning retain independent verification.
    [Publication tests](../tests/node/history/CheckpointPublicationTests.cpp)
    cover both snapshot encodings, retries and inconsistent stored data.
  - [x] **3.20.2 · Maintain epoch participation incrementally.**
    [EpochCheckpoint](../src/node/EpochParticipation.cpp) appends finalized
    rounds and signer bitmaps to shared pages. A batch retains the views
    needed at checkpoint and settlement boundaries until publication.
    The finalization journal binds a rolling cursor to the A/B tip. The
    existing QC and settlement records supply the durable rows. On restart,
    check the tip immediately and verify the saved prefix once before
    exporting it or settling rewards. Older slots rebuild the cursor from
    verified history. Settlement must match before the next epoch starts.
    [Continuation tests](../tests/node/history/EpochContinuationTests.cpp)
    compare canonical bytes, scores, pinned bases and key rotation against
    independent evidence. [Batch recovery](../tests/node/history/RetainedHistoryTests.cpp)
    and [slot rollback](../tests/storage/IncrementalTipStateTests.cpp) cover
    interrupted publication and restart.
  - [x] **3.20.3 · Verify archive extensions incrementally.**
    [CheckpointService](../src/node/history/CheckpointService.cpp) binds
    the verified frontier to the open store, predecessor and exact QC.
    Warm extensions check newly sealed segments. Restart, invalidation
    and independent audit reconstruct the archive. [Publication tests](../tests/node/history/CheckpointPublicationTests.cpp)
    cover replacements, missing commitments and retries.
  - [x] **3.20.4 · Share immutable pages across local snapshots.**
    [Snapshot pages](../src/node/history/SnapshotPages.cpp) reuse unchanged
    content and stream the original canonical encoding. [Storage tests](../tests/node/history/SnapshotPagesTests.cpp)
    cover digest and byte equality, legacy files, size limits, interrupted
    publication and reclamation. The 3.17 and 5.3 trust gates remain in force.
  - [x] **3.20.5 · Separate repeatable maintenance from finalization.**
    The [daemon worker](../src/node/FinalizationWorker.cpp) durably records
    one ordered range before retiring the commit journal. It checks the
    parent and target under the writer lock. Reload resumes interrupted
    work. Signing stops on uncertain publication or failed recovery.
  - [x] **3.20.6 · Avoid redundant report writes.**
    [Committed reports](../src/node/CommittedEpochReports.cpp) reuse
    verified projections, preserve durability barriers and publish the
    cursor last. [Recovery tests](../tests/node/CommittedEpochReportsTests.cpp)
    cover daemon handoff, corrupt work records and interrupted renames.
  - [x] **3.20.7 · Measure individual finalization stages.**
    The [benchmark](../tools/FinalizationBenchmark.cpp) reports production,
    commit, export, verification and maintenance by scheduled and ordinary
    height, with latency percentiles, peak memory, allocations and disk
    growth. [Counter tests](../tests/node/FinalizationMetricsTests.cpp)
    verify exclusive timing and bounded histograms.
  - [x] **3.20.8 · Recover deferred checkpoints in order.**
    [Deferred checkpoints](../src/node/history/DeferredCheckpoints.cpp)
    persist the first missing height and expose it in storage status.
    Each pass repairs up to two heights from verified history. Pruning
    waits for independent link and snapshot checks. [Batch tests](../tests/node/history/RetainedHistoryTests.cpp)
    cover capacity limits, restart, cursor corruption and replay parity.

- [x] **3.21 · Critical · Persist pending protection and settlement state.**
  Build isolated successor storage and synthetic transition fixtures
  under 2.14. Commit demand and audit cursors, assignments, original
  work IDs across aggregates and retries, accepted work, coverage,
  open cycles, budget sources, dormant needs, review slots and rounds,
  consumed keys, service status and effective heights, protocol archive
  roots, operator positions, handovers and recovery records,
  eligible totals, deadlines, pending redistributions, fractional credits,
  paid identities and settlement cursors. Include outstanding obligations
  in the checkpoint and retention rules. Publish receipts, supply, lots,
  indexes and the manifest atomically. Inject interruptions at every
  write, rename and retirement. Compare genesis replay, checkpoint plus
  suffix, batch import and restart mid-hour and between credits. Bound
  memory, proof size, per-block writes and reclamation without scanning
  all participants. Preserve the 3.6 and 3.14 signing barriers. Depends
  on 3.4–3.6, 3.8–3.12, 3.15–3.16, 3.18–3.20 and local 3.17 recovery.
  Actual issuance and provider integration remain in Phase 6.

  *Completed.* The [specification](spec/protection-persistence.md) moves
  the 2.14 admission state into 42 committed DomainTree tables under one
  ledger root, covering every category above. Each height writes only its
  changed rows, and indexes replace every scan of enrollments, sessions,
  pauses and decisions. Rows retire through minute deadline buckets once
  they can no longer change a decision. Each height retires at most 512
  rows, and settled slots go 3,600 seconds after settlement. Ended
  sessions, expired requests, enrollments 30 days after expiry and needs
  129,600 slices after their trigger follow. A cycle's final status is
  memoized before its slots retire, and all 1,156 decisions of 2.14 are
  unchanged. Admission halts at 65,536 retained enrollments, 1,024
  sessions or 256 cycles, and refuses an assignment past its need window.
  Pending settlement keeps obligations, carry in groups of 100
  subdivisions, paid identities, receipts and non-spendable pending lots,
  and a pending counter that is not supply. Payments stay disabled.

  The [isolated store](../src/protection/ProtectionStore.cpp) appends
  immutable pages and writes an A/B manifest last. Receipts, supply
  counters, lots, indexes and state therefore appear together.
  Checkpoints carry every retained row and outstanding obligation.
  Damaged, foreign or uncertain stores block, as under 3.6. The store is
  not wired to the node, so the 3.6 and 3.14 barriers are unchanged. The
  [multi-hour fixture](spec/protection-persistence-vectors.md) has 2,362
  records over 3,402 heights and three time jumps. The
  [store tests](../tests/protection/ProtectionStoreTests.cpp) compare
  genesis replay, a mid-hour checkpoint plus suffix, batches with a
  compaction and restarts mid-hour and between credits. They also
  interrupt 32 publication and compaction boundaries and 22 recoveries,
  and replay all nine 2.14 scenarios. The largest height wrote 918 rows,
  at most 240 assignments were retained of 300 accepted, and receipt
  proofs follow one path. On Windows Release with GCC 16.2, 436 of 445
  enabled tests passed. The nine others are the pre-existing 300-second
  timeouts recorded for 2.14. Hosted CI has not run this change.

  Physical compaction rewrites the live state, not the history. Transport
  remains in 5.11, real service proofs in 6.4, settlement and issuance in
  6.11–6.14 and migration in 7.1.

- [x] **3.22 · Critical · Persist restricted principal and annual obligations.**
  Commit the original allocation, remaining reserves, founding principal,
  creator lock, clock and paid installment index, stake snapshots, window
  limits, pending source obligations, fractional carry and consumed IDs.
  Publish them atomically with every credit, burn, receipt and supply change.
  Repeat 3.6 fault injection across grant, reserve depletion and year
  boundaries. Compare restart, batch import, authenticated checkpoints,
  pruning, upgrade and full replay. Reject missing locks and forged progress
  before signing. Depends on 2.15 and 3.21.

  *Completed.* The [specification](spec/funding-persistence.md) moves the
  2.15 books into 13 committed tables under one ledger root, covering
  every category above. They hold the 51 original lots and one lock per
  reserve, the creator grant and each founding stake. They hold the clock
  with one row per paid installment, and the frozen weights and set roots
  of every coverage test. They hold window totals per service year below
  the annual ceilings, with an interval segment tree that keeps
  reservations disjoint across rule versions. Each reservation and
  aggregate keeps its reserved and consumed amounts, and accepted IDs,
  debited credits and burned evidence are consumed once. Fractional carry
  stays in the 3.21 table of the same store. Every 2.15 decision is
  unchanged. A new `SLASH` record burns founding principal once, and
  releases, debits and slashes create receipts and non-spendable lots.
  Live supply is kept as `G + minted - burned`, split into restricted and
  liquid principal. A record carried at a height uses that height's rule
  hash and must name that height.

  The [funding store](../src/funding/FundingStore.cpp) publishes the books
  and the 3.21 protection tables under one manifest, through the paged
  engine now [shared](../src/ledger/PagedLedger.cpp) with the 3.21 store,
  whose bytes are unchanged. Credits, burns, receipts, carry and supply
  therefore appear together. Before every publication it rejects
  missing locks, forged clock or installment progress, an altered
  allocation and unconserved supply. Opening and restoring also reconcile
  every receipt and stake snapshot. A checkpoint restores only under an
  independently obtained root. Payments stay disabled, and no node path
  opens the store.

  The [fixture](spec/funding-persistence-vectors.md) is checked against
  the independent 2.15 checker. Its from-genesis part shares 1,700
  heights with the 3.21 fixture, including its credit heights. Its
  lock-end part continues a checkpoint across the year 4 to 5 boundary,
  the depletion of both reserves, a rule upgrade, the first installment
  of 16,438,356,164 raw units and a failed test. The
  [store tests](../tests/funding/FundingStoreTests.cpp) compare full
  replay, the plain books, restarts at every target, batch import with a
  compaction and authenticated checkpoints. They also compare an upgrade
  learned before its activation, and two runs byte for byte. They interrupt
  34 storage boundaries at a credit height, the protection depletion, the
  year boundary with validator depletion, the grant and a compaction, and
  23 recoveries. Eleven forgeries are refused for their own reason,
  before publication or on restore. The largest height wrote 934 rows,
  most of them protection rows. On Windows Release with GCC 16.2, 436 of
  437 executed tests passed under `ctest -j6`.
  `node_DaemonRpcProgressTests` failed under that load and passed alone.
  The nine pre-existing 300-second timeouts were excluded. Hosted CI has
  not run this change.

  Settlement and issuance remain in 6.12–6.14, migration in 7.1 and
  qualification in 9A–10.

**Exit gate:**
- A benchmark with 1M blocks and 1M accounts shows flat commit time and memory as the chain grows.
- Crash-injection tests (kill at every write point) always reload to a consistent state.
- An RPC load test does not delay block production.

---

## Phase 4 — Consensus safety and liveness

**Goal:** a BFT consensus that is safe while Byzantine weight is below 1/3 and live after GST, shown by model checking and by adversarial simulation.

- [ ] **4.1 · Critical · Locked values lack a complete re-proposal path.**
  Item 2.13 verifies every attached PREVOTE certificate and requires one strictly later than the lock for switching values. `NodeDaemon::maybeProposeBlock` still builds a fresh proposal. The event loop lacks durable valid-value and proof recovery.
  Persist the validated value, round and proof. Re-propose with the required justification and enforce `lockedRound < validRound < proposalRound` when switching. Test lost PRECOMMITs, delayed QCs, equal-round rejection, a new proposer and restart through eventual decision. Depends on 1.15–1.16, 2.13, 4.2 and 4.13.

  *Implemented, open on 4.13:* the [event loop](../src/node/consensus/ConsensusEventLoop.cpp)
  keeps the highest PREVOTE-certified value with its block, round and
  certificate. A current-round quorum, the verified attachment of the
  current proposal or a late quorum for one of the last two earlier
  proposals can raise it, never lower it, and it never falls below the
  lock. The round file names a proof file by its SHA-256. With a matching
  PREVOTE, one reservation records the certificate, lock and PRECOMMIT
  intent. Restart verifies the file against the frozen set and refuses a
  missing, altered or foreign certificate. `NodeDaemon` signs the valid
  value again through `BlockProposalPhase::proposeRound` and builds a
  fresh block only without one. Proposer and recipient switch only for
  `lockedRound < validRound < proposalRound`. Locks, local PRECOMMITs and
  valid values count only individually verified PREVOTEs.

  [Reproposal tests](../tests/consensus/ConsensusReproposalTests.cpp) run
  four loops on durable data directories under a controlled network. A
  new proposer restarts after every PRECOMMIT is lost and decides the
  original block in round two. A validator locked in round one switches
  to a round-two certificate as round-three proposer, after refusing a
  fresh block and a round-one certificate. A delayed PREVOTE completes the
  next proposer's certificate, which survives a restart. Certificates from
  the lock's round or the proposal's round, damaged proof files and forged
  PREVOTE weight are refused. [Daemon tests](../tests/node/ReproposalDaemonTests.cpp)
  then restart all four validators as `NodeDaemon` instances on those
  directories over loopback TCP. Their mempools are empty, so only the
  restored valid value can decide the height. The round-two proposer
  decides the original block after the lost PRECOMMITs. A proposer locked
  in round one decides the round-two block in round three. Fresh
  proposals are still journaled only in memory (4.3).

- [x] **4.2 · Critical · Complete vote, lock and valid-value recovery.**
  Item 3.6 reserves normal and nil votes, saves exact signed results and
  locks before broadcast, halts on uncertain writes and advances the
  consensus slots with local and imported finality. [Event loop tests](../tests/consensus/ConsensusEventLoopCandidateTests.cpp)
  cover interrupted vote persistence and consecutive first-round heights.
  Item 4.1 persists the valid value and its PREVOTE certificate with the
  lock and restores them on restart. Test restart on each transition,
  including remote signer failures, lost replies and competing proposals.
  Depends on 3.6–3.7 and 4.10. Required by 4.1 and 4.3.

  *Completed:* the event loop tests restart a validator after each failed
  or uncertain write: both vote reservations and signed votes, the proof
  file, a valid value saved without a vote and the new round. Each failure
  halts signing with the directory unchanged. The restart signs the
  reserved digest with its original timestamp and finalizes. Through the
  2.12 external signer, a lost reply is retried with the same digest. A
  failed signer state write fences the signer until it is reopened, and a
  conflicting watermark keeps the validator halted. Two proposals from the
  scheduled proposer in one round never yield a vote for the second block,
  after a completed PREVOTE or a bare reservation, before or after a
  restart. Only a durable round advance frees the slots.

  [Daemon tests](../tests/node/ConsensusRecoveryDaemonTests.cpp) stop one
  validator at each of the four vote transitions of round one while the
  others lose every PRECOMMIT. All four restart as `NodeDaemon` instances
  over loopback TCP and decide the original block through the 4.1
  reproposal, with no evidence and no reservation replaced. Ignoring a
  reservation after a restart, not halting on a failed signer, proof,
  valid-value or round write, or skipping a failed proof file each makes a
  test fail. No production change was needed. The daemon has no external
  signer option yet (8.1), so that adapter runs through the event loop's
  `Signer`. Proposal journaling remains in 4.3.

- [x] **4.3 · Critical · Complete signer fencing across local and remote signers.**
  The external adapter in 2.12 checks a durable watermark. Local votes now reserve a digest in the data directory (3.6). Independent copies of a signing key still need shared fencing.
  *Fix:* a monotonic guard inside the signer, also used by the remote signer (8.1).
  Include proposals. The daemon checks the published height and lock before signing but tracks its own proposal attempts in memory. Enforce network, key, height, round, step and exact digest inside every signer. Require idempotent retries, fencing of concurrent instances and failover tests after a lost response. Depends on 4.2. Required by 8.1.

  *Completed:* [SigningGuard](../src/crypto/SigningGuard.cpp) keeps one
  key's proposal, PREVOTE and PRECOMMIT watermarks in a file bound to the
  key and network. Each request takes an exclusive OS lock and re-reads
  the file. It checks key, network, step, height, round, block and exact
  digest, then signs and persists before releasing the signature. The
  local `Signer` and `OutofProcessSigner` use it, and the 8.1 remote signer
  can open the same file. Any doubt fences the instance. The daemon
  attaches the data directory's guard, or the file named by `node run
  --signing-guard PATH` for processes sharing a key. Proposals are
  journaled before signing, so a restarted or retrying proposer signs the
  same header. The daemon's in-memory attempt record now only limits
  resends.

  [Guard tests](../tests/crypto/SigningGuardTests.cpp) cover exact retries,
  each conflicting field, ownership, deletion, corruption, both write
  failure stages, eight racing instances and failover after a lost reply
  between local instances and the external adapter. The [event loop
  tests](../tests/consensus/ConsensusEventLoopCandidateTests.cpp) fail a
  node over to another signer instance, refuse a stale replica, halt on a
  guard write failure and reuse the proposal journal. [Daemon
  tests](../tests/node/SignerFencingDaemonTests.cpp) restart a proposer whose
  broadcast never left and decide its journaled block without proposer
  evidence. A standby daemon with the same key and the shared guard lets
  exactly one instance sign the contested slot while the network decides.
  Each of eight mutations of the guard, its attachment or the journal
  fails a test. Guards in separate files on separate hosts cannot fence
  each other. The authenticated remote service remains in 8.1.

- [x] **4.4 · High · Complete nil quorum handling.**
  Item 3.6 persists and broadcasts nil votes even without a candidate.
  Verify relay across peers and implement the rules "2/3+ PREVOTEs for nil → PRECOMMIT nil" and "2/3+ PRECOMMITs for anything → start the precommit timeout".

  *Completed:* after its own PREVOTE, a validator that sees a quorum of
  nil PREVOTEs in its round signs a nil PRECOMMIT at once, keeping any
  lock. The first quorum of PRECOMMITs of any value, nil included, starts
  the precommit timeout, which ends the round unless the height is decided.
  The fixed round limit still ends every round. Both rules count only
  signatures verified individually against the frozen set, each validator
  once, through `VotePool::votesForRound`.

  [Event loop tests](../tests/consensus/NilQuorumTests.cpp) end a round
  without a proposal at its precommit timeout and decide in the next one.
  A validator signs no PRECOMMIT before its own PREVOTE, and locked
  validators keep their locks. Forged votes trigger neither rule, mixed
  PRECOMMIT values start the timeout and a late quorum keeps the round
  limit. [Daemon tests](../tests/node/NilQuorumDaemonTests.cpp) carry nil
  votes along a line of four validators by relay, end the round at its
  precommit timeout and decide round two. A validator restarted after its
  nil votes restores them, signs nothing new, keeps the fixed timer and
  then finalizes the same block. Removing either rule, counting unverified
  votes or counting nil PRECOMMITs only fails a test. Timeouts stay fixed
  and whole-second (4.6), and rounds advance on each node's clock (4.5).

- [ ] **4.5 · High · No round synchronization.**
  Proposals are accepted only for the current or next round (`processBlockProposals`), and rounds advance only on each node's own timer since `roundStartedAt`. There is no "skip to round r after f+1 messages of round r" rule, so validators whose rounds drift apart may never vote in the same round.
  *Fix:* implement round skipping and catch-up.

- [ ] **4.6 · High · Timeouts are fixed and whole-second.**
  Timeouts do not grow per round, which partial-synchrony liveness requires. Elapsed time is computed as `(now - start) * 1000` from whole-second timestamps, and `NodeRuntime::advanceConsensusRoundIfTimedOut` truncates the millisecond sum to whole seconds.
  *Fix:* a monotonic millisecond clock and timeouts that increase per round.

- [x] **4.7 · High · The next proposer is computed from the wrong validator set.**
  Timeout rounds, block production, commit, reload and artifact import now
  select the proposer from `validatorSetHistory().setAt(height)`, the same
  frozen set used by voting and proposal validation. Epoch-boundary tests
  exercise old and new sets separately.

- [ ] **4.8 · Critical · Complete the Phase 1 consensus decisions.** Use
  the stake checks in 3.16 to prove the epoch transition and bounded
  churn rules of 1.4 against the dynamic-set fault model, implement the v1
  evidence-driven jail exception, BFT time (1.7), genesis-bound epoch and
  block cadence (1.8), the priority/fallback/rebase proposer rule (1.13),
  and verified-parent-QC liveness accounting (1.14).
  Production, voting, finalization, replay, sync and import must share
  the same authenticated domain-12 state and cadence. Replace the
  [development ticket draw](../src/consensus/ProposerSchedule.cpp) on
  every activated V1 path. Check creator and signer separately, preserve
  the ranking over timeout and restart, and install the derived schedule
  once with finality. Reject wrong signatures and root mismatches.
  Exercise the 1.13 and 1.16 traces across the last old-set QC, key
  rotation and first new-set proposal on live nodes and after recovery.
  Discharge the assumptions of 1.15. Show that after GST the actual
  synchronizer eventually gives an honest leader an unused round with
  sufficient overlap, data and the highest necessary lock proof. Include
  durable recovery, delayed certificates, Byzantine withholding and
  transitions between authenticated sets. Establish safety and progress
  beyond the two-round model before enabling V1 signing.

- [ ] **4.9 · Critical · Evidence backlog can prevent production.**
  `include/core/ProtocolLimits.hpp` allows 4,096 pending proofs and 32 per block. `src/consensus/EvidencePool.cpp:193–218` and `src/node/NodeOrchestrator.cpp:1348–1359` select all earlier proofs. `src/node/consensus/BlockProductionPhase.cpp:105–111` rejects the entire oversized batch. Expired or already applied entries can also invalidate a candidate in `src/node/CanonicalSlashingTransition.cpp:374–387`. Admission in `src/node/VerifiedSlashingEvidenceAdmission.cpp:26–36,97–124` uses the next height even for older offenses. Header observations are discarded on round and height advance in `ConsensusEventLoop.cpp:658–681`.
  Item 2.13 settles one proof end to end and keeps it unchanged across a restart. A stored proof that expired while the node was down still stops its start, because the restore applies the admission window.
  Select a deterministic subset by remaining bytes, units and count, revalidate against the actual inclusion height and penalty ledger, reconcile disk after restart and sync, and retain authenticated observations for delayed conflicts under bounded storage. Specify anti-censorship and checkpoint availability obligations. Test 32, 33 and mixed stale/valid entries, last admissible height, delayed second headers and restart until all eligible proofs settle exactly once. Depends on 1.5, 2.13, 3.10, 4.13 and 4.14.

- [x] **4.10 · High · Verify nil phase handling across restart and networking.**
  Item 2.12 now signs explicit PREVOTE and PRECOMMIT phases with an optional
  target. Prove nil handling end to end across pooling, recovery, evidence,
  broadcast and quorum transitions. Test both steps at the same round across
  a real restart. Depends on 2.1. Blocks 4.2, 4.4 and 4.14.

  *Completed:* nil votes follow the reservation, save, pool and broadcast
  order of block votes. [Daemon tests](../tests/node/ConsensusRecoveryDaemonTests.cpp)
  run four `NodeDaemon` instances over loopback TCP through a round with
  no proposal. Every nil PREVOTE and nil PRECOMMIT reaches every pool.
  Restarting each daemon in turn restores and resubmits both exact votes,
  leaves every round file unchanged and creates no evidence. The next
  round decides a block. An [event loop test](../tests/consensus/ConsensusEventLoopCandidateTests.cpp)
  pools both nil steps without evidence, and a nil and a block PREVOTE in
  one round form evidence. Not resending restored nil votes fails the
  daemon test. A nil PRECOMMIT on a nil PREVOTE quorum remains in 4.4, and
  committed execution of the predicate in 4.14.

- [ ] **4.11 · High · No deterministic consensus simulation.**
  Run N validators using the real consensus code in one process over
  a controllable network with delay, drop, reordering, partitions,
  equivocation, withholding and invalid proposals. Replay the 1.15
  recovery and negative traces, inject crashes around each durable write
  and broadcast, and vary stabilization, timeouts and membership over
  many heights. Check agreement, lock safety and actual decisions when
  progress assumptions hold. Run randomized seeds in CI and publish a
  reproducible seed and event log for each failure. Use 1.15 as the
  reference while exercising the implementation paths in 4.1–4.8.

- [ ] **4.12 · Medium · Consensus is polled, not event-driven.**
  `NodeDaemon::runBlocking` calls `tick()` and sleeps, so consensus reacts only at tick granularity.
  *Fix:* an event loop driven by message arrival and timers.

- [ ] **4.13 · Critical · PREVOTE weight can affect a lock before authentication.**
  `src/crypto/ProtocolCryptoContext.cpp:49–65,89–101` selects development policy for localnet and testnet. `src/node/NodeRuntime.cpp:505–511` passes that policy to the collector. `src/consensus/VotePool.cpp:344–365` skips signature verification in development mode. `src/node/consensus/ConsensusEventLoop.cpp:454–470,207–220,324–332` checks structure, relays accepted votes and sums weight before locking and signing PRECOMMIT. The later QC builder at `src/consensus/QuorumCertificate.cpp:617–648` checks signatures and identity. This finding concerns earlier state changes and does not establish acceptance of an invalid final QC.
  Verify the exact vote, historical membership, network, parent, height, round, step and grouping fields before storage, relay, counting or conflict detection in all network profiles. Count each authorized weight once. Test invalid signatures, wrong keys, stale sets and mixed vote groups through the event loop and TCP. Assert no relay, lock or local PRECOMMIT. Depends on 1.3–1.4 and 2.6–2.8. Blocks 4.1 and 4.8.
  Since 4.1 a lock, a local PRECOMMIT or a valid value needs a PREVOTE certificate built from individually verified votes, and a forged PREVOTE in the development pool no longer locks. Storage, relay and conflict detection still admit development votes unverified.

- [ ] **4.14 · Critical · The penalty predicate can classify honest votes as equivocation.**
  `src/consensus/SlashingEvidence.cpp:21–33,223–226,564–609` groups by validator, height and round. A different decision or reason changes the target. `src/consensus/ValidatorVoteBuilder.cpp:29–70` normally produces both PREVOTE and PRECOMMIT for one block. The history verifier checks both signatures, and `src/node/CanonicalSlashingTransition.cpp:372–441` consumes this predicate. `src/consensus/ValidatorVoteRecord.cpp:263–301` lacks explicit chain and genesis binding, unlike V1 kind 6.
  Require the same network, authorized validator, height, round and step with distinct voted values. Align pool, evidence, execution and QC preimages. Define canonical offense identity and repeated-evidence policy. Extend `SlashingDoubleVoteEvidenceTests` through committed execution with honest two-step voting, reason-only differences, different networks, nil versus block, reversed pairs and duplicate submissions. Require zero penalty for every non-conflict. Depends on 2.1, 2.6 and 4.10. Blocks 4.9 and 6.10.

- [ ] **4.15 · Critical · Ordinary heights stop when there are no transactions.**
  `src/node/NodeOrchestrator.cpp:1348–1359` requires one transaction unless evidence is pending. `src/node/consensus/BlockProductionPhase.cpp:80–104` permits protocol-only production for settlement or evidence. Ordinary idle heights cannot advance toward unbonding, epoch or upgrade deadlines. `tests/node/DistributedFinalizationTests.cpp:54–60` supplies traffic.
  Authorize deterministic system-only blocks at the agreed cadence, with full roots, fees, QC and recovery. Test idle TCP validators across an epoch, one restart, a maturing position and return of transactions. Depends on 1.7–1.8, 3.12 and 4.6. Blocks 6.2–6.3 and 7.1.
  Provide the finalized clock and bounded system work required by 6.11.
  Test stalls and clock jumps. A height advance alone proves no service.

**Exit gate:**
- The formal model (1.15) matches the implemented rules.
- At least 10,000 randomized simulation seeds, including Byzantine weight just under 1/3, show no safety violation and always finalize after GST.
- A 72-hour devnet chaos run (crashes, partitions, clock skew) shows no double-sign and no stalled height.

---

## Phase 5 — Networking, sync and light clients

**Goal:** a peer-to-peer layer that a hostile peer cannot stall, and sync paths that accept only data anchored to finality evidence.

- [ ] **5.1 · Critical · One slow peer stalls the whole node.**
  Item 2.13 made reads from authenticated peers incremental and nonblocking, because a frame above the kernel buffer never arrived. `TcpTransport` still writes frames with the `writeAll` helper ([`TcpTransport.cpp`](../src/p2p/TcpTransport.cpp)), which waits up to 250 ms per stalled write inside the single daemon tick and then drops the connection. A peer that reads a few bytes every ~200 ms can block consensus for as long as a 5 MiB frame takes, and two peers that send each other large frames at once can both stall. `FD_SET` is also used without an `FD_SETSIZE` guard, which is undefined behavior above 1,024 descriptors on Linux; Windows is limited to 64 sockets per `select`.
  *Fix:* rewrite P2P I/O on Asio (as the RPC server already is), with per-peer buffers and deadlines.

- [ ] **5.2 · High · The transport cryptography is home-made.**
  The handshake is custom (`PeerSessionKeyAgreement`, `EncryptedPeerChannel`): X25519, HKDF and AES-256-GCM with hash-derived nonces and no rekeying. `src/p2p/EncryptedPeerChannel.cpp:562–566` already writes raw framed bytes from internal hex values. The remaining work includes authenticated transcript negotiation, directional keys, rekeying, replay windows and bounded session recovery.
  *Fix:* adopt an analyzed handshake (Noise XX/IK, or TLS 1.3 with peer-key pinning) and preserve bounded binary framing. Verify both roles, session expiry, replay rejection across restarts and key rotation. Depends on 1.9 and 2.1.

- [ ] **5.3 · Critical · Fast sync is not anchored to finality.**
  The V1 verifier checks pages against a fully replayed local history. It
  cannot bootstrap a node from a checkpoint. The following finding applies
  to the development network.
  `FastSyncSnapshotVerifier` checks consistency against the supplied
  manifest. This cannot establish finality. Phase 3.5 blocks activation
  through `PersistentBlockStateSyncApplier::importSnapshot`. The authenticated
  installer requires local files and an independent pin. The keyed
  summaries and local snapshot fragments from 3.19 do not establish
  the authority of a remote checkpoint or its serving peer.
  *Fix:* state sync that verifies a light-client chain of QCs and validator-set
  transitions (or a weak-subjectivity checkpoint) up to the snapshot header,
  then downloads chunked state with proofs against the state root, including
  the full proposer-priority leaf required by 1.13 and the current
  liveness-window leaf required by 1.14.
  Separate the live fast-sync path from `src/node/history/CheckpointBootstrap.cpp:74–194`, which has an explicit anchor and suffix verifier. Require a trusted checkpoint identity, authenticated age and historical set path before installation. In V1, `src/serialization/V1CanonicalCodec.cpp:2921–2970,4029–4050` alone cannot prove state-root linkage or multiple historical sets. Test a valid QC paired with a different state, stale anchors, partial ranges, set rotation and interruption before durable activation. Depends on 1.17, 3.17, 4.8 and 5.6.

- [ ] **5.4 · High · Sync fetches one block per round trip.**
  `ProtocolLimits::MAX_PERSISTENT_SYNC_BLOCK_BATCH` is 1.
  *Fix:* ranged, pipelined, multi-peer block sync. `ParallelBlockSync` exists; wire it in and bound it.

- [ ] **5.5 · High · Gossip floods.**
  Every message goes to every peer, large objects have no announce/request path, and per-peer limits count messages rather than bytes or CPU.
  *Fix:* inventory/pull for blocks and large transactions, topic meshes, and rate limits based on bytes and cost.

- [ ] **5.6 · High · Light clients have no real headers.**
  `light_getHeaders` now returns a compact header, but its chain ID and active
  validator-set commitment are still outside the hashed payload.
  *Fix:* implement the v1 authenticated header and QC chain from 1.6, with
  validator-set transition proofs, trusted checkpoints and bounded proof sizes.

- [ ] **5.7 · Medium · Validator node protection is undefined.**
  *Specify:* sentry and private-peer topologies, how peer identity keys
  relate to validator keys and rotate (8.2), and redundant proposer
  connectivity/failover for the publicly predictable 1.13 schedule.

- [ ] **5.8 · Medium · No adversarial network test suite.**
  *Fix:* automate slowloris, oversized frames, per-type floods, targeted
  proposer disruption, eclipse attempts, reconnect storms and malformed
  handshakes against the devnet in CI.

- [ ] **5.9 · High · History distribution is only a bounded message codec.**
  For the successor also serve authenticated [protocol archive](spec/protocol-archive.md)
  pages, chunks and original release records. Test independent mirrors,
  interrupted retrieval, offline import and complete recovery without
  upstream servers. Downloading a package cannot install or execute it.
  [ADR 0014](spec/adr-0014-bounded-storage-and-proof-of-archival.md) defines typed checkpoint, snapshot, range and archival messages with size and request guards. No live P2P handler serves them, requests them from authenticated peers, or installs a verified checkpoint bootstrap. CLI verification of local files does not make a fresh node sync from the network.
  *Fix:* wire authenticated request/response handlers, multi-peer discovery and bounded retrieval into the nonblocking transport; derive seed hashes and proof inclusion heights from finalized blocks rather than peer claims; require an out-of-band recent checkpoint anchor; verify each chunk and replay all later certified blocks before activation. Exercise eclipse, malformed, delayed and conflicting peer responses end to end.

- [ ] **5.10 · High · The account proof's verified flag omits essential links.**
  `src/node/LightClientService.cpp:200–230` combines a tip account view with a finalized header. `src/node/LightClientProtocol.cpp:178–198` verifies the provided leaf hash against the provided account root. It neither derives that hash from the returned balance and nonce nor proves the account root under the header's protocol state root. The JSON flag also does not establish finality. Transaction inclusion at lines 239–281 checks more fields but still needs separate trust verification.
  Return canonical account bytes and a domain proof at one pinned finalized height. Independently derive the leaf, verify both paths and verify the header against the client's trust anchor. Distinguish inclusion, absence and finality in the API. Extend `LightClientProtocolTests` with altered balances, nonces, addresses, roots, heights and mismatched QCs. Depends on 2.4–2.5, 3.19 and 5.6. Required by 8.7.

- [ ] **5.11 · High · Deliver work and verifiable results to ordinary devices.**
  Implement negotiated successor messages for discovery, assignments,
  proof submission, expiry and receipt retrieval. Deliver authenticated
  range inputs and bounded state witnesses, fragment requests, recovery
  responses and publication samples. Support a small CPU
  client with no local archive or funds. Verify finality and membership
  from a trusted anchor. Provide bounded retry, deduplication, backpressure
  and fair admission under churn and identity splitting. Test delayed
  delivery, reconnect, missing data, offline credits and simultaneous
  block sync. Reserve consensus bandwidth and verification time. Reject
  these messages on V1. Depends on 2.14, 3.21, 4.8, 5.1–5.3 and 5.5–5.10.

- [ ] **5.12 · Critical · Verify a native payment from finalized evidence.**
  Reproduce the [1.20 match decisions](spec/everyday-payments.md#match-decisions-in-priority-order)
  with independently authenticated evidence.
  Extend the bounded light-client and local verification paths to bind
  the actual signed transfer and its successful receipt to the same finalized
  header and historical set. Prove the exact recipient effect, using verified
  execution where required by the historical rules. Include independent
  verification from a recent trusted checkpoint and authenticated archive
  recovery. Reject mixed heights, incorrect positions, system record IDs,
  unrelated credits and stale anchors. A partial lookup cannot prove
  absence. Test pruned and unavailable history under concurrent finality.
  Add no new V1 wire type. Depends on 2.16, 3.8–3.9, 5.3, 5.6 and 5.9–5.10.

**Exit gate:**
- The adversarial suite passes.
- A 100-node emulated network with latency and loss keeps finalizing.
- A fresh node syncs a 1M-block chain both by state sync and by full replay within the published target times.
- The transport handshake has been reviewed.

---

## Phase 6 — Economics, protection and validator accountability

**Goal.** Bind monetary limits and incentives to historical policy and
finalized time. Qualify [cooperative protection](spec/adr-0018-cooperative-protection.md)
on a separate noncommercial successor network. V1 retains its own
treasury issuance and validator accountability rules.

- [ ] **6.1 · Critical · The development monetary policy runs on every network.**
  Block validation (`RuntimeMonetaryValidation`), `ChainAuditor` and the CLI all build `economics::MonetaryPolicy::localnetDefault(…)` whatever the network. `EpochRewardSettlementService` uses `EpochEmissionPolicy::developmentDefaultPolicy()` for every network.
  *Fix:* put the monetary and emission policy in the genesis document and the state commitment, and refuse to start without it.

- [ ] **6.2 · Critical · "Annual" caps are not annual.**
  The inflation cap window is 525,600 blocks, which is one year only at 60 s blocks. Reward emission spreads the yearly target over 365 epochs of 43,200 blocks each, which is one day only at 2 s blocks. The real block time follows consensus speed (1.8), so effective yearly inflation swings with block speed: about 0.13 % at 60 s blocks, the 4 % target at 2 s, and 8 % at 1 s. At 1 s blocks, the 4 % cap window resets about every six days.
  *Fix:* retain the finite V1 epoch schedule. For the successor implement
  6.12 from authenticated time. Test both paths across block times.

- [ ] **6.3 · High · Separate historical liability from active jail status.**
  The development withdrawal and evidence windows in 1.5 are height/time checks. `src/node/ProtocolTransactionDomainExecutor.cpp:223–233,426,539–553` unjails a validator and later synchronizes penalty state. `src/consensus/ValidatorPenaltyApplication.cpp:659–665` treats any historical jailing decision as current, including a slash. This can restore the restriction after a legitimate release. `tests/node/ProtocolTransactionDomainExecutorTests.cpp:284–309` does not exercise this entire history.
  Use authenticated BFT deadlines and distinguish reversible inactivity, expiring penalties, permanent tombstones and retained liability through rotation. Test real penalty, expiry, unjail, boundary reactivation, withdrawal, replay and reload. Include ADR 0013 participation accounting and churn limits. Depends on 3.18, 4.8–4.9 and 4.15.

- [ ] **6.4 · Critical · Prove useful service independently of validator status.**
  Rebuild validator scores from 1.14 participation under the original
  rules. For cooperative protection implement the [1.18 task registry](spec/protection-services.md),
  the 1.21 extension and verifiers on the isolated successor. Qualify at least one useful
  CPU-only task on a modest machine without an archive. Document what
  the proof establishes, benchmark creation and verification and publish
  independent vectors. Qualify the following services in the order in
  [ADR 0019](spec/adr-0019-protection-work.md). Keep unproven task
  types disabled for payments. Reject votes, stake,
  self-reported utilization and copied outputs as work claims.
  Depends on 2.14, 3.21, 4.8, 4.15 and 5.11.

  - [ ] **6.4.1 · Preserve and retrieve history.** Verify challenges for
    sealed segments, checkpoints and versioned protocol packages.
    Distinguish possession, replica
    evidence, coverage over time and actual recovery. Test loss of a
    provider, withheld data and a valid spot check followed by failed
    retrieval. Measure full restoration by an independent node. Use
    isolated fixtures here. Integrate real custody obligations in 6.9.
  - [ ] **6.4.2 · Reconstruct missing fragments.** Authenticate the
    encoding, indices, length, padding and original commitment. In a
    10+6 Reed–Solomon trial verify every ten-index subset, refusal with
    nine, corrupt fragments, duplicate indices and mixed segments.
    Stage repairs until another node retrieves and verifies the original
    data. Count neither fragments as operators nor retries as new work.
    Test a temporary helper, bonded destination and independent checker.
    Reject self-confirmation, reciprocal attestations, duplicate
    payments for mandatory checks and incomplete restoration.
  - [ ] **6.4.3 · Audit finalized ranges continuously.** Implement bounded
    recurring coverage from a verified opening state. Replay every height,
    signature, QC, rule transition, receipt, supply change, lot, reward,
    penalty, treasury payment and checkpoint within scope. Compare with
    [independent replay](../src/node/ProtocolStateTransition.cpp) and
    [retained checkpoint audit](../src/node/history/CheckpointService.cpp).
    Test the range (100,000, 101,000], smaller partitions, non-genesis
    bases, a missing interior height, wrong historical rules and forged
    summaries. Preserve the 3.14 alarm boundary. Require proof of the
    assigned work before paying a result.
  - [ ] **6.4.4 · Prove execution and aggregate results.** Evaluate
    SNARK and STARK candidates for the exact versioned transition.
    Verify anchored inputs and outputs and compare with full replay.
    Reject gaps, overlaps, reordered subproofs, changed programs and
    repeated work IDs. Benchmark ordinary CPU batches and accelerators.
    Show a material verification saving against replay, including input
    and aggregation costs. No automatic second credit for aggregation.
  - [ ] **6.4.5 · Sample publication availability.** Define authenticated
    shares, coding checks, sample selection after commitment, deadlines,
    independence assumptions and confidence bounds. Compare against
    reconstruction under loss and withholding. Verify the observer's
    contribution and actual delivery independently before paying either.
    Sampling cannot certify execution, durable custody or pruning.

- [ ] **6.5 · High · No economic simulation or abuse analysis.**
  *Fix:* agent-based simulation of rewards, fees, slashing, stake splitting, cartel and censorship incentives, and treasury drain; publish the rationale for every parameter.
  Include protection demand below and above target, energy and proof costs, hardware
  concentration, deliberate exits, related accounts collecting forfeitures,
  deadline censorship and fractional rounding. Quantify how incomplete
  work affects the pool. Require mitigation and independent review before
  enabling any rule that benefits manufactured demand, account splitting
  or strategic early exits. Compare a quiet chain with excess capacity,
  sustained traffic and simultaneous replica losses. Measure useful
  work per unit of energy, service backlogs, involuntary coverage gaps
  and the cost of keeping old data recoverable over time. Use 6.11–6.14
  results for the final report. Stress low liquid supply, accumulated
  sales, linked operators, stake entry and exit, delayed grant payments,
  incomplete service, reserve depletion and a permanent low-demand case.
  Compare service and validator costs against actual payments throughout
  the declining schedule. Report grant releases relative to liquid supply
  and voting stake. Require mitigation and repeat review where needed.

- [ ] **6.6 · Medium · Reconcile inflation policy consumers.**
  `include/node/MonetaryFirewall.hpp:14–15` now aliases the economics constant. The remaining risk is inconsistent policy selection across `src/node/ControlledIssuance.cpp`, `src/node/MonetaryFirewall.cpp` and `src/economics/MonetaryPolicy.cpp`. Require all consumers to derive the same historical schedule and demonstrate agreement on the first and last block of each issuance range. Depends on 6.1–6.2.

- [ ] **6.7 · Medium · Coin-lot state growth is unbounded.**
  Every balance carries lot lineage.
  *Fix:* measure proof and state growth, and define consolidation or compaction rules.

- [ ] **6.8 · Medium · Testnet parameters are not locked.**
  Freeze supply, epoch length, inflation cap, reward cap, fee policy,
  minimum validator stake, unbonding, penalties and treasury limits.
  Lock successor protection parameters and proof budgets separately.

- [ ] **6.9 · Critical · Finalize custody evidence for cooperative protection.**
  Implement [ADR 0014](spec/adr-0014-bounded-storage-and-proof-of-archival.md)
  on the isolated successor with its own genesis, rule hash and test assets.
  Apply [hybrid custody](spec/adr-0023-hybrid-archival.md) to history,
  checkpoints and protocol versions. Require complete independent copies,
  scheduled recovery, verified handover and bond holds during transfer.
  Exclude temporary caches from permanent replica counts. Exercise
  provider loss, failed checks and service pauses without releasing
  obligations or inferring fraud.
  Commit provider registration, escrowed bonds, distinct operators,
  assignments, challenges from finalized seeds, actual inclusion heights,
  outcomes and recovery evidence. Reject duplicate operators per segment,
  replay, backdating and false or missing proofs. Independently test
  retrieval after failures. A bond applies only to custody. Its duties
  can outlast a session. Convert verified service to 6.11 units once.
  A spot check or an epoch score cannot fill an hour. Eliminate the
  proposed separate archival payout. Keep pruning blocked without the
  independent 3.17 guarantees. Depends on 5.3, 5.9 and 6.4. Governed
  rehearsal requires 7.1. Repeat integration under 9B.4.

- [ ] **6.10 · Critical · Independently audit effective slashing burns.**
  Item 3.16 caps each debit at the remaining principal, records the actual
  burn by evidence ID, and reconciles its height, validator and amount
  with the stake ledger and supply. Extend the independent monetary audit
  to every receipt and lot at each height under the complete ledger.
  Test saturated penalties, repeated evidence, partial lots, rotation, reload and peer import. Depends on 3.16, 3.18, 4.14 and 6.3. Blocks the Phase 6 supply gate.

- [ ] **6.11 · Critical · Settle cooperative protection by complete individual hours.**
  Implement the [1.18 rules](spec/cooperative-protection.md) and reproduce
  the [worked cases](spec/protection-vectors.md) under a
  separate native successor profile with test assets. Qualify the
  extended rules separately. Depends on 1.18, 1.21,
  2.14, 3.21, 4.8, 4.15, 5.11, 6.1–6.4 and 6.6. Include 6.9 for custody.
  No legacy grant, fee split, archival calculator or VM event can authorize
  a protection payment.

  - [ ] **6.11.1 · Admit a new participant with zero NODO.** Authenticate
    the payout key and session without an existing account, stake, bond,
    prepaid fee or paid claim. Meter this narrow protocol path, cap
    outstanding work and expire reservations. Create the first funded
    account from a verified credit. Preserve ordinary fee and balance
    checks in `TransactionAdmissionValidator`, `TransactionExecutionRouter`
    and `StateTransitionPreview`.
  - [ ] **6.11.2 · Schedule useful work and verify unique results.**
    Derive bounded queues from finalized blocks and service deadlines.
    Keep one consumption record per need across rounds. Recheck only
    persistent deficits and required transitions after cooldown and fresh
    evidence. Test capacity misses, cursor fairness, no catch-up credit,
    concurrent restoration, restarts and late results under 1.21.
    Use history size and age, transaction load, pending proofs, coverage
    gaps, confirmed replica deficits and recovery needs. Admit zero or
    more tasks per block. Keep older obligations moving without artificial
    traffic. Fix purpose, beneficiary, proof, deadline, maximum cost and
    units before assignment. Rotate fairly through compatible workers.
    Normalize accepted work under historical weights. Deduplicate retries, replicas
    and multiple devices submitting the same assignment. Ensure parallel
    work increases weight without accelerating the clock or allowing a
    beneficiary to collect its own forfeiture. Test a home CPU,
    accelerators, professional hardware, changing resource limits within
    an hour and an empty queue. Check demand and verification capacity
    before each hour. Try compatible replacement work during shortages.
    The hardware label, configured percentage,
    local clock and number of keys never determine pay.
  - [ ] **6.11.3 · Close each hour independently.** Use finalized BFT
    time from the acknowledged start and verifiable coverage for every
    slice. Test 0, 3,599, 3,600, 3,601, 7,199 and 7,200 seconds. At 8h59
    pay eight hours and forfeit all 59 remaining minutes. Test offset
    starts, stops, reconnects, chain halts, exact proof deadlines, late
    receipts, epoch crossings and restarts. Distinguish a network shortfall
    from an operator departure. Verify zero idle credit, no debt or
    penalty for unavailable work and no loss of completed hours.
    Prohibit joining incomplete
    sessions or invalidating an earlier complete hour on exit.
  - [ ] **6.11.4 · Partition a single authorized budget.** Commit slice
    budgets, work targets and per-task weights before assignment. Replay
    adaptive priorities from finalized inputs without adjusting past
    prices. Test that shifts in demand cannot enlarge the authorized
    pool, reward unused capacity or count the same result twice. Test
    a lone contributor below, at and above target, then equal and unequal
    participants up to one million. Preserve monetary ceilings, full
    fee burns and separately authorized obligations. Never reuse a budget
    across epochs, task classes or policy versions.
  - [ ] **6.11.5 · Credit the completed hour and redistribute the remainder.**
    Close timely proofs before basic credit. Compute the supplement
    from qualified weights for each original slice after overlapping
    cycles resolve. Exclude later arrivals. Leave unsupported and
    recipientless amounts unpaid. Repeat the 40/25/15/10/10 example
    in the [guide](overview/proof-of-protection.md) and staggered sessions
    with disjoint eligible sets. Test everyone leaving, 59 minutes alone,
    last-slice exits, offline receipt and a beneficiary returning hours
    later. Reconcile fractional balances and rounding.
  - [ ] **6.11.6 · Retire conflicting reward paths in the successor.**
    Preserve codecs, hashes, fixtures and historical dispatch. Remove
    these assumptions from new issuance and reject legacy authorizations
    under the new rule hash.

    | Existing path | Required change |
    | --- | --- |
    | [ChainAuditor](../src/node/ChainAuditor.cpp) and [AuditAssignment](../src/node/AuditAssignment.cpp) | Keep the latest-artifact validator assignment as a diagnostic. Replace it for paid work with independently authorized ranges, recurring coverage and proof of execution. A check on a suffix cannot attest to the prefix. |
    | [DataAvailabilityAuditValidator](../src/node/DataAvailabilityAuditValidator.cpp) and [ValidationWorkRecord](../include/economics/ValidationWorkRecord.hpp) | Isolate challenge ID and digest comparisons and development validator weights. They do not prove a sampled share, timely delivery or an hour of protection. |
    | [ProtectionWorkType](../src/economics/ProtectionWorkType.cpp) and [ArchivalRewardSchedule](../src/economics/ArchivalRewardSchedule.cpp) | Replace the consensus-only default, fixed 60% floor, zero compute share, ambiguous work labels and caller-provided tallies. Reject unknown kinds. Preserve old history parameter IDs. |
    | [ProtectionTreasury](../src/node/ProtectionTreasury.cpp), [ProtectionRewards](../src/node/ProtectionRewards.cpp) and [RuntimeBlockPipeline](../src/node/RuntimeBlockPipeline.cpp) | Remove score-derived grants, fixed uptime and vote values, last-recipient rounding and grant-derived work from the new path. Accept only verified task evidence. |
    | [EpochRewardSettlementService](../src/node/EpochRewardSettlementService.cpp), [EpochRewardDistributor](../src/economics/EpochRewardDistributor.cpp) and [EpochParticipation](../src/node/EpochParticipation.cpp) | Keep validator participation separate. Replace validator-only eligibility, address-order leftovers and epoch-only payout timing for protectors. |
    | [RuntimeMonetaryValidation](../src/node/RuntimeMonetaryValidation.cpp), [MonetaryFirewall](../src/node/MonetaryFirewall.cpp), [ControlledIssuance](../src/node/ControlledIssuance.cpp) and [MonetaryLots](../src/node/MonetaryLots.cpp) | Replace the single epoch reward assumption with typed authorizations per source and beneficiary. Match every issue and lot once, including coincident epoch, custody and hourly events. |
    | [BlockCapacity](../src/core/BlockCapacity.cpp) and [MonetaryArtifactValidator](../src/node/MonetaryArtifactValidator.cpp) | Remove validator-count sizing and first-authorization shortcuts for cooperative credits. Bound the entire batch and validate each source. |

  - [ ] **6.11.7 · Settle bounded batches without user traffic.** Reserve
    space for proofs and amortized credit batches under 3.10, 3.12 and
    4.15. Integrate production, pre-sign checks, voting, finalization,
    P2P sync, import and replay. Test worst-case synchronized deadlines,
    stalled catch-up and one million active participants. Publish queue
    limits, maximum credit delay, memory, disk, proof cost and remaining
    user capacity. Avoid full participant scans and one transaction per
    worker at the hour boundary.
  - [ ] **6.11.8 · Independently audit and recover payments.** Rebuild
    assignments, accepted work, forfeitures, both credit phases and
    monetary supply from finalized evidence. Version artifact codecs,
    `ChainAuditor` and snapshot verification. Compare independent integer
    vectors, receipts, lot ownership, liquid supply, residuals and state
    roots. Repeat 3.21 failures with real successor payments before and
    after each credit, including repeated imports and coincident deadlines.
    Reject duplicate, omitted, reordered and unauthorized payouts.

- [ ] **6.12 · Critical · Enforce one annual funding ceiling.**
  Implement [the annual schedule](spec/genesis-funding.md#authorization-by-interval)
  only on the isolated successor. Use 31,536,000 authenticated seconds,
  a 24,000,000 NODO fixed base, 300 basis points falling by 25 each year
  to 50 from year 11, and exact 50/40/10 category ceilings. Test the
  first and last second of every rate, unequal block times, halts,
  skipped windows, overlapping authorizations and pending claims across
  changes. Prove no compounding, catch-up, budget reuse or fee diversion.
  Verify 720,000 in year one, 4,500,000 over ten years and 120,000 per
  subsequent year as ceilings. Depends on 1.19, 3.22, 6.1–6.2 and 6.6.

- [ ] **6.13 · Critical · Enforce genesis and daily release limits.**
  Admit exactly 12,000,000 and 9,600,000 NODO in separate keyless service
  reserves, 1,200,000 in the creator lock, 1,197,600 in distinct backed
  stakes and 2,400 in liquid operator lots. Open treasury at zero. Reject
  one-unit differences, alternate beneficiaries and a second initialization.
  Verify four locked years, no accumulated release at the boundary, 7,300
  daily installments, cumulative integer rounding and both stake snapshots
  for the 25% coverage test. Check equality and either side by one raw unit,
  prolonged pauses, a single resumed installment and the final exact lot.
  Test the bootstrap withdrawal ceiling separately with exits, slashes,
  lot splits and rotations. Exercise clock jumps, signer pacing, restart,
  replay, import and upgrade. Depends on 3.16, 3.18, 4.8, 6.3 and 6.12.

- [ ] **6.14 · Critical · Reconcile reserve payments and new issuance.**
  Pay verified service from its own reserve first. Cover only an authorized
  shortfall with new issuance. Fund approved treasury needs separately.
  Match each source and lot to the [successor audit](economics/coin-lots.md#successor-genesis-and-reserve-audit).
  Test exact depletion, partial coverage, out-of-order proofs, fractional
  credits spanning years, unearned shares, simultaneous grants, effective
  slashes, fee burns and amount limits. Compare all validation paths and
  reproduce the [24,072,000 NODO ceiling case](spec/genesis-funding-vectors.md#exhaustion-and-refusal)
  after year-one settlement without burns. Require independent
  reconstruction. Depends on 6.10–6.13.

- [ ] **6.15 · High · Measure whether small balances are spendable.**
  Price ordinary transfers, many small protection lots, first receipt by
  a new account, consolidation, refunds and congestion with historical
  rules. Measure the smallest practical payment, input limits, change,
  fee relative to amount, time to a spendable reward and state growth
  from fresh receiving addresses. Publish and review acceptable ranges
  before wallet qualification. Exercise a payer with exactly enough
  funds and one raw unit too little. No payment privilege, new issuance,
  volume incentive, price oracle or change to fee burns. Depends on 3.12,
  3.18, 6.5, 6.7 and 6.14.

**Exit gate:**
- Economics specification v1 is published with the rationale for every parameter.
- A simulation report is published.
- Check genesis plus fresh issuance less all burns, including effective
  slashes once, on every devnet block. Publish 6.12–6.14 vectors and
  independent audits of opening balances, restricted lots and obligations.
- An independent implementation reproduces 6.9 and 6.11 from finalized
  evidence, including the zero-balance path and the 8h59 case. Publish
  the economic review of forfeitures, admission fairness and concentration.
- Publish a verification and cost report for each 6.4 service, including
  the limits of its claims. Demonstrate a useful CPU path, recurring
  coverage of old history and safe idle behavior under excess capacity.
- An external economic review is complete.

---

## Phase 7 — Governance, treasury and protocol upgrades

**Goal:** on-chain decisions and rule changes that cannot bypass validation and can be executed safely on a live network.

- [ ] **7.1 · Critical · Implement the upgrade mechanism** (1.11): authorize
  upgrade/cancel actions through snapshot-weight governance; persist the
  authenticated schedule; verify active and next rule hashes on every header
  and the old-rule boundary QC; dispatch the exact codec and state machine by
  finalized height in production, sync, snapshot import and light clients;
  retain historical codecs and evidence validation; halt signing on unknown
  rules. Require a certified boundary for the projected root in 2.12
  and a verified installation from 3.15 before executing the first
  new-rule block. Rehearse reproducible releases, deterministic migrations, rollback
  refusal and cancellation on a staged testnet before public V1 activation.
  Use the native-only successor rules from 6.9 and 6.11–6.14 on a separate
  chain. Migrate open cycles, budgets, proof deadlines, unpaid supplements,
  fractional claims and paid IDs. Settle old assignments under the rules
  that admitted them. Preserve reserve balances, creator and bootstrap locks,
  stake coverage history and all release cursors. Refuse retroactive weight
  or recipient changes. An upgrade cannot initialize fresh genesis lots.
  Test cancellation through `A-2`, rejection at `A-1`, exact successor
  commitments and refusal to sign at `A` without verified support.
  Preserve a distinct V1 network for the programmable upgrade in 9C.1.
  Never assign different rules to the same activated version on one chain.
  Bind new successor rule bundles to reproducible verifier inventories.
  Preserve original records for every version and canceled release.
  Require offline reconstruction before approval. Rehearse loss of
  support before and after the cancellation cutoff. Migrate pending
  reviews and pauses without resetting consumed keys or repricing work.

- [ ] **7.2 · Critical · Governance thresholds and voting power are not frozen by protocol.**
  `src/core/TransactionPayload.cpp:324–345` accepts proposal-supplied fractions and voting windows. `src/node/GovernanceExecutor.cpp:331–336,474–491,671–745` saves the total and evaluates the supplied thresholds. `src/node/ProtocolTransactionDomainExecutor.cpp:294–328,512–522` resolves the owner and voting weight from the mutable registry when voting. Voting power can diverge from the opening total.
  Enforce V1 §3 deposit, timing, strict participation quorum and approval rules from historical policy. Authenticate the opening electorate, identities, weights and total. Bound counted weight and define expiry, veto, cancellation and emergency authority. Test exact threshold equality, late votes, key rotation, changes of stake and restart before close. Depends on 1.1, 1.3–1.4 and 3.18. Blocks 7.1, 7.5 and 7.8.

- [ ] **7.3 · High · Governable parameters are unbounded.**
  *Fix:* give every governable parameter bounds and rate-of-change limits. Consensus-critical parameters change only through an upgrade (7.1).

- [ ] **7.4 · Medium · The governance propagation path is unclear.**
  The README says proposal gossip across peers is not wired, while `GovernanceGossipE2ETests` exists.
  *Fix:* verify and document one path: proposals and votes travel only as transactions in finalized blocks.

- [ ] **7.5 · High · Treasury execution uses hard-coded safety inputs.**
  `src/node/GovernanceExecutor.cpp:964–973` supplies an unlocked treasury and `DefenseModeState::INACTIVE` to `TreasurySpendValidator`. Helper tests cannot prove the live path honors a freeze. Specify a consensus-authorized emergency state, epoch caps, timelock and multi-party approval. Separate local operational stops from replayable decisions. Exercise execution during freeze, release, cap exhaustion and replay on independent nodes. Depends on 7.2–7.3. Require custody integration at 8.1.

- [ ] **7.6 · Medium · Audits depend on local stores.**
  *Fix:* governance and treasury audits must be reproducible from finalized blocks alone.

- [ ] **7.7 · Critical · Enforce treasury destination rules and reconcile spending.**
  Item 3.11 rejects self-payment in the [spend validator](../src/economics/TreasurySpendValidator.cpp)
  and stages both sides of a checked transfer in the [executor](../src/node/GovernanceExecutor.cpp).
  Enforce canonical recipients and reserved-account rules at admission and
  execution. Independently reconcile the live balance sum before voting or
  importing. Extend `tests/node/TreasuryGovernanceExecutionE2ETests.cpp` with
  equal and reserved destinations, failed transfers, full replay and peer
  sync. Depends on 3.18, 6.10 and 7.5.

- [ ] **7.8 · Critical · Governance changes can diverge between live execution and replay.**
  Item 3.12 resolves the minimum fee from the parent and checks the
  historical activation on reload. The other governed parameters still
  need an explicit activation schedule and consistent consumers.
  Commit a schedule and resolve the exact policy by height in mempool, production, voting, settlement, sync, restart and audit. Refuse targets with no consumer or requiring a protocol upgrade. Test increases and decreases on both sides of activation with a fresh peer, snapshot and replay from genesis. Depends on 1.10–1.11, 3.12 and 7.2–7.3.

- [ ] **7.9 · Critical · Isolate treasury and prohibit discretionary releases.**
  Enforce the [treasury limits](treasury/treasury-policy.md#successor-treasury-limits)
  with timelocks, milestone evidence, pending commitments, a 72,000 NODO
  balance cap and a separate 10% annual limit. Spending cannot reopen
  funding authority. Reject unsolicited deposits, reserve withdrawals,
  lock overrides and alternate beneficiaries via proposals, emergency
  actions, restores and upgrades. Verify both accepted and rejected paths
  through independent replay. Depends on 6.14 and 7.1–7.8.

- [ ] **7.10 · Critical · Suspend a faulty protection verifier selectively.**
  Implement the [scoped pause](spec/adr-0023-hybrid-archival.md#pause-one-faulty-verifier)
  on the successor. Verify dedicated approvals under the frozen set,
  independent of the suspect predicate. Apply at the next height before
  deadline processing. Test unrelated consensus progress, transfers,
  replacement before opening, pinned fallback, uncovered slots, pending
  disputes, fractional credits, dependent services and custody holds.
  Reject replayed approvals, unilateral action, widening of scope,
  diverted funds and automatic restart. Rehearse independent repair,
  historical replay and delayed reactivation. Depends on 1.21, 2.14,
  3.21, 6.9, 6.11, 7.1–7.4 and 7.9.

**Exit gate:**
- A rule change activated at a fixed height has been rehearsed on devnet with mixed-version nodes.
- Governance and treasury flows, including their rejection paths, have run end-to-end on a test network.

---

## Phase 8 — Keys, custody, RPC and node operations

**Goal.** Keep validator signing separate, support verifiable payments
without custody by the node, protect private client data and give operators
the tools to observe, upgrade and recover nodes.

- [ ] **8.1 · High · There is no remote signer.**
  `crypto::OutofProcessSigner` exists but is not wired into any command.
  *Fix:* a remote-signer protocol with an authenticated channel, the double-sign guard from 4.3 and an audit log, with HSM/KMS backends.
  Item 4.3 supplies the shared `SigningGuard`, which the remote signer opens for its key and network, and `node run --signing-guard` for processes that share a key. The [typed signing adapter](../src/crypto/Signer.cpp) derives request metadata but still depends on a local key pair. Require a public-key-only validator process, independent payload decoding at the signer, authenticated policy and persistent fencing. Test stale replicas, duplicate requests, mismatched metadata, dropped replies, restart and rotation through the actual CLI and daemon. Depends on 4.3 and 4.14.

- [ ] **8.2 · High · Rotation and revocation workflows are incomplete.**
  *Fix:* define and document key rotation and revocation for validator, peer-identity and owner keys, with proof of possession (2.7).

- [ ] **8.3 · High · The RPC surface is flat.**
  There is no authentication and no method classes. REST and JSON-RPC duplicate protocol routes, and rate limits count requests per IP rather than per-method cost.
  *Fix:* split the public read API, transaction submission, and the admin/ops API; authenticate the admin API; add cost-based limits and TLS/reverse-proxy guidance; retire the duplicated REST protocol routes.
  Trace `src/node/NodeRpcServer.cpp:929`, `NodeRpcServerHandlers.cpp`, `JsonRpcServer.cpp` and WebSocket dispatch through the same authorization and cost policy. Test aliases, batches, slow subscribers, bounded queues and concurrent queries during finality. Require proof responses to distinguish local checks from authenticated finality. Depends on 3.8–3.9 and 5.10.

- [ ] **8.4 · Medium · Observability is incomplete.**
  *Fix:* structured logs (0.6); metrics for consensus steps (round, step, votes, timeouts), P2P, storage and mempool; alerting rules; block-lifecycle tracing.

- [ ] **8.5 · Medium · No release engineering.**
  [Dependency verification](development/dependencies.md) and the comparison
  of two development binaries on the same host cover only part of this work.
  Require independently reproducible release builds, signed artifacts,
  an SBOM, container images, a compatibility matrix and storage migrations
  on upgrade (3.15). Preserve the build input reports from 0.5.
  Publish [offline release packages](spec/protocol-archive.md) with
  redistributable build inputs, historical specifications, codecs,
  verification parameters, independent verifiers and vectors. Reproduce
  each from clean media without GitHub, registries or original authors.

- [ ] **8.6 · Medium · No runbooks.**
  *Fix:* runbooks for installation, the key ceremony, backup and restore, incident response, upgrades, recovery from a consensus halt (3.14), and hardware and network requirements.

- [ ] **8.7 · Low · No client SDK.**
  *Fix:* a reference library that builds and signs transactions with the canonical encoding (2.1) and passes the published test vectors.

- [ ] **8.8 · High · Deliver an opt-in protection client.** Depends on
  5.11, 6.11 and 8.2–8.4. Qualify against the isolated successor first.
  - [ ] Distinguish temporary help from bonded custody. Disclose unpaid
    duties, eligibility, exit and handover requirements before opt-in.
    Show suspensions, replacements, shortfalls and preserved credits.
  - [ ] Start from a fresh wallet with zero funds. Separate the work key
    from spending and validator keys. Authenticate enrollment, beneficiary
    changes, key recovery and revocation. Never expose signing keys to
    task code. Provide explicit start, pause, resume and stop controls.
  - [ ] Enforce user limits on CPU, GPU, RAM, disk and network in both
    directions. Support CPU-only use, schedules, low-impact gaming and
    idle profiles. Respect thermal limits and battery settings. Report
    unsupported controls and decline incompatible work. Measure actual
    use at 0%, 10% and 100% under foreground load. Publish tolerances,
    supported devices and a conformance path for specialized hardware.
  - [ ] Select compatible work within user limits. Show the requested
    service, assigned range or fragment, deadline, waiting status,
    confirmed session start, remaining time, coverage gaps,
    accepted and rejected work, reasons, estimated share, completed
    hours, redistribution and credited lots separately. Warn before
    forfeiting a partial hour. Release resources and show zero credit
    while waiting for demand. Test a shortage before renewal and during
    a cycle, including an unavailable replacement and a user playing a game.
  - [ ] Add bounded, authenticated queries by beneficiary and cycle to
    CLI, RPC and wallet. Prove outcomes against one finalized height.
    Keep [validator status](../src/app/CommandLineInterfaceStake.cpp),
    staking balances and archival reference parameters distinct from
    protection credits. Test reconnection, delayed supplements, pruned
    history, pagination, privacy and concurrent reads during settlement.

- [ ] **8.9 · High · Support offline single-author genesis assembly and inspection.**
  Implement the [single-author workflow](operations/networks-and-data-directory.md#single-author-genesis-for-the-successor)
  with offline drafts, asynchronously supplied operator proofs, wallet
  binding, reproducible output and independent inspection. Accept no secret
  from another operator. Block unsigned drafts and unapproved identities.
  Expose total, restricted and liquid balances, reserve debits, new issuance,
  treasury room, creator progress, next eligibility and reasons for a pause
  at one authenticated height. Verify no recovery command can bypass a lock.
  Depends on 2.15, 6.14, 7.9 and 8.1–8.4.

- [ ] **8.10 · High · Deliver a self-custody wallet and payment SDK.**
  Implement 2.16 and 5.12 with test assets on the isolated successor.
  Separate request, spending, work and operator keys. Verify backup,
  address recovery and read-only operation. Support direct transfers,
  signed requests, offline parsing, bill reminders and individually
  approved payments. Show the exact recipient, net amount, spendable
  lots, fees, debit and validity on the signer. Cover changed prices,
  fee replacements, lost replies and recovery of pending attempts.
  Prevent automatic resubmission as a new debit. Depends on 6.15,
  8.2–8.3 and 8.7–8.9.

- [ ] **8.11 · High · Deliver a merchant reference client.**
  Reserve a fresh receiving account before issuing each request. Bind
  requests to authenticated orders outside consensus. Verify exact
  final credits independently. Make order and output matching durable
  and unique across devices, retries and restored databases. Exercise
  point-of-sale and online checkout, notifications, selective receipt
  exports, duplicate fulfillment prevention and authorized refunds.
  No spending keys in tills or read-only integrations. Include proof
  failure and manual reconciliation. Depends on 8.10.

- [ ] **8.12 · High · Enforce privacy defaults end to end.**
  Apply the [1.20 privacy rules](spec/payment-privacy.md) under
  ADR 0022 to the wallet, SDK, register, worker, explorers, RPC,
  proxies, subscriptions, peer diagnostics, metrics, backups and support
  exports. Verify local parsing, explicit provider choice, no silent
  fallback or telemetry, encrypted local records and bounded retention.
  Preserve signed evidence and journals. Run the [privacy trials](development/testing-strategy.md#payment-and-privacy-trials)
  including opt-out, restoration, deletion and public reporting. Document
  unavoidable linkage. Depends on 8.1–8.11.

**Exit gate:**
- Test-network validators run only with remote signers.
- Runbooks have been rehearsed in drills (key loss, node loss, halt recovery).
- The release pipeline produces signed, reproducible builds.
- A first-time user completes an hour without buying coins, then exits
  a partial hour and independently verifies both outcomes on the successor.
- Two clients reproduce a payment from earned funds and an independent
  register verifies the exact credit. Publish the privacy test results
  and prove a restored register cannot fulfill the order twice.

---

## Phase 9 — V1 public testnet and external audits

**Goal.** Qualify the fixed-function foundation with independent operators.
Use test assets only. Require the V1 specification, genesis, parameters,
threat model, BFT review and activation gates to pass before public use.

- [ ] **9.1** Prepare the public V1 testnet genesis from independent
  validators' public records across operators, jurisdictions and hosting
  providers. A single assembler is sufficient. Preserve V1 rules, publish
  the pinned V1 identity and retain a V1 network for 9C.1.
- [ ] **9.2** Run a soak test of at least 90 days with scheduled chaos (validator crashes, partitions, upgrades) against published SLOs for finality latency and missed blocks. Execute the 7.1 fixed-function upgrade on a separate public rehearsal chain with independent operators. Publish both histories.
- [ ] **9.3** Run an incentivized adversarial period and a bug bounty.
- [ ] **9.4** Complete external audits of consensus, cryptography, P2P, state and storage, and economics. Publish the reports and dispositions. Require remediation and independent retest of every Critical and High issue. Document and approve residual lower-severity risks.
- [ ] **9.5** Run continuous fuzzing (for example, OSS-Fuzz) on all decoders and state transitions.
- [ ] **9.6** Measure throughput, block time, finality, sync time and hardware requirements on the public testnet. Predeclare limits for block validation, p95/p99 latency, state growth, checkpoint recovery and archive availability on minimum validator hardware. Include saturated blocks, validator churn and epoch boundaries.

**Exit gate**
- Publish the tested commit, network profile, genesis hash, operator
  distribution, raw benchmark measurements, unresolved findings and
  independent reproductions for 9.1–9.6. Use reviewed measurement fields
  and dedicated test devices. Exclude private operator data, customer
  records and unfiltered logs. Exclude synthetic fixtures and local-only
  runs from public testnet measurements.
- No Critical or High finding is open. Independent replay agrees on roots, supply, evidence and live obligations.
- The V1 testnet met its SLOs for 90 consecutive days and the 9.2 public upgrade succeeded. No VM implementation starts before this gate.

---

## Phase 9A — V2 profile and specification

**Goal.** Select a programmable execution model and publish a testable V2
contract. All items require the Phase 9 exit gate. The
[architecture review](architecture/programmable-l1.md) defines the questions
and candidate models. None of them is an activated rule.

- [ ] **9A.1 · Critical · Select the execution profile.** Compare EVM first,
  deterministic WebAssembly and a custom engine under identical security,
  interoperability, performance and maintenance criteria. Publish reference
  hardware, workloads, pass thresholds, licensing and dependency risks.
  Record an ADR with the selected fork, features, disabled operations, host
  capabilities, maintenance policy and measurable reasons for each deviation.
  An alternative to EVM requires a superseding ADR. Depends on 0.5, 8.5 and 9.6.
- [ ] **9A.2 · Critical · Freeze semantics and trust boundaries.** Depends
  on 9A.1. Publish versioned genesis, signatures, identifiers, transaction
  envelopes, mixed block order, environment, gas and native quotas, state
  commitments, receipts, logs, proof formats and validation error priority.
  Specify one deterministic migration and historical dispatch under 1.11.
  Model isolation, reentrancy, replay, censorship, resource exhaustion and
  governance attacks. Specify exactly what a contract can read and write.
- [ ] **9A.3 · Critical · Specify monetary and protection invariants.** Depends
  on 9A.2, 3.16, 3.18 and Phase 6. Select denomination, reserve and withdrawal
  semantics, full burn of charged fees, dust, implicit value sinks, overflow and
  growth pricing. Model worst-case fragmentation and abuse. Prove
  conservation for all success,
  failure and migration paths. Bind the 6.11 budget, including eligible
  custody work, to authenticated service. Freeze all ADR 0018 parameters,
  proof windows and settlement bounds. Carry 6.12–6.14, 7.9 and the
  scoped pause rules from 7.10 into V2.
  Prohibit contract authority over native privileges. Keep both service
  reserves and the grant separate from the execution reserve.
- [ ] **9A.4 · High · Publish conformance and compatibility plans.** Depends
  on 9A.2–9A.3. Version the API and token matrix, wallet and explorer
  expectations, positive and negative vectors, attack corpus, supported
  platforms, independent oracle and audit scope. Pin every upstream fixture
  and tool. Include both fresh genesis and V1 upgrade inputs. Define
  payment and privacy acceptance criteria under 8.10–8.12. Separate
  native and execution addresses, asset identities, backing, reverted
  charges and receipt semantics. Set numerical checkout cost and latency
  targets using 6.15 before V2 implementation.

**Exit gate.** Independent protocol, economics and security reviewers approve
a complete specification, threat model, conformance fixtures and numerical
budgets. Resolve every consensus ambiguity and blocking finding before
implementation. Publish immutable artifacts and review decisions.

---

## Phase 9B — V2 execution, state and economics

**Goal.** Implement the approved profile behind the V2 rules only. All
items require 9A and the build, sanitizer and provenance gates of 0.5,
0.12 and 8.5.

- [ ] **9B.1 · Critical · Isolate and meter execution.** Implement canonical
  decoding, signatures, nonces, the versioned engine, precompiles, bounded
  host access and nested rollback. Meter computation, memory, I/O, state,
  proofs and logs. Exercise depth and size limits, gas exhaustion, traps,
  malicious code and engine failures. Verify no native privilege escape.
- [ ] **9B.2 · Critical · Commit one transition.** Depends on 9B.1 and
  3.6–3.19. Enforce deterministic order, reserved system work and atomic
  state, code, storage, receipt and log commitments. Verify proofs, pruning
  and crash recovery against full reconstruction. Compare producer, voter,
  importer and replay at maximum limits including reverted calls.
- [ ] **9B.3 · Critical · Reconcile native money and tokens.** Depends on
  9B.2 and 9A.3. Validate backing, conversion, refunds, full burn including
  priority charges and lot lineage with an independent supply auditor.
  Reject deposits or forced transfers involving restricted principal.
  Exercise fungible, non-fungible and multi-token contracts, malicious
  callbacks, duplicate withdrawals and spoofed events. Reject double
  counting and unauthorized minting under every execution outcome.
  Use same-chain swaps and conditional escrow as test applications.
  Verify exact input, minimum output, deadlines, approvals, refunds,
  rollback and the gas charged on failure. A contract event cannot
  satisfy a native payment request.
- [ ] **9B.4 · Critical · Integrate native protection.** Depends on 9B.3,
  6.4, 6.9, 6.11–6.14, 7.2–7.5 and 7.9–7.10. Reproduce finalized evidence, penalties,
  governance, treasury, issuance and cooperative credits with VM load.
  Replay overlapping hours, forfeitures, offline supplements, custody
  and epoch boundaries concurrently. Reject synthetic demand, contract
  claims and duplicate archival payouts. Requalify 6.4.1–6.4.5 under the
  actual V2 rules, including historical program selection across upgrades,
  recovery of code and receipts, and aggregation of adjacent proofs.
  Verify timely retrieval by distinct bonded operators, recoverability and bounded budgets
  for executable history. Document the limits of physical replica claims.
  Test proof withholding, fraudulent work, storage churn and starvation.
  Repeat 1.21 with real helpers, bonded operators and recovery drills.
  Verify deterministic pause, restart, payment and handover outcomes
  under load, including lost dependencies and crossed deadlines.

**Exit gate.** Two independently implemented transitions agree on every
specified acceptance, rejection, fee, write, receipt and root. Pass pinned
upstream suites for all claimed features, adversarial differential fuzzing,
cross-platform CI and worst-case resource budgets. Retain all V1 replay
fixtures and publish discrepancies and resolutions. No open Critical or High
finding or unexplained divergence.

---

## Phase 9C — V2 network, clients and migration

**Goal.** Verify the full release through real nodes, clients and operators.
All items require 9B. Use noncommercial assets throughout.

- [ ] **9C.1 · Critical · Rehearse V1 to V2.** Depends on 3.15, 7.1 and
  9.1. Execute the governed transition on the retained V1 chain with the
  exact boundary QC and published migration digest. Test cancellation,
  unsupported clients, interrupted writes, invalid roots, snapshot restore,
  mempool revalidation, historical evidence and pending liabilities.
  Compare upgraded, replayed and restored stores at each boundary.
- [ ] **9C.2 · Critical · Qualify the network and storage paths.** Depends
  on 9C.1 and Phase 5. Exercise version negotiation, gossip, fee admission,
  maximum blocks, proposals, evidence, QC-anchored sync, light proofs and
  pruning. Reconstruct contract state from archives after losing a node.
  Test mixed versions, data withholding and malicious checkpoints.
- [ ] **9C.3 · High · Deliver interoperable clients.** Depends on 9C.2 and
  Phase 8. Verify the published RPC subset, chain IDs, signing, fee estimates,
  simulations, event indexes and SDKs with independent wallets and explorers.
  Verify finality and proof semantics. Bound expensive reads under load
  without stalling consensus. Keep signing and administration isolated.
  Repeat 8.8 with independent clients, low-end CPUs and professional
  devices. Verify resource ceilings and account histories across upgrades.
- [ ] **9C.4 · Critical · Rehearse a fresh V2 genesis.** Depends on 9C.1–9C.3.
  Use production-equivalent rules and limits with distinct test identities.
  Rehearse 8.9 with one offline author and separate independent operators.
  Reproduce the allocation, public proofs, initial roots, first deployment,
  calls, token transfers, archival recovery and later governed upgrade.
  Check first-block gas funding without exemptions. Replay the lock and
  reserve vectors. A V1 upgrade must never pay a fresh creator grant.
  Reject wrong-network signatures, checkpoints and stores. Verify no test
  allocation or provisioned operator key is reused for commercial genesis.
- [ ] **9C.5 · High · Qualify everyday payments and privacy on V2.**
  Depends on 9C.3–9C.4 and 8.10–8.12. Repeat the [acceptance trials](development/testing-strategy.md#payment-and-privacy-trials)
  on both qualified paths with independent wallets, read-only merchant
  clients, a verified light client and full replay. Include loss of an
  RPC provider, archive recovery, expired quotes, stalled finality,
  order recovery and unauthorized disclosure checks. Verify native
  payments work without using trading applications or price services.
  Require separate review before distributing any optional application.

**Exit gate.** Independent operators reproduce both paths from signed,
reproducible releases. Publish the migration witness, reviewed recovery
reports, client matrix, proofs, SBOM and release digests. Keep original
recovery evidence restricted for independent audit. Every tested crash recovers
atomically. No rollback of finalized history or unresolved release blocker.

---

## Phase 9D — V2 public qualification and audits

**Goal.** Produce independent evidence for the integrated programmable
release. All items require 9C. V1 results cannot substitute for these runs.

- [ ] **9D.1 · Critical · Run an independent public V2 testnet.** Apply
  the operator, measurement and adversarial testing criteria of 9.1–9.6 to
  a fresh V2 testnet with independent validators, protectors and archive providers.
  Require 90 consecutive days within the 9A budgets on unchanged candidate
  rules. Rehearse subsequent upgrades on a separate V2 network. Exercise
  sustained mixed load, worst-case gas and storage, churn, partitions,
  recovery, proof deadlines and adversarial contracts. Publish raw
  benchmark time series from controlled devices, operator distribution
  and grouped hardware profiles under ADR 0022. Preserve reproducibility
  without exporting personal data or mapping connections to accounts.
  Measure verified checkout cost, latency and unresolved payments under
  load against the 9A.4 targets. Also measure
  completed and abandoned cycles, credit latency, participation at low
  resource limits, payout concentration, recovery and the supply audit.
- [ ] **9D.2 · Critical · Audit the exact release.** Commission independent
  reviews of consensus, cryptography, P2P, VM and host, gas, monetary
  backing, token interfaces, native protection, governance, state and
  migrations, RPC, custody, wallets, settlement verification, privacy
  and supply chain. Run continuous fuzzing and a
  public bounty. Publish reports, fixes, independent retests and residual
  risk decisions tied to immutable builds.
- [ ] **9D.3 · Critical · Reproduce and freeze the candidate.** Depends on
  9D.1–9D.2. Independently reproduce builds, full replay, supply audits,
  archive restoration, upgrade and genesis results. Map every requirement
  to a test, result, digest and reviewer. Document incident drills and
  operator sign-off. Recover every historical protocol version and
  independently replay the chain with upstream services unavailable.
  Test loss of one permanent operator and a corrupted dependency.

**Exit gate.** All specified tests, SLOs and independent reviews pass.
No open Critical or High finding, unexplained divergence, missing history
or unreviewed change. Approve lower risks explicitly. Reopen affected gates
for changes. Material changes to rules, execution, storage, limits or
security require renewed audits and a fresh 90-day qualification.

---

## Phase 10 — Commercial mainnet readiness

**Goal.** Launch a fresh programmable V2 network only after 9D. Keep
`mainnet` locked while preparing the reviewed profile. Execute 10.2 last.

- [ ] **10.1** Define and independently reproduce the mainnet profile from
  the qualified V2 rules, approved Phase 6 and 7 parameters and unique new
  network identities. Compare every difference from the audited candidate.
  Verify initial supply, stake backing, treasury, gas and the single
  protection budget including archival service. Verify the pinned creator
  address, signed manifest, beneficial control, zero initial treasury,
  keyless reserves and daily release tests. Reconcile all sources against
  the annual ceiling. Return material changes to 9D.
- [ ] **10.2** After 10.5 approval, one author may assemble and publish
  the exact approved mainnet genesis without a joint ceremony. Publish
  the signed document, hashes, initial commitments, validators, release
  artifacts and proofs. Require independent reproduction and matching
  pins before activation. Verify deployment and calls are enabled from
  the first user block. Import no test assets or keys.
- [ ] **10.3** Rehearse go/no-go, halt, disaster recovery, safe pre-activation
  cancellation and forward repair after finality. Require production remote
  signing, custody controls and tested governance and treasury emergency
  procedures. Recovery must preserve finalized history.
- [ ] **10.4** Complete legal and compliance review of the token, treasury,
  contract platform, custody and launch procedures. Include actual payment
  integrations, provider roles, disclosures, retention, privacy and any
  trading service offered. Publish scope and residual risks. Do not imply
  anonymity, investment returns or approval of third-party services.
- [ ] **10.5** Require recorded go/no-go approval after 10.1, 10.3 and 10.4.
  Verify all prior phase evidence against the exact release, independent
  validator and archive readiness, deterministic replay, stable economics,
  9C.5 payment and privacy evidence, audit closure and disaster recovery.
  No waiver can replace programmable
  execution, public testing or independent audits.

**Exit gate.** Publish approvals and reproducible genesis inputs. Independent operators
must agree on genesis and verify the initial finalized state with programmable
execution available. Further optimizations such as parallel execution or
larger validator sets must preserve the qualified behavior and follow the
protocol upgrade process when consensus rules change.

---

## Development capabilities and limits

These facilities exist in the development profile. The open integration and safety requirements above limit what operators may infer from them.

- Localnet pipeline: init, key creation, transaction submission, local block production (development profiles only), reload, chain audit.
- Finalized artifacts carry the QC used by replay and sync. Gossip admission can also persist optional records under `sync/qc/`. Manifest and schema checks depend on the command.
- Two-phase PREVOTE/PRECOMMIT voting with BLS12-381 votes, PRECOMMIT finality QCs, distinct PREVOTE justification certificates, and a consensus recovery store.
- Ed25519 user signatures, BLS validator signatures, signing domains, and chain-ID checks in transaction authorization.
- TCP transport with authenticated encrypted sessions, rate limits, temporary bans, an eclipse guard, peer exchange, and a reconnection policy.
- Staking registry, validator lifecycle transactions, and slashing evidence for double votes and proposer equivocation with deterministic penalties.
- Governance proposals, votes, decisions and execution with lifecycle audit; treasury policy and execution evidence.
- JSON-RPC parsed by nlohmann/json on an Asio server; health and metrics; light-client RPC methods; an event stream.
- Canonical domain codecs for snapshots, the testnet-candidate genesis ceremony, and a per-network key-safety gate.
- Grouped CTest runners, Python diagnostics, fuzz corpus replay and CI definitions for Linux, macOS and Windows. Platform and sanitizer coverage differ (0.12).

## Non-goals until the mainnet gate

Selling surplus protection services to other networks is a separate
future proposal. It requires its own capacity, trust and payment review.
No external customer, price feed or sales revenue is a prerequisite for
internal assignments or payouts.

Only the approved Phase 10 genesis may establish the production network.
Keep public use and real value disabled until its exit checks pass. Until
then Nodo must not claim or enable any of the following:

- public commercial operation;
- real treasury value;
- custody of user funds;
- permissionless public validator onboarding without safety gates;
- final monetary policy claims;
- final legal or compliance claims;
- irreversible governance execution on a live-value network.

## Maintaining this roadmap

- Check an item only when its fix is merged with a regression test and updated documentation, and append the commit or pull request reference.
- Add a newly found problem with the next free ID in the phase of the layer it affects, with its evidence (file and function) and a fix.
- Re-run a full code review at every phase gate and update the repository audit date and revision at the top. Attach a failing regression on the prior revision and evidence from the real consuming path for each reopened item.
