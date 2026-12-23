# Changelog

Nodo does not yet publish versioned production releases. This changelog starts as a project-level summary for documentation and pre-release development.

## Unreleased

### Nil quorums and the precommit timeout (roadmap 4.4)

- After its own PREVOTE, a validator that sees a quorum of nil PREVOTEs
  signs a nil PRECOMMIT at once instead of at the prevote timeout. A nil
  PRECOMMIT keeps any lock.
- The first quorum of PRECOMMITs of any value starts the precommit timeout.
  If the height is not decided when it expires, the round ends before its
  fixed limit. The limit still ends every round.
- Both rules count only individually verified signatures from the frozen
  set, once per validator (`VotePool::votesForRound`).
- Added [event loop](tests/consensus/NilQuorumTests.cpp) and
  [daemon tests](tests/node/NilQuorumDaemonTests.cpp): rounds without a
  proposal, relays along a line, forged and mixed votes, late quorums and a
  restart, through to a decided block.

### Signer fencing across local and remote signers (roadmap 4.3)

- Added `SigningGuard`, the double-sign guard of one validator key. Each
  request takes an exclusive OS lock, re-reads the guard file and checks
  key, network, step, height, round, block and exact digest. It signs and
  persists the new watermark before the signature is released. Exact
  retries return the same signature. Any doubt about the file fences the
  instance until it is reopened.
- The local `Signer` and `OutofProcessSigner` share the guard and its
  format. A network-bound guard writes `NODO_SIGNING_GUARD_V3`. An unbound
  one keeps the earlier V2 bytes.
- The daemon attaches `runtime/signing_guard.nodo`, or the file named by
  `node run --signing-guard PATH`. Every process that holds a key must
  share one file. Localnet block production uses the same guard.
- Proposals are journaled before signing (`consensus_round.nodo.proposal`),
  so a restarted proposer signs the same header again. A proposal that
  reached no peer is resent in a later second.
- Added guard, event loop and [daemon tests](tests/node/SignerFencingDaemonTests.cpp)
  for restarts, concurrency, lost replies, persistence failures and
  failover between signers. `HistoryWriteLock` now uses the shared
  `ExclusiveFileLock`.

### Vote, lock and valid-value recovery (roadmap 4.2)

- Event loop tests restart a validator after each failed or uncertain
  write: both vote reservations and signed votes, the proof file, a valid
  value saved without a vote and the new round. Each failure halts signing
  until a restart, which signs the reserved digest with its original
  timestamp and finalizes.
- Through the 2.12 external signer, a lost reply is retried with the same
  digest, a failed signer state write fences the signer until reopened,
  and a conflicting watermark keeps the validator halted.
- Competing proposals in one round never yield a second vote, after a
  PREVOTE or a bare reservation, before or after a restart.
- [Daemon tests](tests/node/ConsensusRecoveryDaemonTests.cpp) stop one
  validator at each vote transition, restart four `NodeDaemon` instances
  over loopback TCP and decide through the 4.1 reproposal. No production
  change was needed.

### Nil votes across restart and networking (roadmap 4.10)

- Daemon tests sign a nil PREVOTE and nil PRECOMMIT on every validator in
  one round, restart each daemon, and check that both exact votes return,
  nothing new is signed, no evidence appears and the next round decides.
- An event loop test pools both nil steps without evidence and turns a nil
  and a block PREVOTE in one round into evidence. The consensus page no
  longer claims that nil votes skip persistence ordering or broadcast.

### Reproposal of locked and valid values (roadmap 4.1, open)

- Each validator keeps the highest value certified by PREVOTEs at the
  current height: the block, its round and the PREVOTE certificate. A
  current-round quorum, a proposal's verified certificate or a quorum
  that completes late for one of the last two earlier proposals can raise
  it, never lower it. It never falls below the lock.
- The round file names the block and certificate in a separate file
  named by its SHA-256. With a matching PREVOTE, one reservation records
  the certificate, the lock and the PRECOMMIT intent. A restart verifies
  the file against the frozen set and refuses a missing or altered one. A
  round without a valid value keeps its V2 bytes.
- The scheduled proposer signs its valid value again with the certificate
  attached (`BlockProposalPhase::proposeRound`). `NodeDaemon` builds a
  fresh block only without one. Proposer and recipient switch locks only
  for `lockedRound < validRound < proposalRound`.
- Locks, local PRECOMMITs and valid values count only individually
  verified PREVOTEs, even under the development policy.
- [Reproposal tests](tests/consensus/ConsensusReproposalTests.cpp) run
  four durable event loops through lost PRECOMMITs, a delayed PREVOTE,
  refused same-round certificates, forged PREVOTEs, a new proposer and a
  restart to one decision. [Daemon tests](tests/node/ReproposalDaemonTests.cpp)
  restart those validators as `NodeDaemon` instances over loopback TCP
  with empty mempools, so only the restored valid value can decide. The
  item stays open on 4.13.

### Persistent restricted principal and funding obligations (roadmap 3.22)

- The 2.15 funding books now live in committed DomainTree tables. These
  hold the original allocation, the remaining reserves, founding
  principal and creator lock, and the clock with its paid installment
  index. They also hold the stake snapshots of every coverage test, window
  limits per service year, pending source obligations and consumed IDs.
  Every 2.15 decision is unchanged. See
  [the specification](docs/spec/funding-persistence.md).
- Added the `SLASH` funding record (kind 10). It burns founding
  principal once per piece of evidence and never raises a withdrawal
  limit. Debits, releases and slashes create receipts and non-spendable
  lots, and the books keep live supply as `G + minted - burned`, split
  into restricted and liquid principal.
- Records carried at a block height use the rule hash in force at that
  height and must name that height. Rule activations below the store's
  height cannot change, and an upgrade keeps every reserved
  authorization and allocates nothing.
- One isolated store publishes the funding books and the 3.21 protection
  state under one manifest. Credits, burns, receipts, carry and supply
  therefore appear together. Missing locks, forged clock or installment
  progress, unconserved supply and forged checkpoints block it before
  publication. The page engine is now shared with the 3.21 store, whose
  bytes are unchanged.
- Added a [fixture](docs/spec/funding-persistence-vectors.md) from the
  genesis and across the end of the lock, checked by the independent 2.15
  checker. Tests cover replay paths, upgrades, interruptions at the
  grant, reserve depletion and year boundaries, and forgeries.

### Persistent protection and settlement state (roadmap 3.21)

- The 2.14 admission state now lives in committed DomainTree tables with a
  ledger root. Each height writes only its changed rows, indexes replace
  every scan of the participant set and memory holds only touched rows and
  loaded pages. See [the specification](docs/spec/protection-persistence.md).
- Rows retire through minute deadline buckets once they can no longer
  affect a decision: settled slots, ended sessions, expired requests,
  enrollments 30 days after expiry and needs past 129,600 slices. A cycle's
  final status is memoized first, and every 2.14 decision is unchanged.
- Admission halts at 65,536 retained enrollments, 1,024 retained sessions
  and 256 retained cycles, and refuses an assignment more than 129,600
  slices after its original trigger.
- Pending settlement records obligations, fractional carry in groups of
  100 subdivisions, paid identities, receipts and non-spendable pending
  lots, with a pending counter that is not supply. Payments stay disabled.
- An isolated store appends immutable pages and publishes an A/B manifest
  last, so receipts, lots, indexes and state appear together. Checkpoints
  carry every outstanding obligation. Damaged or uncertain stores block.
- Added a multi-hour [fixture](docs/spec/protection-persistence-vectors.md)
  and tests for replay paths, interruptions at every storage boundary,
  recovery interruptions and per-height bounds.

### Payment requests and evidence (roadmap 2.16)

- Added versioned off-chain documents under prefix `0x5201`: a signed
  payment request binding issuer key, random ID, purpose, profile, chain,
  genesis, native asset, destination, exact raw amount, opening anchor and
  last height, an optional merchant acknowledgement with linked
  corrections, and a standalone evidence bundle for a V1 transfer.
  See [the specification](docs/spec/payment-requests.md).
- One canonical `NODO-PAY:` base32 text serves links and QR codes and the
  raw bytes serve files; all three yield identical documents. Unsafe
  links, alternate spellings, padding, whitespace, percent encoding and
  trailing data are refused without a second interpretation.
- Requests and acknowledgements use dedicated `PAY/SIGN/` domains and a
  request key that cannot control the destination. No document signature
  verifies as a transaction or authorizes a debit.
- Added test-only request opening with network pins, confirmed and revoked
  keys, duplicate and conflict detection, anchor and expiry checks;
  evidence verification with header continuity, the finality certificate,
  Merkle inclusion and the recipient lot; payment matching; and
  acknowledgement checks.
- Published [vectors](docs/spec/payment-request-vectors.md) checked by an
  independent standard-library implementation, the C++ tests and a
  differential decoder probe, and added the `payment_documents` fuzz target.
- V1 bytes, kinds and signing registries are unchanged and reject the new
  prefix and domains.

### Genesis and funding evidence (roadmap 2.15)

- Added versioned binary codecs under prefix `0x5101` for the isolated
  successor's genesis terms, operator records, approved manifest, genesis,
  vesting clock, coverage tests, release receipts, reservations and source
  debits. See [the specification](docs/spec/funding-evidence.md).
- Operators sign their records with the owner key and prove possession of
  the consensus key; the creator signs the approved manifest once. Each
  role has its own `FUND/SIGN/` domain. Terms and operator records name no
  manifest or genesis hash, so no signature depends on its own result.
- Added a test-only genesis verifier with independently published pins
  and books that admit clocks, coverage, releases, reservations and debits.
  They reject substitution, unpinned changes, unreviewed operators, test
  keys, aliased keys, accounts and control entities, malformed schedules,
  unauthorized sources and checked-arithmetic failures. The creator holds
  no key after genesis. Payments stay disabled.
- Validator and treasury debits draw on per-epoch and per-year aggregates,
  so the 75 mandatory funding records per block fit beside the 1.18 and
  1.21 reservations as receipts of at most 309,078 bytes.
- Published [36 genesis cases, 67 codec cases and 92 book decisions](docs/spec/funding-evidence-vectors.md)
  checked by an independent standard-library implementation, the C++ tests
  and a differential decoder probe. Added the `funding_evidence` fuzz target.
- V1, the development runtime and the protection profiles are unchanged
  and reject the new prefix and domains.

### Hybrid archival qualification (roadmap 1.21)

- Froze the [hybrid archival profile](docs/spec/hybrid-archival.md): rounds
  and reviews of persistent needs, helper units, checker independence,
  review latency, storage and checker bounds, an added capacity reservation,
  package inventories, recovery windows, offline drills and an activation
  test requiring continuity funding without counting paid hours.
- Pause approvals now arrive in batches of at most 128 per height within
  127 heights, so a supermajority of 9,619 members never needs one
  oversized record.
- Published [132 worked cases](docs/spec/hybrid-archival-vectors.md) with an
  independent standard-library checker in CI. The 1.18 vectors and V1 are
  unchanged.

### Protection evidence (roadmap 2.14)

- Added versioned binary codecs for the isolated successor's protection
  evidence under prefixes `0x5001` (1.18 profile) and `0x5002` (1.21
  candidate): enrollment, session requests, starts and stops, assignments,
  challenges, seals, deliveries, coverage proofs, disputes, outcomes,
  interval summaries and credits, plus pause decisions, protocol package
  manifests and bindings, handovers and recovery records. Each signing role
  has its own `PROT/SIGN/` domain. System-record domains are reserved.
  See [the specification](docs/spec/protection-evidence.md).
- Added a test-only admission gate that authenticates, binds, times and
  deduplicates evidence before any accounting. It persists a checksummed
  journal snapshot and computes no payment. Settlement stays disabled.
- Published [1,156 admission decisions and 190 codec cases](docs/spec/protection-evidence-vectors.md)
  checked by an independent standard-library implementation, the C++ gate
  and a differential decoder probe. Added the `protection_evidence` fuzz
  target and restart, interrupted-write and snapshot rejection tests.
- V1, the development runtime, their codecs and signing registries are
  unchanged and reject the new prefixes and domains.
- Profile 2 adopts the 1.21 limits: a pause record carries 1–128
  approvals for a decision whose effective height lies 2–128 heights
  after its parent, and approvals accumulate until it is approved or lapses.

## v0.2.0 — 2026-12-19

### Upgrade notes

- There is no in-place upgrade from v0.1.3. The development wire protocol
  moves from `nodo/0.1` to `nodo/0.14`, the data directory from schema 1 to
  schema 5 and key files from `NODO_KEY_FILE_V3` to `NODO_KEY_FILE_V4`. Older
  peers, genesis documents, directories and key files are rejected. Keep old
  data separate, create new keys and initialize a new directory.
- Configure CMake in a fresh build tree. Dependencies are now locked by
  digest, and Windows requires x86-64 MinGW UCRT.
- Nodo remains experimental pre-mainnet software. V1 signing and
  advertisement are disabled, and mainnet stays blocked.

### Reliability review

The [review of completed roadmap items](docs/development/analise-confiabilidade.md)
found 16 issues, all fixed with regression tests:

- `init` and startup refuse a directory that holds chain data but has no
  manifest. Previously they could start a new history over the old one (R01).
- Repeating `init` checks the chain, network and protocol identity. Key
  creation and readiness checks no longer treat an unreadable manifest as a
  new or healthy installation (R07, R08, R09).
- The first `testnet-candidate` start uses the network's own peer limit and no
  longer fails after creating the directory (R05).
- Stake deposits to an address replaced by key rotation are rejected. They
  could leave a registry that did not reload (R04).
- Reload rejects a recovered round whose proposer differs from the one
  selected by the frozen validator set (R06).
- V1 rules bound unbonding and jail durations, skip stalled exits when filling
  an epoch's releases, require the opening electorate for every stored
  governance vote and report early votes consistently (R02, R03, R10, R15).
- Merkle proofs bound the leaf count, key files reject malformed timestamps
  and logs preserve valid UTF-8 (R13, R14, R16).
- The four-validator devnet script and test fail when no test runs or a node
  does not shut down cleanly (R11, R12).

### Signatures, certificates and keys

- Quorum certificates carry one BLS12-381 [aggregate signature](docs/crypto/cryptography.md#bls-aggregate-quorum-certificates)
  and a signer bitmap instead of individual votes. Validator keys must be
  registered with a proof of possession.
- Password-protected keys use [Argon2id](docs/crypto/cryptography.md#key-file-encryption-argon2id).
  Secrets are held in buffers that are wiped after use.
- Public keys and signatures have a single accepted encoding, and unsigned
  timestamps were removed from signatures.

### V1 node verification

- Added [`nodo verify-v1`](docs/protocol/v1-verification.md) for genesis-backed
  execution, proposal checks, certified finalization, import, sync and
  historical replay. It authenticates snapshot pages and captured messages.
- Added native transition, activation and cross-epoch checks against signed
  histories. The development daemon retains its binary profile. V1 signing
  and advertisement remain disabled.

### Proposal admission and equivocation evidence

- A PREVOTE certificate attached to a proposal is now always checked against
  the [network, height, parent, block, round and validator set](docs/protocol/consensus.md#proposals-and-locks),
  also by validators without a lock and before the local proposer signs.
  Switching a lock requires a certificate from a strictly later round.
- TCP delivers frames larger than the kernel receive buffer. Previously a
  block near the 1 MiB limit never reached a peer whose buffer was smaller.
- A node with a pending double-proposal proof restarts. Previously the
  restore replaced the recorded detection time, conflicted with the stored
  file and stopped the start.
- Added 18 [signed attachment vectors](docs/spec/vectors-v1.md#signed-prevote-attachments-and-detached-evidence)
  with their independent 1,459-byte proofs across a key rotation. Wire and
  storage formats are unchanged.

### V1 proposals, certificates and state pages

- Every V1 proposal carries the [exact parent certificate](docs/spec/adr-0008-canonical-binary.md#the-exact-parent-certificate).
  Validators authenticate it against the parent height's set before PREVOTE.
- A block keeps one ID when a later round proposes it again. Proposals sign
  their own round and proposer.
- Certificates, sets and state values now share a bound of 9,619 members,
  guaranteed by a genesis rule on supply and minimum stake. A snapshot is a
  sequence of proven pages.
- These changes alter the V1 bytes of kinds 7, 8, 13 and 15, double-proposal
  evidence and messages 14, 17 and 18. V1 is not active on any network. The
  development wire protocol and storage schema are unchanged.

### V1 resource capacity

- [ADR 0009](docs/spec/adr-0009-resource-fees.md#joint-capacity-invariant)
  reserves a full user transaction alongside epoch work, maximum evidence
  and penalties. V1 genesis and parameter changes with insufficient bytes
  or units are invalid. Candidate and finalized receipt limits preserve
  space for both certificates and singleton sync. The development node,
  wire protocol and storage schema remain unchanged.

### Protocol direction and V1 checks

- [ADR 0017](docs/spec/adr-0017-programmable-l1.md) requires a programmable
  V2 for commercial launch after full fixed-function V1 qualification.
  [Phases 9A–9D](docs/roadmap.md) cover selection, implementation,
  integration and independent testing. EVM support remains under evaluation.
- The V1 reference schedule rejects cancellation at the last old-rule
  height. The codec rejects inconsistent header versions, in-place changes
  to the rules and invalid genesis parents. Valid V1 encodings and the
  development network and storage versions are unchanged.

### Build inputs

- Native dependency archives now have a [reviewed lock](cmake/dependencies.lock.json).
  CMake builds BLST from the same extraction as its headers and uses
  static libcrypto. Configure in a fresh tree when upgrading. Windows
  requires x86-64 MinGW UCRT. See [offline builds](docs/getting-started/build.md#offline-configuration).
- CI uses immutable action revisions and verifies tool downloads. The
  dependency job runs clean builds without network access and compares
  binary digests. See the [trust boundary](docs/development/dependencies.md).

### Compatibility and documentation

- See [current status](docs/status.md#compatibility) for the software, wire
  and storage versions and their separate authorities. Older entries below
  describe the changes at the time they landed.
- Development protocol `nodo/0.12` introduced the binary profile and
  directory schema 3. `nodo/0.13` uses schema 4 and commits to a signed
  proposal header, valid round and PREVOTE certificate hash. Two fixed-size
  signed headers replace recursive proposal evidence. The current runtime
  rejects older directories and has no in-place upgrade. See
  [ADR 0016](docs/spec/adr-0016-runtime-binary-profile.md).
- `nodo/0.14` uses schema 5 with typed governance and staking records.
  `verify-history` can replay a pinned schema 4 chain without modifying it.
- The documentation checks run [CLI examples](docs/getting-started/verified-commands.md)
  against temporary directories, check compatibility and restart real
  observer and validator processes. A separate job checks local links.

### Security

- **Decoder fuzzing and V1 conformance vectors (roadmap 2.11).** Ten libFuzzer targets run in CI under ASan, LSan and UBSan
  with a fixed budget, and their seeds and regression inputs run in CTest on
  every platform. They cover transactions, blocks, votes, quorum certificates,
  network messages, encrypted frames, genesis documents, snapshots, archive
  objects and JSON-RPC. New vectors publish v1 hashing, identities, signing
  steps, all transaction, state, system-record and network payloads, and
  inputs that must be rejected; a standard-library Python implementation
  verifies them and is compared with the C++ codec. Problems found and fixed:
  - nested double-proposal evidence once caused excessive decoding time
    and stack exhaustion. Iterative validation mitigated that format before
    signed headers removed the recursive structure.
  - account and domain counts in fast-sync snapshots, and entry counts in
    state files, drove loops of up to 2^64-1 steps;
  - list counts in the staking, governance and burn domains of a snapshot
    reserved up to hundreds of gigabytes;
  - encrypted frames and chain-status gossip accepted uppercase hex, and
    ledger records, slashing evidence records, snapshot manifests and network
    message types accepted input that did not re-encode to the same bytes;
  - the v1 codec rejected valid NFC strings with combining marks, accepted
    some that were not NFC, and could encode a block body with a system record
    too large for its own decoder.
- **Ordered, count-committed Merkle trees in development protocol `nodo/0.9`
  (roadmap 2.4).** The core tree keeps leaf order, uses the RFC 6962 split
  without odd-node duplication, separates leaf, node and root hash domains,
  and hashes the leaf count into every nonempty root. Block-record proofs now
  carry and verify the tree size and leaf index against the header. The V1
  binary Merkle rules and vectors remain unchanged. The incompatible roots
  require `nodo/0.9` peers and data directories. Regression tests cover the
  CVE-2012-2459 ambiguity, order changes and malformed proofs.
- **Hashes are fixed 32-byte values in development protocol `nodo/0.8`
  (roadmap 2.2).** `crypto::Hash256` replaces 64-character hex strings for
  block IDs, parent links, state, receipt and record roots, transaction and
  ledger-record IDs, Merkle and sparse-Merkle nodes and proofs, validator-set
  roots, vote, QC, fork-choice and checkpoint block references, mempool keys,
  snapshot, sync and manifest commitments. `MerkleTree::hashNode` hashes
  `prefix || left[32] || right[32]` instead of two concatenated hex strings,
  and binary preimages (state domains, finalized-state commitments and the
  sync, snapshot and checkpoint codecs) embed raw hashes. The `"GENESIS"` and
  `"SNAPSHOT"` parent sentinels are replaced by a typed `core::BlockParent`:
  genesis commits the all-zero parent ID as in protocol v1, and the local
  fast-sync base can no longer be produced by any text decoder, so a peer can
  no longer send a block that claims the snapshot sentinel to skip
  validation. Nil votes carry an absent block ID, absent roots are
  `std::optional`, and placeholder roots such as `"genesis-state-root"` are
  gone. Hex appears only at text formats, files, peer messages, JSON-RPC, CLI
  and logs, and is parsed as exactly 64 lowercase digits. All of these
  digests go through the fail-closed `crypto::sha256`. Every block ID and
  state root changes, so `nodo/0.8` refuses `nodo/0.7` peers, genesis
  documents and data directories; there is no in-place migration. Textual
  identifiers of economic, governance, evidence and ADR 0014 archive records
  remain hex text and are tracked as roadmap 2.12.
- **V1 canonical binary codec and fixtures.** `V1CanonicalCodec` and the
  [current V1 vectors](docs/spec/vectors-v1.md) cover 15 top-level kinds,
  including the signed proposal header. The development runtime uses a
  distinct binary profile. Resource limits, cross-object checks and the
  live activation path remain open in roadmap 1.9, 1.17, 2.1 and 2.11.
- **Bounded V1 consensus model.** [ADR 0015](docs/spec/adr-0015-consensus-formal-model.md)
  documents the TLA+ specification and the C++ reference checks. The
  automated checks neither run TLC nor prove runtime safety or progress.
  Stable value identity, round changes and recovery remain open in
  roadmap 1.13, 1.15, 1.16 and Phase 4.

- **V1 liveness accountability is specified without downtime slashing.**
  [ADR 0013](docs/spec/adr-0013-liveness-accountability.md) commits
  parent-QC participation counters and bounds reversible inactivity
  suspension at epoch boundaries. A checked C++ reference and tests anchor
  the rule; development penalty codecs now reject manual penalties.
  Live v1 codec, consensus, sync and economic execution remain open gates.
- **V1 proposer selection has a checked weighted-priority design.**
  [ADR 0012](docs/spec/adr-0012-proposer-selection.md) replaces the
  development hash lottery with height-bound stake-weighted primaries,
  deterministic round fallback, authenticated priority state and checked
  epoch rebasing. A C++ reference and adversarial tests anchor the decision.
  Runtime wiring, state codecs and light-sync proofs remain Phase 2, 4 and 5
  activation gates.
- **V1 programmability is explicitly fixed-function.**
  [ADR 0011](docs/spec/adr-0011-fixed-function-v1.md) closes transaction,
  governance-action and state-domain registries, with no VM, arbitrary code
  execution or contract storage in V1. A checked payload-shape reference
  rejects unknown types, extra bytes and unlisted actions. The v1 typed
  decoder is implemented; live execution dispatch remains a Phase 3 gate.
- **V1 protocol upgrades have a height-gated design contract and checked
  reference.** [ADR 0010](docs/spec/adr-0010-protocol-upgrades.md) fixes
  governance authorization, sequential rule versions, four full epochs of
  notice, active/next header commitments, governed cancellation, historical
  replay and fail-closed behavior. Canonical object fixtures now carry rule
  hashes. The v1 codecs carry these commitments; the Phase 3.15 migration
  path and Phase 7.1 activation enforcement remain required before launch.
- **V1 resources and fees have one checked consensus schedule.**
  [ADR 0009](docs/spec/adr-0009-resource-fees.md) fixes transaction,
  evidence and system-work units, hard limits, a parent-derived header base
  fee and full fee burn. A C++ reference and overflow/boundary tests anchor
  the rule. Execution, validation, mempool and supply migration remain
  required before v1 activation.
- **The V1 canonical binary format is specified in [ADR 0008](docs/spec/adr-0008-canonical-binary.md).**
  The original 14 kinds gained a signed proposal header. The
  [full-byte fixtures](docs/spec/v1-object-vectors.json) cover the expanded
  registry and include handshake and peer-record signatures. The current
  development binary uses a different profile.
- **The v1 epoch and block cadence is specified and has a checked reference.**
  [ADR 0007](docs/spec/adr-0007-epoch-cadence.md) binds height-based epoch
  length and BFT block target to genesis, rejects impossible bounds, and
  defines exact per-epoch issuance without annualized block-count assumptions.
  The current development runtime still needs genesis wiring, time enforcement
  and economic migration before this rule is active.
- **The v1 BFT time rule is specified and has a checked reference calculator.**
  [ADR 0006](docs/spec/adr-0006-bft-time.md) defines historical-weight lower
  medians, parent-QC binding, overflow, clock skew and replay rules. The
  incompatible `nodo/0.7` development protocol rejects PRECOMMIT votes before
  their block time during signing and finalized-artifact matching. Exact
  header-time enforcement and economic migration remain later roadmap gates.
- **`nodo/0.6` separates the compact block header from the record body.**
  Block IDs commit to an ordered record Merkle root, count, receipt root and
  state root. Canonical decoding rejects tampered bodies and the old embedded
  record header format. Snapshot metadata and light-client record proofs use
  the same commitment. Persisted `nodo/0.5` blocks are incompatible; there is
  no in-place migration. [ADR 0005](docs/spec/adr-0005-compact-block-header.md)
  defines the full v1 header and remaining implementation gates.
- **Evidence and unbonding windows are enforced in development protocol
  `nodo/0.5`.** Evidence expires after 21 validator epochs. Unbonding requires
  28 epochs and at least 28 days plus a future-block margin; withdrawal keeps
  collateral for still-slashable historical votes, including rotated keys.
  The canonical staking codec is incompatible with `nodo/0.4` state.
  [ADR 0004](docs/spec/adr-0004-accountability-windows.md) records the rule
  and remaining production gates.
- **Validator sets are frozen for each epoch in development protocol
  `nodo/0.4`.** Finalized epoch boundaries project the next voting set with
  two-boundary activation delay and a 3333-basis-point changed-weight budget.
  Historical QC verification, replay, reload and artifact import use the
  selected set. Oversized changes are staged, and history stores snapshots
  only when the set changes. This is incompatible with `nodo/0.3` state;
  [ADR 0003](docs/spec/adr-0003-epoch-validator-sets.md) records the rule and
  remaining production prerequisites.
- **Quorum is strictly greater than two thirds of historical voting weight.**
  Profiles accept only the canonical 2/3 fraction; vote pools and certificates
  require `floor(2W/3)+1` weight, and certificate validation rejects a forged
  threshold. The incompatible development protocol is `nodo/0.3`; there is no
  in-place migration from `nodo/0.2`. [ADR 0002](docs/spec/adr-0002-fault-model-and-quorum.md)
  defines the Byzantine fault bound and partial-synchrony assumptions.
- **Validator voting power is linear in recorded active stake.** Splitting a
  stake across keys no longer increases aggregate voting weight. Registry
  transitions reject weight overflow. The change was introduced in the
  `nodo/0.2` development rules; older state has no in-place migration.
  [ADR 0001](docs/spec/adr-0001-validator-weight.md) records
  the design and remaining v1 stake-backing requirements.
- **testnet-candidate genesis no longer embeds derivable keys.** Its
  bootstrap validator keys, owner keys, and funded account were derived from
  fixed seeds in `GenesisRegistry.cpp`, so anyone could recompute every
  private key. The seeds are removed and `testnet-candidate` has no built-in
  genesis: `GenesisRegistry::get("testnet-candidate")` now reports that an
  operator genesis document is required.
- **Official-network keys come from the OS CSPRNG.** `nodo keys create` on
  `testnet-candidate` used `genesisConfigId#keyType#keyId` (or, for the
  default key ids, the localnet seeds) as the key seed. It now uses
  `KeyStore::createRandomKey`. `localnet` and `localnet-soak` keep
  deterministic keys for reproducible development.
- **JSON-RPC requests are parsed by nlohmann/json** (v3.12.0, pinned by
  SHA-256) instead of a hand-rolled substring search. The old parser took the
  first `"method"`, `"id"`, or parameter name found anywhere in the body, so a
  key nested inside `params` could choose which handler ran or which value a
  handler read. Requests are now rejected on malformed JSON, trailing data,
  invalid UTF-8, duplicate keys at any depth, nesting deeper than 32 levels,
  unknown top-level members, or mistyped `jsonrpc`/`method`/`params`/`id`.
- **The RPC HTTP server runs on Asio instead of raw sockets.** The old server
  spawned one thread per connection and kept every finished thread until
  `stop()`, so threads accumulated with each request; it had no connection
  cap; and its 2-second timeout applied per `recv`, so a client sending one
  byte every 1.9 s held a thread for hours. Connections are now asynchronous
  sessions on a fixed pool of 4 threads, capped at 128 (32 WebSocket
  subscribers), and a whole request must arrive within 10 s.
- On Windows the RPC listener no longer sets `SO_REUSEADDR`, which there
  allows another process to bind the same port.

### Fixed

- **Finality no longer needs a full mesh of validators.** Received votes and
  block proposals were never forwarded, so a validator finalized only if it
  had direct sessions to the proposer and to validators holding more than two
  thirds of the weight. In a partially connected network it could stall with
  every validator online. `ConsensusEventLoop` now relays each newly accepted
  vote and each newly adopted round candidate once, to every peer except the
  sender. The per-peer `VALIDATOR_VOTE` window scales with the validator set
  so honest relays are not penalized. See
  [consensus relay](docs/protocol/networking-and-sync.md#consensus-relay).
- The real-TCP end-to-end tests ran one validator short of the strict quorum:
  2 of 3 equal-weight validators hold exactly two thirds, which is not a
  quorum. They now use four validators, the smallest set that tolerates one
  absent validator.
- Six copies of a hand-written `jsonString` escaped only `"`, `\`, `\n`,
  `\r` and `\t`, so any other control byte or invalid UTF-8 in chain data
  produced invalid JSON in health, metrics, event, light-client and RPC
  responses. All of them now use `utils::jsonString` (nlohmann/json).
- Malformed, oversized, or chunked HTTP requests were closed without a
  response; they now get `400`, `413`, `431`, or `501`. Unread request bytes
  are drained before closing, so the client sees the status instead of a
  connection reset.
- WebSocket client frames split across reads, or several frames in one read,
  were mis-decoded; `WebSocketFrame` now reports the bytes it consumed. An
  unmasked client frame closes the stream, as RFC 6455 requires.
- `stop()` waited up to 3 s for each open WebSocket subscriber; it now
  returns as soon as the worker threads exit.
- `--rpc-listen` now accepts bracketed IPv6 literals (`[::1]:8545`) and host
  names; the server previously accepted only IPv4 literals.
- Asio warned on every Windows translation unit about `_WIN32_WINNT`; it is
  now defined as Windows 10.

### Added

- **Operator genesis document.** The initial `NODO_GENESIS_DOCUMENT_V1`
  format has been superseded. The [current V2 ceremony](docs/operations/networks-and-data-directory.md#testnet-candidate-genesis-ceremony)
  includes the genesis timestamp, memo, bootstrap BLS public keys, proofs
  of possession, owner addresses and optional account allocations.
  Network parameters always come from the code profile; the
  document's chain id and protocol version must match it. Decoding rejects
  unknown fields, non-canonical hex, bad address checksums, duplicates, and
  too few validators.
- **`nodo genesis create`** uses public ceremony inputs and refuses to
  overwrite an existing file. **`nodo genesis inspect`** prints its
  genesis id for operators to compare.
- **`nodo init --genesis-file PATH`** initializes a `testnet-candidate` data
  directory from the document. Later commands read the copy pinned in
  `{dataDir}/genesis.nodo`, whose id the manifest must match.
- `nodo keys create --network testnet-candidate` works before `init`, so
  operators can generate keys before the genesis exists, and prints each
  key's public key.

### Changed

- RPC responses use `HTTP/1.1` status lines (still `Connection: close`);
  `NodeRpcServer::Limits` makes the transport limits configurable, and port
  `0` binds an ephemeral port reported by `port()`.
- JSON-RPC responses echo the request `id` with its JSON type (`7` stays a
  number) and answer parse errors with `"id":null`; previously every id was
  returned as a string. `\uXXXX` escapes in parameters are now decoded, and
  error messages always serialize to valid JSON.
- `init` writes `genesis.nodo` as a genesis document for every network
  (previously a write-only debug serialization).
- The former built-in `testnet-candidate` genesis was revoked. Keep any
  such data separate and initialize a new directory from the ceremony genesis.

## v0.1.3 — 2026-07-10

### Added

- **Protocol domain canonical codecs**: `ProtocolExecutionStateParser` no longer
  reconstructs state via regex/string parsing. Replaced with one codec per
  protocol domain (supply, burns, staking, governance, validators, slashing,
  validator_weights), each with deterministic `encode`/`decode`/`calculateRoot`/
  `validateRoot` built on `CanonicalWriter`/`CanonicalReader`/`CanonicalHash`. A
  new cross-domain integrity check validates the shipped `validator_weights`
  root against the freshly-decoded `validators` payload.
- **Light client cryptographic verification**: `LightClientProtocolVerifier`
  gained `verifyFinalizedHeader`/`verifyFinalizedHeaderChain`, which verify the
  `QuorumCertificate` (per-vote BLS signatures, validator weight vs. threshold,
  `validator_set_root`) and the finalized record for a header or header range,
  reusing per-height validator-set history so a validator-set transition
  mid-range is checked against the correct set on each side. Wired into the
  RPC-serving `headerRangeJson`/`checkpointJson` paths; `checkpointJson`
  previously did not verify anything at all.
- **Typed `ProposalJustification`** (`NONE` / `UNLOCK_QUORUM_CERTIFICATE`)
  replaces the ad hoc raw quorum-certificate string the BFT lock/unlock safety
  rule used to carry, with `permitsUnlock()` as an independently testable
  enforcement point.
- **Validator key rotation transaction type** (`VALIDATOR_KEY_ROTATE`): payload
  schema, validator-registry rotation (preserves owner, stake, and status),
  staking-registry address rotation, and transaction-builder support.
- **Unified testnet-candidate key policy**: a password-encrypted local key
  (`TESTNET_SAFE`) is now sufficient and consistently enforced across every
  signing CLI command (`tx submit`, `governance propose/vote/execute`,
  `validator exit/unjail`, `stake lock` family, `node run`, `keys create`).

### Fixed

- **Real fast-sync data-loss bug**: nodes fast-syncing from a snapshot
  previously lost all governance state (proposals, votes) and most staking
  detail (positions, owner splits, lifecycle records), because the old
  regex-based parser stubbed the governance domain outright and coarsely
  re-derived staking from validator stake instead of parsing it. Closed by the
  canonical domain codecs above; covered by an extended `FastSyncImportTests`
  scenario that fails before the fix and passes after.
- **Testnet-candidate was unconditionally blocked regardless of key quality**:
  `ProtocolCryptoContext::testnet()` was permanently invalid by construction
  (a hardcoded rejection reason plus a `productionSafe()` check that could
  never pass), which blocked `tx submit`, `governance propose/vote/execute`,
  `validator exit/unjail`, and `stake lock` on testnet-candidate outright.
  `node run` was the sole command unaffected, only because it bypassed the
  same crypto-context gate entirely — an accidental inconsistency, not a
  deliberate exemption; it now goes through the same gate as every other
  command.
- **`keys create` blanket-blocked every official network**, not just mainnet,
  leaving its own already-implemented testnet-appropriate password-prompt path
  unreachable — there was previously no CLI path to create a testnet-candidate
  key at all.
- **`ProductionKeySafetyGate` accepted under-encrypted keys**: it special-cased
  only `PLAINTEXT`, so a `DEV_ENCRYPTED` key — below the `TESTNET_SAFE` bar the
  policy itself requires — silently passed on official networks. It now
  reuses `KeyEncryptionPolicy::isAcceptable()`.
- **Windows/MinGW CI build failure**: two CLI test files called POSIX-only
  `setenv`/`unsetenv` directly; replaced with a portable helper
  (`_putenv_s` on `_WIN32`, `setenv`/`unsetenv` elsewhere).

### Changed

- Modernized block state snapshot synchronization; removed the ad hoc scratch
  scripts (`parse_gen.py`, `parse_test.py`, `run_build.sh`) used during
  fast-sync development.

### Documentation

- Reorganized documentation structure: archived superseded files and
  standardized path/naming conventions (`docs/ROADMAP.md` →
  `docs/roadmap.md`, `docs/serialization/CANONICAL_SERIALIZATION.md` →
  `canonical-serialization.md`, consolidated transaction docs, removed the
  stale `docs/testnet-local.md`).
- Updated `docs/operations/networks-and-data-directory.md`,
  `docs/security/key-management.md`, and `docs/status.md` to describe the
  enforced (not aspirational) testnet-candidate key policy.

### Tests

- New/expanded coverage: `ProtocolDomainCodecTests`, extended
  `FastSyncImportTests`, `LightClientProtocolTests` (10 cases, including
  forged-signature and stale-registry-across-a-transition negatives), new
  `LightClientServiceTests`, fully rewritten `ConsensusLockUnlockTests`
  (a locked validator rejects an unjustified or invalid-QC vote, accepts a
  valid-QC unlock, and never finalizes two conflicting blocks at one height),
  `ValidatorKeyRotationTests`, extended `ProtocolCryptoContextTests` and
  `ProductionKeySafetyGateTests`, and a new `CommandLineNetworkKeyPolicyTests`.

## v0.1.2 — 2026-07-07

### Removed

- **Protocol uniformization pass — dead and parallel code paths deleted.** A
  full reference audit of the include graph (the GLOB-based build compiles
  every `src/*.cpp`, so unused modules never fail the build) found ~38 modules
  with no production references, each superseded by the live official path.
  Removed, with their dedicated tests:
  - node: `SlashingExecutor` (→ `CanonicalSlashingTransition`),
    `GovernanceTallyService` (→ `economics` governance tally/audit path),
    `TestnetReadiness` legacy monolith (→ `TestnetReadinessChecker`,
    `BlockAnnounceHandler`, `ChainSyncMessages`, `HealthCheckService`),
    `BlockSyncHandler` (→ `PersistentBlockStateSync`), `StateReplayAuditor`
    (→ `ChainAuditor`), `ValidatorPenaltyMessages`
    (→ `SlashingEvidenceMessages`), `ValidatorSecurityPosture`,
    `TreasuryReportDeriver`, `LocalNetworkStateInspector`,
    `ProtocolCompletenessGate`, `ProtocolSafetyGate`;
  - core: `CoinLotRegistryRebuilder`, `ValidatorProposalAdmission`,
    `BloomFilter`, `LightClientProof` (documented-incorrect sibling-position
    assumption; never wired);
  - storage (legacy pre-`RuntimeStateLoader` pipeline): `BlockchainLoader`,
    `BlockchainStorageReader`, `BlockStorageIndex`, `ChainManifest`,
    `BlockFileStore`, `StorageRecovery`, `StorageMigration`,
    `ValidatorPenaltyStore`;
  - serialization: `ChainManifestCodec`, `BlockStorageIndexCodec`,
    `ConsensusCanonicalCodec`;
  - consensus: `ChainReorgGuard` (→ `ForkChoice`), `ValidatorAccountability`;
  - crypto: `SignatureProviderRegistry` (→ `ProtocolCryptoContext`),
    `NodeIdentity` (identity proof lives in `PeerHandshakeManager`);
  - economics: `StakeSlashApplication`, `ValidatorPenaltyLedgerBuilder`
    (→ `consensus::ValidatorPenaltyApplication` via
    `CanonicalSlashingTransition`);
  - mempool: `FeeMarket` (→ `node::FeeEconomics` + admission policy);
  - staking: `StakingManager` (→ `node::StakingRegistry`);
  - p2p: `LightClientMessages` (→ `node/LightClientProtocol`),
    `BootstrapPeerList` (→ `node run --peer` + `registerBootstrapPeer`),
    `EncryptedPeerHandshake` (→ `PeerHandshakeManager` +
    `PeerSessionKeyAgreement`), `PeerAbuseEvidence` (→ peer-store quarantine
    in `TcpTestnetNodeRuntime`).

  Roadmap-planned but not-yet-wired modules were deliberately kept
  (`ParallelBlockSync`, `StateSnapshotStore`, `FinalizedArtifactSyncService`,
  `GovernanceLifecycleStore`, `DefenseModeGuard`/`DefenseModeTransitionApplier`,
  `core/ChainStateRebuilder` as test scaffolding).

### Fixed

- **Documentation drift**: `docs/ROADMAP.md` claimed `BootstrapPeerList` and
  `PeerAbuseEvidence` were "wired ✅" — they never were; the entries now
  describe the actual live mechanisms. README's QC persistence flow no longer
  lists the removed `BlockSyncHandler` entry point. Eight technical docs no
  longer reference deleted classes.

## v0.1.1 — 2026-07-06

### Fixed

- **Data race on `NodeRuntime` between the RPC thread and the daemon tick/consensus
  thread**: `NodeOrchestrator` now owns a `std::mutex` shared with `NodeRpcServer`
  (acquired for the whole `dispatch()` call, covering every request handler) and
  with `NodeDaemon`'s `processTransactionGossip`, `processLocalMempoolSubmissions`,
  `processFinalizedArtifacts`, and `maybeProposeBlock` (acquired around each,
  alongside `NodeOrchestrator::tick()`'s own internal lock). Without it, a
  concurrent block commit could be observed mid-mutation by an RPC request —
  reproduced as a corrupted block index during canonical protocol replay under
  sustained concurrent load.
- **Duplicate peer-maintenance registration** in the P2P peer-connection loop.
- **Transaction relay budget used the wrong time unit**, under- or over-counting
  the per-second relay allowance.
- **Periodic P2P peer maintenance was not being invoked**; re-enabled.

### Added

- **Governance-executed treasury spends**: a governance proposal can carry a
  `treasurySpend` payload that, once approved, is automatically queued for
  execution at block finalization and later moved only by an explicit,
  permissionless `GOVERNANCE_EXECUTE` transaction. The finalized artifact for the
  execution block embeds real treasury execution evidence, independently
  re-verifiable by `chain audit` and `governance audit` after a fresh reload.
- **`GovernanceGossipE2ETests`**: a real multi-node (3 validators, real TCP)
  end-to-end test proving a governance proposal submitted at one node becomes
  votable on the other two through gossip alone, that each validator's owner can
  vote through a different node's RPC, and that the resulting tally and executed
  decision are byte-identical across all three nodes.
- Deterministic validator owner key seeds for reproducible multi-node test setups.
- Deterministic validator weight calculation, integrated into the protocol state
  root.
- **`--json` flag** across CLI commands for structured, script-friendly output.
- End-to-end test coverage for the validator stake lifecycle and slashing
  mechanics.

### Changed

- Replaced hardcoded network string parameters with a proper `NetworkParameters`
  configuration object.
- Reorganized includes and reimplemented `ProtocolTransactionDomainExecutor` for
  clearer structure.
- Removed ad hoc debugging patch scripts in favor of targeted diagnostic output
  in transaction propagation tests.
- Increased the CTest timeout and filler-block retry budget for the real
  multi-node governance gossip test.

## v0.1.0 — 2026-07-05

First tagged snapshot of the Nodo protocol: chain state transition and
validation, BFT-style consensus with slashing for equivocation and double
voting, a full validator staking lifecycle, on-chain governance, an encrypted
P2P networking stack (authenticated peer sessions, EclipseGuard subnet limits,
peer reputation with time-bounded bans, exponential-backoff reconnection,
authenticated peer exchange), a mempool with fee-based eviction, and CLI/RPC
tooling. The entries below cover the hardening pass immediately before tagging.

### Core — State Transition

- **CoinLot validation wired into `StateTransitionPreview`**: when a
  `StateTransitionPreviewContext` is configured with `enableCoinLotPreview`, every
  TRANSFER transaction in a candidate block is validated by
  `CoinLotTransactionValidator::applyTransfer` against a working copy of the
  `CoinLotRegistry`. Transfers that exceed available lots, spend already-spent
  lots, or violate ownership rules are rejected with `INVALID_TRANSACTION` before
  the block reaches the vote stage. Double-spend within the same block is caught
  because the working registry is mutated in order.

- **CoinLot registry digest in `stateRoot`**: after all transactions are applied,
  the final working registry is serialized, hashed, and inserted into the state
  root computation under the `coin_lots` domain via
  `StateRootCalculator::calculateProtocolStateRoot`. Divergent registry state
  between proposer and validator produces a mismatched root and causes
  `BlockValidationMode::ProtocolCommitment` rejection.

- **`StateTransitionPreviewContext` API hardened**: removed dead
  `m_coinLotPreviewEnabled` / `m_supplyAuditPreviewEnabled` flags. Replaced with
  `std::optional<CoinLotRegistry> m_coinLotRegistry`. `coinLotPreviewEnabled()`
  returns `m_coinLotRegistry.has_value()`. Added `enableCoinLotPreview(registry)`
  and `coinLotRegistry()` (throws if preview not enabled).

### Consensus

- **`ConsensusEventLoop` authorization guard**: the proposal processing loop in
  `drainProposals` now skips any proposal when
  `validationContext.protocolAuthorizationEnabled()` is false (chain identifier
  not configured or crypto context invalid). Votes are never cast when signatures
  cannot be verified.

### Node — Block Sync

- **`importSnapshot` now returns `REJECTED`**: the previous implementation was a
  silent no-op (`(void)` casts on all parameters) that let callers believe a
  snapshot had been applied when nothing happened. It now returns
  `PersistentSyncApplyStatus::REJECTED` with a clear diagnostic: snapshot sync
  requires full runtime hydration and is not yet implemented.

- **`planFromRemoteStatus` no longer routes to `REQUEST_SNAPSHOT`**: the snapshot
  gap threshold branch (`heightGap >= SNAPSHOT_GAP_THRESHOLD → REQUEST_SNAPSHOT`)
  has been removed. All height gaps now use `REQUEST_BLOCKS` unconditionally,
  avoiding calls to the broken snapshot path and preventing checkpoint corruption.

### Tests

- **4 new `StateTransitionPreviewTests`**: empty registry rejects transfer,
  sufficient lots accept transfer, coin lots change combined state root, and
  double-spend within a block is rejected with `processedTransactionCount == 1`.
- **`BlockStateTransitionValidatorTests`**: renamed and updated test to clarify
  that rejection for an unauthorized context goes through stateRoot mismatch;
  authorization guard lives in the consensus path.
- **`PersistentBlockStateSyncPlannerTests`**: updated far-ahead case to assert
  `requestBlocks()` instead of `requestSnapshot()`; fixed `maxBlocks` assertion
  to use `ProtocolLimits::MAX_PERSISTENT_SYNC_BLOCK_BATCH`.

### Documentation

- Refreshed public README and documentation structure.
- Documented current pre-mainnet status, Proof-of-Protection principles, build/test commands, architecture, security posture, treasury evidence, and governance lifecycle audit.
- Updated `STATE_TRANSITION.md`, `PERSISTENT_BLOCK_STATE_SYNC.md`,
  `CONSENSUS_RULES.md`, `economics/COIN_LOT_REGISTRY.md`, and
  `economics/COIN_LOT_TRANSACTION_INTEGRATION.md` to reflect all of the above.

### Finalized slashing evidence sync audit

Finalized block sync no longer depends on a peer having seen the original slashing-evidence gossip. When a synchronized finalized block carries `SLASHING_EVIDENCE` records, the import path replays the block, verifies that each evidence id produced exactly one `ValidatorPenaltyDecision`, and audits that `ValidatorRegistry` and `StakingRegistry` mirror the finalized jail/tombstone/slash effects before publishing the new runtime state. Evidence that was still pending locally is removed from the pending evidence store once its penalty is finalized by block sync.

### Mandatory P2P hardening boundary

The live TCP testnet path now treats P2P security controls as mandatory protocol admission gates, not optional helpers. Non-handshake traffic must arrive through an authenticated encrypted peer session, every envelope is validated against network id, chain id, protocol version, TTL, clock skew, duplicate message id and payload hash, rate limits are enforced per peer and per message type, repeated abuse quarantines and disconnects the peer, and peer admission is checked by `EclipseGuard` before registration. Local loopback tests may still instantiate `GossipMesh` without the hardened config, but `TcpTestnetNodeRuntime` always enables the hardened path.

### Discovery and reconnection policy

Bootstrap peers, UDP discovery results and disconnected authenticated peers now enter one deterministic reconnection policy before any TCP attempt is made. The daemon no longer connects discovered/static peers through an immediate shortcut: candidates are tracked, seeded into discovery, retried with exponential backoff, capped per tick, and suppressed when peer quarantine state is active. This keeps peer discovery useful without allowing tight reconnect loops or bypassing the hardened P2P admission gate.

### Authenticated peer exchange

Peer exchange is now a canonical authenticated P2P message. Nodes broadcast capped `PEER_EXCHANGE` payloads only through authenticated encrypted sessions, parse them through the strict peer-exchange codec, screen each candidate with `EclipseGuard`, persist accepted reconnect candidates separately from trusted peer metadata, and route every learned peer through `PeerReconnectionPolicy` instead of opening direct sockets.

### Connection slot policy

The TCP testnet transport now treats connection capacity as a protocol admission policy. Pending handshakes remain capped by total/IP/subnet limits and token buckets, while authenticated connections are capped by total, inbound, outbound, per-IP and per-/24 subnet slots. When a total or directional slot is full, the oldest replaceable connection is evicted deterministically; when an IP or subnet is saturated, new peers are rejected instead of weakening diversity. This keeps discovery and peer exchange useful without allowing one address block to occupy the node.

### P2P reputation and temporary bans

Peer abuse handling is now persistent and time-bounded. Repeated invalid or rate-limited traffic lowers the peer score, creates audit evidence, applies a temporary ban with `bannedUntil` and canonical reason, disconnects the peer, suppresses reconnect attempts while the ban is active, and lifts the ban deterministically after expiry. Peer penalty state is stored in `peers.conf` together with score, quarantine flag and invalid-message count.

### Light client and event stream

Nodo now exposes light-client primitives through JSON-RPC (`light_getCheckpoint`,
`light_getHeaders`, `light_getAccountProof`, `light_getTransactionProof`) and a
WebSocket-compatible event stream at `GET /events`. This is intended for wallets,
explorers and monitoring tools that need finalized headers, account proofs,
transaction proofs and live finalization/submission notifications without running
a full archival node.

### Production key-management foundation

Nodo now includes a `VALIDATOR_KEY_ROTATE` protocol transaction and an external-signer-ready validator signing boundary. This is a pre-mainnet foundation for key rotation and future HSM-backed signing.
