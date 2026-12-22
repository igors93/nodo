# Testing

Start in the repository root with the [build prerequisites](build.md).
The commands below assume a single-configuration build in `build/cmake`.
Use `python` for Python 3.10 or newer, or substitute `python3` where appropriate.

## Run all C++ tests

After a complete build, run the enabled CTest suite directly.

```bash
ctest --test-dir build/cmake --output-on-failure --no-tests=error
```

To configure, build and run CTest in one step, use
`./scripts/cmake_test_all.sh` on Unix or `.\scripts\cmake_test_all.bat`
on Windows in the [MinGW environment](build.md#windows-build). Both
wrappers select Debug. The Bash wrapper defaults to one build job and
one test at a time. Set `NODO_BUILD_JOBS` and `CTEST_PARALLEL_LEVEL` to
change those settings. The batch wrapper uses a parallel build.

CTest gives each case its own working and temporary directory under
`<build-dir>/test-work`. Configure `-DNODO_TEST_WORK_DIRECTORY=/absolute/path`
to select another root. Protocol vectors and the formal model are read
from the configured checkout even when the caller runs elsewhere.

The [clean native CI jobs](build.md#reproduce-a-clean-ci-build) run the
enabled suite with `umask 022` and `077` on Unix, reusing compiled objects
with fresh directories for each pass. Windows runs one pass. Each pass
compares CTest's inventory against the JUnit results to catch omissions.
The [key migration tests](../../tests/crypto/KeyEncryptionServiceTests.cpp)
use private fixtures and check on POSIX that group or other access blocks
loading and migration, and that a successful migration preserves mode `0600`.

The [cross-platform TCP handshake test](../../tests/node/CrossPlatformRealTcpHandshakeTests.cpp)
forces simultaneous connections in both polling orders. It verifies
bidirectional encrypted delivery and checks that both nodes stop counting
the session after the socket closes. It also tests discovery, transaction
propagation and finality with two concurrent daemons. The [proposal evidence test](../../tests/node/RealTcpProposalTests.cpp)
sends two 1 MiB proposals between two nodes and follows the resulting
proof through a restart, a key rotation, inclusion, replay and block sync to
a single penalty. CMake disables eight process-based TCP tests on
Windows. Linux and macOS run these serially, including the
[four-validator devnet](../operations/local-testnet.md). Inspect the
disabled and failed test lists when comparing platforms.

## Filtered test runs

CTest matches **case-sensitive test names**. Run `ctest --test-dir build/cmake -N`
to list them without executing. The following commands fail on empty
selections. `Governance` matches names in multiple modules.

```bash
ctest --test-dir build/cmake -R '^consensus_' --output-on-failure --no-tests=error
ctest --test-dir build/cmake -R '^storage_' --output-on-failure --no-tests=error
ctest --test-dir build/cmake -R 'Governance' --output-on-failure --no-tests=error
```

`./scripts/test.sh consensus` and `.\scripts\test.bat consensus` rebuild
before selecting the module. Both scripts also accept `-R` and a regular
expression. For an individual test executable configure with
`-DNODO_TESTS_GROUPED=OFF`. The [testing strategy](../development/testing-strategy.md)
explains the default runners and CI subsets.

## Voting stake and supply

Run the funded genesis, staking, snapshot, governance and penalty checks
against a configured test build.

```sh
ctest --test-dir build --output-on-failure --no-tests=error -R '(GenesisConfig|GenesisDocumentCodec|StakingRegistryLots|StakeBacking|GovernanceStakeBacking|StakeLifecycleEndToEnd|CanonicalSlashingPipeline|AuthenticatedHeight|NodeRpcServerHttp|V1ExecutionTransition)Tests$'
```

The [backing tests](../../tests/node/StakeBackingTests.cpp) move one unit
between two keys of the same owner while holding total stake constant.
They also rebuild commitments after tampering. The [checkpoint tests](../../tests/node/history/AuthenticatedHeightTests.cpp)
exercise a nonzero base, a delayed delegation and an epoch boundary.

## Migration recovery checks

Use the build directory containing the grouped tests.

```bash
ctest --test-dir build -V -R 'node_(HistoricalProjection|history_StorageMigration|V1Activation)Tests|serialization_V1SizeLimitTests'
```

The [migration probe](../../tests/node/history/StorageMigrationTests.cpp)
records the platform's actual file operations, starts a fresh writer for each
event and kills it immediately after that event. It interrupts recovery too.
Checks cover both generations, the old or new manifest, byte-identical
images after restart, no writes on retry and refusal of missing or altered
data even when a local receipt and manifest are rehashed together.
The [V1 activation test](../../tests/node/V1ActivationTests.cpp) verifies a
governance-approved schedule, an unsupported one, an interruption, independent
read-only inspection and recovery. These are process interruption tests.
For power-loss testing of the underlying barriers see the next section.

## Storage durability checks

Run the same compiled tests on Windows, Linux and macOS. Select the
build directory used by that platform and keep the verbose test output.

```bash
ctest --test-dir build/cmake --no-tests=error --output-on-failure -V -R '^(storage_(AtomicFileSecurity|PersistentChainStore)|node_(FinalizationCrash|StoragePowerLoss|V1Activation|history_Pruning))Tests$'
```

[FinalizationCrashTests](../../tests/node/FinalizationCrashTests.cpp)
records the operations of a successful commit and terminates a child at
each observed boundary. Every child must reach the requested operation
and filename. The counts for single blocks and batches can differ across
platforms. Both authenticated reload and full replay must identify the
same manifest, block, state root, QC, indices, vote slots and pending
transactions. On Windows the test also exercises a released and a held
manifest reader, a read-only manifest and a journal held after publication.

[StoragePowerLossTests](../../tests/node/StoragePowerLossTests.cpp) reconstructs
disk images from observed persistence barriers. Five recoverable cases include
a torn QC append and lost metadata changes. Four more cases lose acknowledged
bytes. Both reload paths must refuse startup and preserve the pending journal.

Each [native CI job](../../.github/workflows/ci.yml) sets `NODO_RECOVERY_REPORT`
to a fresh JSON path for CTest. After the full suite passes, the runner records
the Git revision, build configuration and permission mask. The
[comparison job](../../scripts/check_storage_recovery.py) requires 14 reports
for the same revision. Linux GCC, Linux Clang and macOS each run Debug and
Release under masks `022` and `077`. Windows runs both configurations. For
each batch size and publication outcome the job compares height, block hash,
state root and digests of the manifest, QCs, logical indexes, consensus state
and mempool. Interruption counts may differ across operating systems.

## External power interruption checks

Process termination preserves operating system caches. The simulated images
exercise the recovery rules. Qualifying physical storage requires a disposable
installation and an independent controller that records the interruption.
Record the revision, executable digest, OS, filesystem, device, controller,
firmware and cache settings with the controller log and recovered JSON.

Use the grouped test binary `build/cmake/nodo_tests_node node_FinalizationCrashTests`
(add `.exe` on Windows). Leave `NODO_RECOVERY_REPORT` unset. Set these variables
only for that test process.

| Variable | Value |
| --- | --- |
| `NODO_POWER_PROBE_DIR` | New absolute path under an existing disposable lab directory, unique per trial |
| `NODO_POWER_PROBE_COUNT` | `1` for a single block or `2` for a batch |
| `NODO_POWER_PROBE_PHASE` | `journal`, `tables`, `rename`, `published` or `retired` |
| `NODO_POWER_PROBE_ACTION` | `rehearse`, `arm` or `verify` |

1. Rehearse every count and phase with `rehearse`. The process prints
   `NODO_STORAGE_BARRIER` and the phase, then exits with code 86. Rerun the
   same binary with `verify`, keeping the directory, count and phase unchanged.
2. For an external trial use a fresh directory and `arm`. The process waits at
   the reported barrier for up to 60 seconds. It never controls machine power.
   A timeout (exit 87), a missing external event or a rehearsal cannot qualify
   the device.
3. After restart preserve the disk image and run `verify` once on the original
   fixture. Recovery changes the directory. Compare the output with the external
   log. The test checks both reload modes against a fresh reference.
   `journal` and `tables` must restore the old version. `published` and
   `retired` must restore the new one. At `rename`, Windows requires the new
   version and POSIX allows either version until the parent sync completes.
   A mixed version always fails. Keep failed images for
   [investigation](../architecture/storage-and-reload.md#finalized-block-persistence).

## Indexed history checks

Run the following in a build with assertions enabled.

```bash
ctest --test-dir build/cmake --no-tests=error --output-on-failure -V -R '^(storage_PersistentChainStore|core_BlockchainBackingStore|node_(IndexedRpc|BoundedHistoryStorage|FinalizationCrash))Tests$'
```

[Storage tests](../../tests/storage/PersistentChainStoreTests.cpp) count index
probes and block reads with empty caches at 8, 128, 1,024 and 2,600 bodies.
They also exercise sparse heights, resizes and interrupted replacement.
[RPC tests](../../tests/node/IndexedRpcTests.cpp) use TCP, HTTP and JSON-RPC
through production, checkpoint installation, import, sync and restart.
They pause a lookup to check that the runtime mutex remains available.
The pass criteria use actual reads and probe counts so timing variations
cannot hide a history scan. Crash tests check both lookup tables and the
pending transaction set at each publication boundary.

## Storage mode checks

```bash
ctest --test-dir build/cmake --no-tests=error --output-on-failure -V -R '^(app_CommandLineHistory|storage_PersistentChainStore|node_(NodePruningService|IndexedRpc|history_(AuthenticatedHeight|Checkpoint|Pruning|RetainedHistory)))Tests$'
```

[Batch recovery](../../tests/node/history/RetainedHistoryTests.cpp) publishes
27 localnet blocks under `NORMAL` and interrupts the removal of snapshot 8
while both journals are present. A successful restart keeps checkpoints
8, 16 and 24, snapshots 16 and 24 and all finalized bodies and certificates.
The 16-block window begins at height 12 and advances to 13 on the next
commit. The previous reader must still see height 12. A missing body
outside the window must fail full replay. Removing both derived indexes
must preserve the policy upon reconstruction. The test widens the window,
returns to `ARCHIVE` and reconstructs the removed snapshot from verified
history. Substituting a different aggregate signature leaves the
checkpoint ID unchanged but must fail the independent certificate check.

[Pruning tests](../../tests/node/history/PruningTests.cpp) terminate a
child process at deletion, manifest replacement and journal retirement.
Recovery must preserve the pinned snapshot, avoid duplicate removals and
reject altered or stale plans. Windows also exercises write-through
retirement. [RPC tests](../../tests/node/IndexedRpcTests.cpp) distinguish
a known excluded record from an unknown ID without reading either body.
See the [operator guide](../development/sync-pruning-snapshots.md#change-or-inspect-the-policy)
for the equivalent local commands.

## Certified block alarm checks

```sh
ctest --test-dir build/cmake --no-tests=error --output-on-failure -R '^(app_CommandLineAlarm|consensus_ConsensusEventLoopCandidate|node_(CertifiedAlarmRecovery|CertifiedSyncAlarm|BlockCapacityPaths|FinalizationCrash|RpcConcurrency|FinalizedArtifactGossipAdmission|MeteredAdmission|history_AuthenticatedHeight))Tests$'
```

The [recovery test](../../tests/node/CertifiedAlarmRecoveryTests.cpp)
terminates child processes during preparation, rejection, diagnostic
replacement, journal and manifest publication, post-commit verification
and archival. Both restart modes must refuse unresolved evidence. The
test checks the exact QC, state, indexes, mempool and replay after an
approved retry. It injects failures at eleven execution stages and checks
that an invalid QC is rejected even with matching evidence checksums.
A storage error during barrier retirement must leave the old tip intact
and identify the failed operation.

The [sync tests](../../tests/node/CertifiedSyncAlarmTests.cpp) distinguish
bad peer metadata and signatures from certified execution failures.
They also discard a private two-block batch and reconstruct its unpublished
prefix from the evidence. This exercises the staging API directly. Each
network response remains limited to one block.
The [consensus tests](../../tests/consensus/ConsensusEventLoopCandidateTests.cpp)
vary the arrival order of proposals, individual votes and a complete QC.
The [CLI tests](../../tests/app/CommandLineAlarmTests.cpp) exercise
[operator reconciliation](../operations/certified-block-alarms.md),
including refusal of a different approval ID. These tests simulate
process exits and reported I/O errors. Power-loss behavior also depends
on the filesystem and storage device.

## RPC concurrency checks

```bash
ctest --test-dir build/cmake --no-tests=error --output-on-failure -V -R '^node_(RpcConcurrency|DaemonRpcProgress|IndexedRpc|NodeRpcServerHttp|SnapshotHeightConsumer)Tests$'
```

[Concurrent readers](../../tests/node/RpcConcurrencyTests.cpp) use eight
clients against ten certified commits. The test compares account data,
Merkle paths and light proofs with the complete versions on either side
of publication. It pauses a reader and an index probe, interrupts a manifest
write, forces a failed durability barrier and checks authenticated restart.
Simultaneous submissions must leave workers available for reads.

[Daemon progress](../../tests/node/DaemonRpcProgressTests.cpp) submits four
signed transfers over HTTP. Six readers must make progress while consensus
owns the writer mutex. At the write and replacement boundaries for each
manifest, the previous account, mempool and tip must still agree. A restart
must reproduce the final hash and state root. Counts and bounded waits
establish progress in this workload. Absolute throughput depends on the host.

## Block capacity checks

Run these checks after the regular CMake build. The two Python checks
use the pinned V1 vector environment and the native probe.

```bash
ctest --test-dir build/cmake --no-tests=error --output-on-failure -R 'Capacity|V1ResourceFee|PersistentSyncProtocolValidation|FinalizedArtifactGossipAdmission|MeteredAdmission|MempoolTests|TreasuryGovernanceExecutionE2ETests'
cmake --build build/cmake --target nodo_v1_probe nodo_tests_consensus
ctest --test-dir build/cmake -V -R V1ExecutionTransitionTests
python scripts/test_v1_maximum_settlement.py
python scripts/check_v1_capacity.py --probe build/cmake/nodo_v1_probe
```

The [development fixtures](../../tests/node/BlockCapacityPathsTests.cpp)
count actual signing calls and compare the accepted and rejected blocks
through finalization, replay, import and restart. The [user work test](../../tests/node/BlockUserCapacityTests.cpp)
targets 3,749,999, 3,750,000 and 3,750,001 units. The [epoch test](../../tests/node/EpochCapacityTests.cpp)
checks the settlement with and without user traffic. The [transport test](../../tests/node/BlockTransportCapacityTests.cpp)
varies the signed finality record byte by byte and round-trips the wire data.

[Signed V1 fixtures](../../tests/node/V1CapacityPipelineTests.cpp) exercise
the same proposals across production and validation, including local history
and peer artifacts. See the [capacity rules](../protocol/block-capacity.md)
for the two profiles and the expected maximum settlement result.

### Resource metering measurements

Use a Release build for timing. The [native probe](../../fuzz/V1Probe.cpp)
authenticates the parent and final certificates, restores the parent
from 29,263 leaves and checks a re-signed invalid proposal. Its timers
cover only native execution, after input generation, decoding, proof
authentication and initial restore. The two Python implementations agree
on the input and expected outcome. Native construction and replay must
agree on all resulting leaves, and both must match the reference ordered
records, receipts, state root and units. Times are diagnostic only.

One Windows x64 run on a Ryzen 7 5700X with GCC 16.2.0, without concurrent
tests, gave the following results. The probe's sampled peak working set
was about 131 MiB, including both executions and the input fixture.

| Fixture | Build | Replay | Units |
| --- | ---: | ---: | ---: |
| 9,619 validators, 32 proofs, 128 transaction inputs, 166 receipts | 522.205 ms | 514.234 ms | 1,613,615 |
| 4,096 spent lots before 500 live treasury inputs | 2.689 ms | checked | 8,015 |
| 4,096 spent lots before 700 live treasury inputs | 4.054 ms | checked | 13,108 |
| 128 stalled exits, 130 eligible requests | 4.582 ms | checked | 187,594 |
| Same exits and requests plus 4,096 deferred requests | 5.696 ms | checked | 187,594 |

The [transition tests](../../tests/consensus/V1ExecutionTransitionTests.cpp)
also assert that rejected operations preserve the parent. The
[governance test](../../tests/node/TreasuryGovernanceExecutionE2ETests.cpp)
increases the fixed component from 0 to 20,000 and reduces it to 100,
comparing replay and restart at each of six finalized heights. The
[admission checks](../../tests/node/MeteredAdmissionTests.cpp) exercise
the exact fee threshold, pending nonce dependencies and recovery.
These measurements cover the specified fixtures. They do not establish
a production latency bound for all live treasury fragmentation or state
sizes.

## Monetary arithmetic checks

```bash
ctest --test-dir build/cmake --no-tests=error --output-on-failure -R 'Amount|Monetary|Supply|Treasury|Reward|Stake|Penalty|CoinLot|GenesisConfig|CommandLineInterface'
```

The [amount tests](../../tests/utils/AmountTests.cpp) compare 10,000
deterministic cases with a wider sum and reconcile changes in both
directions. The [ledger tests](../../tests/core/MonetaryBoundsTests.cpp)
check that an invalid mint, split or transfer leaves the previous state
intact. The [node tests](../../tests/node/MonetaryBoundaryTests.cpp)
cover full fee burns, historical fee splits, issuance, stake history and report reload.
The [compatibility test](../../tests/node/AmountCompatibilityTests.cpp)
spends the maximum balance in a signed transfer including its fee. It
checks the sum of all balances plus the burn, then compares production,
replay and an audited restart. It also alters individual fields in old
binary encodings, snapshots and finalized artifacts.

## Documentation checks

Run the documentation checks separately from CTest. The link check needs only the
checkout. The command check needs the configured cache and current CLI
from a regular [build](build.md), available network sockets and a
writable temporary directory.

```bash
python scripts/test_documentation.py
python scripts/check_markdown_links.py
python scripts/check_documented_commands.py
```

- [Checker tests](../../scripts/test_documentation.py) exercise broken links,
  missing anchors, stale versions and command parsing.
- [The link checker](../../scripts/check_markdown_links.py) resolves local
  paths and Markdown heading fragments in root guides, `docs/` and the
  Python diagnostics guide. External URLs are outside its scope.
- [The command runner](../../scripts/check_documented_commands.py)
  extracts marked examples from the [walkthrough](verified-commands.md)
  and [network guide](../operations/networks-and-data-directory.md).
  It reads `NODO_CLI_OUTPUT_DIRECTORY` from the selected CMake cache and
  invokes that build's `nodo` or `nodo.exe`. For the external Debug example
  run `python scripts/check_documented_commands.py --build-dir ../nodo-debug/build`.
- It compares the [published versions](../status.md#compatibility) to their
  sources and checks the CLI and generated files. It exercises fresh and
  populated directories, reload, audit, storage operations and candidate
  genesis creation. It copies the [schema 3 files](../../tests/fixtures/storage/schema-3)
  generated by revision `b785d4b` using `init --network localnet --timestamp 1900000000`
  and verified with that revision's `node reload`. No keys or blocks were
  created there. The [schema 4 fixture](../../tests/fixtures/storage/schema-4)
  contains one transfer and its finalized block, produced using the local
  walkthrough at revision `2a6b452`. That CLI verified `chain audit` on
  the copied files without the key directory. The current CLI verifies
  this history with pinned genesis and tip hashes, checks both the original
  and projected roots, and refuses a wrong tip or an inconsistent minimum
  schema version. On a separate copy it installs the archive and typed
  projection, verifies both, retries without writes and checks that all
  original bytes and replay results survive. The checks also install
  historical schema markers (1, 2, 3 and 4)
  on copies of a current one-block chain. Other cases cover missing,
  malformed and future markers, obsolete key, artifact, genesis and wire
  formats, and the [different checks on restart](../architecture/storage-and-reload.md#what-restart-checks).
- The runner starts and restarts a local observer and a validator and
  checks the restored tip and live RPC, including the
  [documented JSON request and method list](../development/json-rpc-public-api.md).
  POSIX runs check clean SIGTERM shutdown. Windows terminates the child
  and checks reload. Multi-party finality is tested separately.

## Dependency checks

From a checkout with a [prepared cache](build.md#offline-configuration), run

```bash
python scripts/check_dependency_pins.py
python scripts/test_dependencies.py --cache build/archives --build
```

The [dependency tests](../../scripts/test_dependencies.py) use disposable
CMake trees. They require rejection of missing or modified archives,
a different toolchain fingerprint, unverified overrides, incompatible
libraries and post-configuration changes to headers, static libraries
and provenance. Without `--build` the tests stop after these checks.
With it, two clean builds use the same system tools, sign and replay
a local block and compare SHA-256 digests of the CLI, BLST and libcrypto.
The Linux CI job cuts network access before the tests run.

## Diagnostic scenarios

[Python diagnostics](../../diagnostics/python/README.md) run separately
from CTest. CI includes the diagnostic unit tests and CLI scenarios in
[module coverage](../development/python-dependencies.md#module-coverage).
Use Python 3.10 or later and a built CLI for local scenarios. Set
`NODO_BIN` to the absolute executable path for an external build.
Review individual failures and skipped cases in the generated reports.

```bash
PYTHONPATH=diagnostics/python/src python diagnostics/python/run_scenarios.py
```

## Fuzzing

A regular build registers a seed generator and fourteen replay tests. CTest
replays generated seeds and inputs in [fuzz/regressions](../../fuzz/regressions)
without libFuzzer.

```bash
ctest --test-dir build/cmake -R '^fuzz_' --output-on-failure --no-tests=error
python scripts/check_fuzz_coverage.py --build-dir build/cmake
```

| Target | Examples of inputs |
| --- | --- |
| `transaction` | Transactions, signatures, mempool gossip and typed payloads |
| `block` | Headers, bodies, receipts, proposals and finalized artifacts |
| `vote` | Votes, double votes, proposer equivocation and slashing gossip |
| `quorum_certificate` | V1 and BLS certificates, finalized block records |
| `network_message` | Frames, network envelopes, peer records, handshake and sync messages |
| `encrypted_frame` | Encrypted peer frames, including tampering and replay |
| `genesis` | Genesis documents and key-value files |
| `snapshot` | Snapshots, state leaves, checkpoints and manifests |
| `history` | Archive segments, challenges, proofs and providers |
| `json_rpc` | JSON-RPC requests, HTTP and WebSocket frames |
| `local` | CLI, RPC submission, key envelopes, storage, recovery, snapshots and peer files |
| `journal` | Finalization and pruning journals, persisted signing watermarks |
| `record` | Embedded ledger, governance, validator, handshake and sync records |
| `v1_node` | Authenticated proposal, vote, finalization, import, reload, snapshot and peer admission |

[Shared checks](../../fuzz/FuzzSupport.hpp) treat allocation failure as a
finding and require byte-for-byte round trips for decoders using
`canonical`. [V1Checks.hpp](../../fuzz/V1Checks.hpp) adds protocol
invariants for selected inputs. The [decoder inventory](../development/decoder-coverage.md)
lists each route, outcome, seed, regression, byte budget and CI job. See
[decoder boundaries](../development/decoder-boundaries.md) for indirect calls.
After adding a format, run the replay tests, inspect `fuzz-replay/*.json`,
then update the table with `python scripts/check_fuzz_coverage.py --build-dir build/cmake --write`.
Review the diff before committing. CI checks the committed table and
binds the actual input hashes and outcomes to the checked-out revision.

For active fuzzing on Linux use Clang with libFuzzer, ASan and UBSan,
the normal native dependencies, Bash and GNU `timeout`. The following
run gives each target 60 seconds, with up to four running at once.

```bash
FLAGS="-O1 -g -fno-omit-frame-pointer -D_GLIBCXX_ASSERTIONS -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"
cmake -S . -B build/cmake-fuzz -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DNODO_BUILD_FUZZERS=ON -DNODO_WARNINGS_AS_ERRORS=ON \
  -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS"
cmake --build build/cmake-fuzz --target nodo_fuzzers --parallel 2
bash scripts/run_fuzzers.sh build/cmake-fuzz 60 4
python scripts/check_fuzz_coverage.py --build-dir build/cmake-fuzz --mode fuzz
```

[run_fuzzers.sh](../../scripts/run_fuzzers.sh) uses the per-target byte budgets
exported by CMake in `fuzz-targets.tsv`, 10 seconds per input, a 2,048 MiB process RSS limit and 256 MiB
per allocation. It keeps `fuzz-corpus` but clears `fuzz-artifacts` in the
selected build tree on startup. Save findings before rerunning. After a
fix, add the input under `fuzz/regressions/<target>/` with a descriptive
name. Preserve its decoder selector byte.

## V1 conformance vectors

The independent Python verifier uses the standard library. The probe
comparison also needs the C++ executable from a full build. Append
`.exe` to the probe path on Windows.

```bash
python scripts/verify_v1_vectors.py
python scripts/verify_v1_proposal_vectors.py
python scripts/verify_v1_vectors.py --probe build/cmake/nodo_v1_probe
```

The second command decides every published proposal from its finalized
context and compares the size limits in ADR 0008 with the ones it enforces.
The last command compares accept and reject decisions on deterministic
mutations of the [published V1 vectors](../spec/vectors-v1.md). To check
reproducibility of the V1 and development runtime fixtures, install the
[locked Python tools](../development/python-dependencies.md) for the generators and run

```bash
python scripts/generate_v1_object_vectors.py --check
python scripts/generate_v1_conformance_vectors.py --check
python scripts/generate_v1_proposal_vectors.py --check
python scripts/generate_v1_transition_vectors.py --check
python scripts/generate_v1_node_vectors.py --check
python scripts/test_v1_transition_inputs.py
python scripts/test_v1_transition_invariants.py
python scripts/generate_runtime_profile_vectors.py --check
```

The [transition vectors](../spec/vectors-v1.md#state-transition-vectors)
compare two independent execution references on the same signed inputs.
The additional tests check evidence, ledger invariants and a sequence of
7,201 heights from genesis through governance execution.

The [node replay checks](../protocol/v1-verification.md#reproduction)
also exercise the compiled CLI, durable reload, historical signatures,
authenticated packet processing, cross-epoch synchronization and refusal
of unsupported rules. They run in the Linux Release job. CTest includes
native genesis, transition, session and upgrade activation tests.

## Payment request vectors

The [payment request vectors](../spec/payment-request-vectors.md) use
the same arrangement. Append `.exe` on Windows.

```bash
python -B scripts/verify_payment_request_vectors.py
python -B scripts/verify_payment_request_vectors.py --probe build/cmake/nodo_payment_probe
python scripts/generate_payment_request_vectors.py --check
```

## Funding evidence vectors

The [funding evidence vectors](../spec/funding-evidence-vectors.md) use
the same arrangement. Append `.exe` on Windows.

```bash
python -B scripts/verify_funding_evidence_vectors.py
python -B scripts/verify_funding_evidence_vectors.py --probe build/cmake/nodo_funding_probe
python scripts/generate_funding_evidence_vectors.py --check
python scripts/generate_funding_persistence_vectors.py --check
```

`funding_FundingStoreTests` replays the [persistence fixture](../spec/funding-persistence-vectors.md)
through the [isolated store](../spec/funding-persistence.md), including
injected interruptions and forged books. It takes about 20 seconds on
Windows.

## Protection evidence vectors

The [successor evidence vectors](../spec/protection-evidence-vectors.md)
have an independent standard-library checker. The probe comparison needs
the C++ executable from a full build. Append `.exe` on Windows. The
reproducibility check needs the [locked vector tools](../development/python-dependencies.md).

```bash
python -B scripts/verify_protection_evidence_vectors.py -v
python -B scripts/verify_protection_evidence_vectors.py --probe build/cmake/nodo_protection_probe
python scripts/generate_protection_evidence_vectors.py --check
```

CTest runs `protection_ProtectionEvidenceVectorTests`,
`protection_ProtectionEvidencePersistenceTests` and
`fuzz_Replay_protection_evidence`. The gate they exercise is a test-only
reference with payments disabled.

The [persistence fixture](../spec/protection-persistence-vectors.md) is
reproduced by `python scripts/generate_protection_persistence_vectors.py
--check`. `protection_ProtectionStoreTests` replays it and the 2.14
scenarios through the [isolated store](../spec/protection-persistence.md),
including injected interruptions. It takes about a minute on Windows.
