# Testing Strategy

Use the [test guide](../getting-started/testing.md) for commands and
[CI workflow](../../.github/workflows/ci.yml) for the exact jobs. The
workflow is configured for pull requests and pushes to `main`, plus
manual dispatch. Check results for the revision under review and record
which jobs and cases actually ran.

## CTest structure

[CMake](../../CMakeLists.txt) derives a CTest name from each `tests/*.cpp`
file and its relative directory. For instance,
[QuorumSafeMathTests.cpp](../../tests/consensus/QuorumSafeMathTests.cpp)
becomes `consensus_QuorumSafeMathTests`. The default build renames each
test's `main` and links a generated runner per directory. CTest launches
a separate process with the selected name for each test. Configuring
`-DNODO_TESTS_GROUPED=OFF` builds individually named executables.

Both modes use `-UNDEBUG` for these test sources, including in Release.
The [shared assertion helper](../../tests/common/TestFramework.hpp)
throws on failure. The crypto failure-injection tests have dedicated
executables in both modes. Fuzz seed generation and regression replay
also have separate CTest entries.

## Certified block benchmark

Build the optional [benchmark](../../tools/FinalizationBenchmark.cpp)
with `cmake --build "$BUILD" --target nodo_finalization_benchmark`.
Run `"$BUILD/nodo_finalization_benchmark" 512 disk` for 512 certified
blocks with local persistence. Omit `disk` for the in-memory path.

Each block transfers funds on the same development chain. At powers of
two from height 16, the tool reports the median of the last 15 samples
for commit time, candidate production time, bytes requested through
scalar C++ allocation and process write counters. It also samples resident
memory, counts retained blocks, finalizations, validator sets and supply
deltas. The final columns report median microseconds across 15 queries for
the first block by hash, its transaction by ID and a missing ID. In disk
mode the benchmark opens a view with both block and hash caches disabled
before timing queries. The operating system can still cache file pages.
Peak memory and durable device writes require separate instrumentation. The workload exercises
growing history with a small fixed account set. It does not cover the
million-account or crash-injection requirements of Phase 3.

Run `ctest --test-dir "$BUILD" -R 'BoundedHistoryStorage|HistoryVersionIsolation|BlockchainBackingStore|PersistentChainStore|HistoryWriteLock|VerifiedHistory|V1Activation'`
to check cache eviction, version isolation, failed publications, restart,
cross-process locking and V1 rollback. These tests use small cache limits
so that old records must be fetched from disk.

In a Windows Debug run with `1024 disk` and the default cache capacities,
the runtime retained 257 distinct blocks at heights 256, 512 and 1,024.
Sampled resident memory at those heights was 12.6, 12.7 and 13.2 MiB.
Block 1 remained readable at height 1,024. These measurements describe
the fixed-account workload on one machine. Use the cache counts as the
regression check and measure process memory separately on each platform.

## Incremental reload

Run `ctest --test-dir "$BUILD" -V -R 'IncrementalStateHotPath|PersistentChainStore|LocalArtifactImportService|CommandLineStake'`
to compare the restored state against replay and exercise recovery and CLI
queries. The incremental test reports the number of reads while opening
the store separately from elapsed reload time. On Windows Debug, one run
used 26 reads at both heights 16 and 256. This count excludes loading and
decoding the tip state, checking the recent root window and applying a
missing suffix. Hash collisions can change the number of index probes.
The test checks a fixed read budget for dense, synchronized indices.
Full audits still inspect the history.

## CI coverage

The [native driver](../../scripts/ci_native.py) refuses reused directories
and builds outside the checkout. It keeps `NODO_WARNINGS_AS_ERRORS=ON` and
uses the grouped runners from [item 0.13](../roadmap.md). Each case gets
a separate working and temporary directory. The native matrix checks
the CLI walkthrough, the independent V1 decoder and every enabled CTest
case. A missing case, an unexpected disabled test, a skipped result or a
duplicate JUnit result fails the job. Unix builders repeat the full suite
with fresh directories under `umask 022` and `077`.

| Job | Scope |
| --- | --- |
| Linux GCC and Clang, Debug and Release | Full native matrix including the four-validator TCP devnet |
| macOS AppleClang, Debug and Release | Full native matrix including the POSIX process tests |
| Windows MinGW UCRT64, Debug and Release | Full native matrix except eight fork-based tests. Two real daemons exercise static peers, UDP discovery, authenticated TCP, RPC and finality. |
| Linux GCC ASan and UBSan | Serial full suite with leak detection and fatal sanitizer errors |
| Linux Clang TSan | All consensus and P2P cases plus daemon proposals, proposal evidence over TCP, concurrent finality, discovery, TCP runtime, relay and HTTP RPC |
| Linux GCC coverage | All native targets, full CTest, pytest, diagnostic scenarios and focused reruns. [Reports by module](python-dependencies.md#module-coverage) include lines and branches. |
| Native storage recovery | [Compare four recovered outcomes](../getting-started/testing.md#storage-durability-checks) across all 14 native runs at one revision. Missing reports and differing commitments fail the matrix. |
| Linux offline dependencies | [Dependency checks](../getting-started/testing.md#dependency-checks) in a network namespace and two independent CLI builds. Windows also tests rejection. |
| Linux static analysis | cppcheck warning and portability checks on `src` |
| Linux Clang libFuzzer | Fourteen [fuzz targets](../getting-started/testing.md#fuzzing), instrumented replay then 60 seconds each, four concurrently, ASan, LSan and UBSan |
| Vector checks | Regenerate V1, Unicode and runtime fixtures, check hashes and verify V1 independently in Python |

The [TSan driver](../../scripts/run_tsan.py) checks both language flags
and the JUnit results. Its [two-daemon test](../../tests/node/CrossPlatformRealTcpHandshakeTests.cpp)
sends a signed transaction over HTTP during network activity and compares
the finalized block on both nodes. TSan detects races on executed paths.
The native and ASan jobs also exercise fork-based scenarios.

The final job requires successful results from all preceding jobs on the
same revision. Inspect the per-job artifacts for the [verified build inputs](dependencies.md),
test inventories and JUnit reports, and the coverage job for module reports.
The legacy key tests include successful migration of privately stored keys
and rejection of unsafe POSIX permissions.

## Documentation checks

The dedicated link job checks local files and anchors. Each native
configuration runs the [documented commands](../getting-started/testing.md#documentation-checks)
against the built CLI. Changes to operator examples should preserve the
markers in the [walkthrough](../getting-started/verified-commands.md)
and [genesis ceremony](../operations/networks-and-data-directory.md).
Update the matching assertions whenever supported behavior changes.
The checks exercise local startup, restart, compatibility and RPC. Use
the [four-validator test](../operations/local-testnet.md) for network
finality across processes.

## Regression and integration rules

For each bug, add a reproducer that fails before the fix, or explain why
an environmental failure cannot be reproduced in the suite. Cover valid
and rejected inputs and verify the resulting state across module boundaries.

- Test canonical serialization, signature domains, transaction admission,
  execution, coin lots and state roots together.
- Exercise quorum certificates, lock and round recovery, equivocation
  evidence, penalties and reward settlement through finalized block replay.
- Check schema, manifest and key safety failures, persisted mempool reload
  and the behavior after an interrupted write.
- Follow governance votes through persisted evidence and treasury policy,
  and staking changes through validator weight snapshots.
- Exercise authenticated networking, rate limits, synchronization and
  readiness with the transport or CLI that an operator uses. Distinguish
  isolated snapshot verification from daemon sync.
