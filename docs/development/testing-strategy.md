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

Each block transfers funds on the same development chain. The progress
table includes every power of two starting at 16 and the final height.
`commit_ms`, `produce_ms`, `alloc_kib` and `written_kib` are medians over
the last 15 heights. The last two measure allocation requests and process
writes during the entire commit call. Windows uses process I/O counters
and Linux uses `/proc/self/io`. Unavailable write counters return zero.
These counters cannot establish durable device writes.

The table also gives current resident memory, process lifetime peak
resident memory (`peak_mib`) and counts of retained blocks, finalizations,
validator sets and supply deltas. `store_mib` sums regular file lengths
in the benchmark directory. `growth_mib` measures the net change since
initialization, including replacements and deletions. The tool measures
file sizes between timed operations. Both columns are zero in memory mode.
The lookup columns report median microseconds across 15 queries for the
first block by hash, its transaction by ID and a missing ID. Disk runs
disable both block and hash caches in the query view. The operating
system can still cache file pages.

The final summary groups all heights by the network's maintenance schedule.
`scheduled` includes checkpoint and epoch boundaries even when work is deferred.
`ordinary` includes all other heights. Each stage accumulates time and
allocation requests per height on the synchronous path. Nested work
belongs to its innermost stage, so `commit` excludes maintenance and
`maintenance` excludes snapshot export and verification. `commit_total`
includes the entire call and overlaps these stages. Admission, vote
creation and QC construction run outside the timers. The allocation
counter tracks bytes requested through scalar C++ `operator new` in the
process. It omits direct C allocations and over-aligned allocations.

`heights` counts heights where the stage ran and `calls` counts its
invocations. `slowest_height` identifies the first occurrence of the
maximum latency. A dash denotes a stage with no samples. The mean, maximum,
total allocation volume and largest per-height allocation use the original
samples. The p50, p95 and p99 estimates use fixed-memory histograms with
32 bins per doubling. They report the nearest-rank bin's upper edge,
capped at the observed maximum, with at most 3.125% relative error before
display rounding. Run `ctest --test-dir "$BUILD" -R FinalizationMetricsTests`
for deterministic checks with synthetic clock and allocation readings.

This workload exercises growing history with a small fixed account set.
It does not cover the million-account or crash-injection requirements
of Phase 3.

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

## Storage checks before consensus work

Use the following CTest cases when changing the [Phase 3](../roadmap.md#phase-3--state-execution-and-storage-engine)
paths shared by block production, recovery and voting. Each case name
can be used with `ctest --test-dir "$BUILD" -R`.

| Area | Representative tests | Required observations |
| --- | --- | --- |
| 3.1–3.5 | `IncrementalStateHotPathTests`, `AuthenticatedHeightTests`, `SnapshotHeightConsumerTests` | Reload, replay and block selection agree above a nonzero base. Changing the exact pinned certificate invalidates reuse of the RPC view. |
| 3.6–3.7, 3.14–3.15 | `FinalizationCrashTests`, `StoragePowerLossTests`, `CertifiedAlarmRecoveryTests`, `StorageMigrationTests` | Recover a complete version. Refuse a mismatched published summary or signing cursor. Preserve pending votes and certified divergence evidence. Exercise both outcomes of legacy journal recovery. |
| 3.8–3.9, 3.13 | `IndexedRpcTests`, `RpcConcurrencyTests`, `DaemonRpcProgressTests` | Queries see a single finalized height. A later alarm remains observable during a halt. A retained suffix uses absolute indices. Check progress while readers hold older views. |
| 3.10–3.12, 3.16, 3.18 | `BlockCapacityPathsTests`, `AmountCompatibilityTests`, `MeteredAdmissionTests`, `StakeBackingTests`, `MonetaryLotsPipelineTests` | Keep charges, backing and balances consistent. Exercise both rejected local replacements and certified competing payments. Interrupt removal of a dependent pending queue and compare restart with replay. |
| 3.17 | `CheckpointInstallCrashTests`, `AuthenticatedHeightTests`, `PruningTests` | Interrupt installation and recovery twice. Invalidate a rehearsal during proof collection. Check each released snapshot, page and cache against an uninterrupted run. Keep all local bodies. |
| 3.19–3.20 | `IncrementalTipStateTests`, `CheckpointPublicationTests`, `SnapshotPagesTests`, `RetainedHistoryTests` | Check paged state and proofs, delayed exports, interrupted pruning and settlement participation after snapshot retirement. |

For the phase exit, report the combined one-million-block and
one-million-account workload separately from the [bounded history
reader](bounded-history-benchmark.md). Compare block production latency
with and without concurrent RPC traffic under the same workload.
Keep physical block removal disabled under the [retention rules](../spec/adr-0014-bounded-storage-and-proof-of-archival.md#physical-retention).
Successor storage in 3.21 and 3.22 requires its own recovery and
conservation tests before enabling those transitions.

## Successor funding decisions

Run `python -B scripts/verify_genesis_funding_vectors.py -v` for the
[1.19 reference profile](../spec/genesis-funding.md). The checker
compares [100 fixed cases](../spec/genesis-funding-vectors.md),
all 7,300 successful installments, the 1.18 interval budgets, liability
and codec bounds, and a pinned V1 treasury transition. Live operator
proofs, fault recovery, VM gas and governance need separate qualification.

## Proposed protection workloads

For the [Phase 1 reference profile](../spec/cooperative-protection.md)
run `python -B scripts/verify_protection_vectors.py -v`. This check reads
the [fixed expectations](../spec/protection-vectors.json), verifies the
published parameters and recomputes clocks, eligibility, allocation and
capacity. The [worked examples](../spec/protection-vectors.md) explain the
units and the separation between evidence fixtures and real proofs.
Keep the checker independent of the node and any future vector generator.

Roadmap 2.15 adds [funding evidence vectors](../spec/funding-evidence-vectors.md)
with the same three-way design: a signing writer, an independent
standard-library checker with its own Ed25519 verifier and the C++ tests
must agree on 36 genesis cases, 74 codec cases, 97 book decisions and the
largest encodings. A probe compares both decoders and record IDs on
2,177 mutated inputs, and the `funding_evidence` fuzz target replays its
corpus under CTest.

Roadmap 3.22 adds the [funding persistence fixture](../spec/funding-persistence-vectors.md).
Its writer checks every decision and total against the independent 2.15
checker before writing. The [store tests](../../tests/funding/FundingStoreTests.cpp)
compare full replay, restarts at every boundary, batch import with a
compaction, authenticated checkpoints, an upgrade learned before its
activation and two runs byte for byte. They interrupt every storage
boundary at a credit height, the depletion of the protection reserve,
the year boundary and the first creator installment, and refuse forged
books before publication.

Roadmap 2.14 adds [successor evidence vectors](../spec/protection-evidence-vectors.md).
A hand-written writer states each decision. An independent
standard-library checker and the C++ gate must reproduce the 1,156
admission decisions and transcripts. A probe compares both decoders on
2,820 mutated inputs. CTest restarts every scenario from durable
snapshots, injects interrupted writes and replays the fuzz corpus. These
tests authenticate and deduplicate evidence. They neither verify real
service proofs nor settle credits.

Roadmap 3.21 adds the [persistence fixture](../spec/protection-persistence-vectors.md):
four renewed hours, a shared hour and jumps of two hours, 32 days and 95
days. The [store tests](../../tests/protection/ProtectionStoreTests.cpp)
compare genesis replay, a checkpoint plus the suffix, batches with a
compaction and restarts mid-hour and between credits. They interrupt every
append, flush, write, sync, rename, truncation and removal, check the row
and byte bounds of every height and replay all nine 2.14 scenarios through
the store.

For roadmap 1.21 run `python -B scripts/verify_hybrid_archival_vectors.py -v`.
It recomputes the [132 hybrid archival cases](../spec/hybrid-archival-vectors.md)
for rounds, reviews, races, helpers, checkers, latency, pause batches,
packages, recovery windows and activation from the frozen
[profile](../spec/hybrid-archival.md). Implementation trials must still
check the last attempt, cooldown equality, late results and independent
repair racing a new reservation. Repeat a pause at every job stage,
including a timestamp jump across a dispute cutoff. Compare direct
execution, restored state and replay for prior credits and pending work.
Rehearse [offline recovery](../spec/protocol-archive.md) with missing
dependencies and upstream services unavailable. Publish actual coverage
and costs for retrieval, verification and continuing custody.

These are future trials for [ADR 0019](../spec/adr-0019-protection-work.md)
and roadmap 6.4–6.5. The existing block benchmark does not exercise them.
Use the following illustrative mixes of requested work to compare resource
costs. Each column totals 100%. They set no payment rates, guaranteed work
volumes or mandatory split of issuance.

| Service | Small network | Growing network | Established network |
| --- | ---: | ---: | ---: |
| Preservation and retrieval | 20% | 25% | 25% |
| Redundancy and recovery | 10% | 10% | 10% |
| Historical audit | 25% | 20% | 15% |
| Execution proofs | 30% | 35% | 40% |
| Availability sampling | 15% | 10% | 10% |

Hold the history and finalized demand constant while changing the number
and type of devices. Then vary demand with the same machines. Compare a
quiet chain with overdue audits, a missing replica, a proof backlog and
a fully served chain. Measure delivered work, verification cost, energy,
oldest outstanding request, credit delay and interference with consensus.
Document hardware, limits and inputs so another operator can repeat the trial.

Verify that a shortage before renewal starts no new cycle. Withdraw a
task mid-hour and test both a compatible replacement and no replacement.
Check the recorded cause, coverage and amounts on replay. Waiting must
produce no artificial demand or credit. Previously completed hours must
survive. Compare the same service submitted directly and in an aggregate
and show that its underlying units can enter the ledger only once.

## Payment and privacy trials

Run `python -B scripts/verify_payment_decisions.py -v` to check the
[1.20 decision cases](../spec/payment-decisions.md) without a network.
They exercise the [checkout rules](../spec/everyday-payments.md) and
[data boundaries](../spec/payment-privacy.md) with synthetic facts.
Run `python -B scripts/verify_payment_request_vectors.py` for the
[2.16 document vectors](../spec/payment-request-vectors.md). A signing
writer, an independent standard-library checker and the C++ tests must
agree on every carrier, document, opening, evidence, match,
acknowledgement and decimal case. A probe compares both decoders on
2,344 inputs, and the `payment_documents` fuzz target replays its corpus.
Keep proof verification on live histories, failure injection and genuine
device tests as separate acceptance requirements.

These are acceptance criteria for [ADR 0021](../spec/adr-0021-everyday-payments.md)
and [ADR 0022](../spec/adr-0022-privacy.md). Run on isolated test assets
first. Repeat on the V2 upgrade and fresh-genesis paths. Keep test orders
and identity data synthetic. This section reports no completed trials.

### A reproducible checkout

Use a request opened on finalized block 100, valid through height 110,
for a fresh address and 250,000,000 raw units. In a fixture where the
required and offered fee is 10,000 raw units, begin with 250,010,000
spendable units. A valid direct payment leaves the payer at zero, credits
250,000,000 and burns 10,000. Verify the exact output, supply delta,
nonce, receipt and block certificate. Repeat from independently earned
lots and with one raw unit missing. Keep unrelated system changes
separate in supply comparisons.

| Case | Required result |
| --- | --- |
| Inclusion at 100, 101, 110 and 111 | Match only 101 and 110. Verification after 110 still accepts timely inclusion. A late credit remains final and needs review. |
| Duplicate or changed QR, wrong chain or genesis, changed merchant key, invalid precision | Reject invalid requests. Verify key changes independently. Scanning sends no network request and never signs. A repeated known request shows its existing status. |
| Same amount to another account, partial, excess or a counterfeit asset | No automatic match. Keep real credits visible for reconciliation. |
| Timeout after submission or a same-nonce replacement | Resolve every candidate against final history. Never sign a new debit because one endpoint missed the transaction. |
| Mixed header, wrong receipt, changed output, unrelated system receipt, stale checkpoint, missing set transition | Withhold approval. Require matching independently verified evidence. |
| Pruned body, unavailable archive, partial sync or delayed notification | Keep unresolved until verified. Compare a recovered proof with full replay. |
| Crash before and after address reservation, signing, order match, fulfillment and refund | Restore without address reuse, duplicate debit, repeated delivery or excess refund. Reconcile uncertain external actions. |
| Two tills, an offline register or concurrent webhook deliveries | One order and one credit can match once. Defer delivery until order state is available. No order disclosure or fulfillment to a holder of a copied public proof. |
| Contract swap expires, output falls below the agreed minimum or a call reverts | No false native receipt. Verify the application result, any nonce or gas cost and all backing and burn deltas. |

Compare two wallet implementations, a register with no spending key,
an independently verifying light client and full replay. Measure p50,
p95 and p99 time from submission to verified payment, fee relative to
purchase, proof size and cost, resource use per new address, time to
spend small earned lots and unresolved outcomes. Separate finalization
delay from proof retrieval. Require zero incorrect paid states and zero
duplicate fulfillments. Report failures and sample sizes alongside times.

### Disclosure and recovery

Use distinctive synthetic contact, device, delivery and invoice fields.
Inspect public transactions, proofs, application calls, events, logs,
metrics, traces, proxy routes, backups, crash reports and support exports.
Keep a separate expected field list for each surface. Check errors and
debug modes too. Fail on unexpected disclosure or undisclosed provider
traffic. Verify a one-payment export excludes unrelated wallet records.

Repeat with optional telemetry disabled, enabled and withdrawn, a remote
provider unavailable, stale local backups and interrupted deletion.
Confirm local retention limits, recovery of prior address assignments
and unresolved payments, unchanged signer journals, public audit roots,
grant progress and protection eligibility. Compare public release reports
against the permitted measurement fields before publication.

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
