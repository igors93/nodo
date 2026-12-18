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

## CI coverage

The native jobs enable `NODO_WARNINGS_AS_ERRORS`. The table distinguishes
the enabled CTest suites from narrower checks.

| Job | Scope |
| --- | --- |
| Linux GCC Debug and Release, Linux Clang Debug | Build, CLI smoke checks and enabled CTest suite. GCC Debug repeats the key encryption test with `umask 022` and `077`. |
| macOS AppleClang Debug | Build, CLI smoke check and enabled CTest suite, including POSIX multi-process TCP cases |
| Windows MinGW UCRT64 Debug | Build, CLI smoke check and enabled CTest suite, including authenticated TCP handshake. Eight POSIX process tests are disabled. |
| Linux GCC ASan and UBSan | Debug build and serial CTest with leak detection and halt on error |
| Linux Clang TSan | `node_NodeRpcServerHttpTests` and `p2p_TcpTransportSocketDeliveryTests` |
| Linux coverage | gcovr report for `consensus_QuorumSafeMathTests` and `node_LocalArtifactImportServiceTests` |
| Linux offline dependencies | [Dependency checks](../getting-started/testing.md#dependency-checks) in a network namespace plus two independent CLI builds. Windows also tests archive and library rejection. |
| Linux static analysis | cppcheck warning and portability checks on `src` |
| Linux Clang libFuzzer | Ten [fuzz targets](../getting-started/testing.md#fuzzing), 60 seconds each, four concurrently, ASan and UBSan |
| Vector checks | Reproduce published V1 and runtime fixtures, verify V1 independently in Python and compare deterministic mutations with the C++ probe in Linux GCC Debug |

The [dependency policy](dependencies.md) describes the system tool inventory, artifact hashes and build reports.

The TSan and coverage jobs use individual test binaries. Their results
cannot establish race freedom in the daemon or coverage of the entire
protocol. The Python diagnostic scenarios run separately from these jobs.
See [roadmap item 0.12](../roadmap.md) for remaining validation work.

## Documentation checks

The dedicated link job checks local files and anchors. Linux GCC Debug,
Windows MinGW UCRT64 Debug and macOS Debug run the
[documented-command checks](../getting-started/testing.md#documentation-checks)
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
