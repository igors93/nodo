# Local Development Networks

## Four validators over TCP

After [building the tests](../getting-started/build.md) on Linux or macOS,
run the following from the repository root.

```bash
./scripts/devnet_real_four_node.sh
```

The [wrapper](../../scripts/devnet_real_four_node.sh) selects
`node_FourValidatorDevnetTests` in CTest. It uses `build/cmake` unless
`NODO_CMAKE_DIR` selects another configured build. The wrapper requires
CTest 3.21 or later and Python 3 (default `python3`, configurable with
`PYTHON`) to verify that the JUnit report contains exactly one passing
execution of the scenario. The process harness requires POSIX
`fork` and is disabled on Windows.

The [test](../../tests/node/FourValidatorDevnetTests.cpp) starts four
validator processes with a shared fixture genesis a few seconds before the
current time. Each node must authenticate three peers on loopback TCP. The
test submits a signed transfer to one node, waits for height 1 on all four,
compares block hashes and requires each validator to exit with code zero
before auditing every persisted chain. A forced shutdown fails the test.
The [test harness](../../tests/common/RealTcpNodeTestSupport.hpp) uses
`auditLoadedRuntimeDevMode`, which skips the CLI's [persisted report checks](../architecture/storage-and-reload.md#what-restart-checks).
It removes its temporary directories. This exercises one height of network
consensus. Long-running public testnet validation remains a [roadmap](../roadmap.md)
requirement.

## Single-validator CLI exercise

For a persistent directory that you can inspect, use the
[verified CLI flow](../getting-started/verified-commands.md). Its
`block produce` helper signs locally. The default `localnet` profile has
one bootstrap validator. Creating extra directories or keys cannot turn
that genesis into a four-validator network.

## Legacy isolated-node script

[`testnet_local_multi_node.sh`](../../scripts/testnet_local_multi_node.sh)
creates separate directories and invokes local CLI commands independently.
It never starts peer listeners. It relies on host time and can fail during
production when the clock precedes the built-in local genesis or multiple
blocks receive the same timestamp. Use the timestamped walkthrough for a
repeatable single-node test.

The default root is `testnet/local`, configurable with `NODO_TESTNET_DIR`.
A fresh run deletes the selected node directories and truncates their logs.
`--resume` skips initialization and key creation only for directories
containing `manifest.nodo`. `--clean` deletes the **entire configured root**.
Use only a dedicated disposable path.

| Variable | Default | Scope |
| --- | --- | --- |
| `NODO_NODE_COUNT` | 4 | Independent directories |
| `NODO_BLOCKS` | 3 | Local blocks attempted per directory |
| `NODO_BASE_PORT` | 30330 | First endpoint written to peer metadata |
| `NODO_BUILD_JOBS` | 1 | Build jobs if the executable is missing |
