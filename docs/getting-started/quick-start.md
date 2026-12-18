# Quick Start

Use a new disposable directory for the single-validator `localnet` exercise.
Its private keys are reproducible from public inputs. Keep funds and
production credentials out of this environment.

## Build and select the executable

Follow the [build instructions](build.md) for the pinned dependencies, CMake
and supported C++20 toolchains. Use [testing](testing.md) to run the configured
tests. The usual checkout build produces `build/nodo` on Unix and
`build\nodo.exe` on Windows. The [command walkthrough](verified-commands.md)
uses `nodo` for that executable. Use the same binary for the entire run.

## Finalize one local block

Follow the [verified commands](verified-commands.md) in order.

1. Initialize `localnet` at height 0. Keep the same network and data directory
   for every subsequent command. Use `status` to read the manifest and
   `storage status --json` to check the directory schema.
2. Create the default user and validator keys with `keys create --type both`.
   The built-in genesis funds the default user and assigns the default
   validator the only consensus slot.
3. Submit the transfer and run `block produce`. Submission persists a pending
   transaction. The second command constructs and finalizes a block locally
   with the development key. No other peer participates.
4. Expect height 1. Run `node reload` and check that it reports one finalized
   block, zero pending transactions and the same hash and state root as the
   producer. Run `chain audit` to check the reloaded chain and reports.

**Keep the fixture timestamps in the example.** The built-in
[localnet genesis](../../src/config/GenesisRegistry.cpp) has Unix time
`1900000000`. The CLI adds ten seconds to the supplied base time for the
transfer and twenty for local block production. A block timestamp must exceed
its parent's time. Omitting the override on an earlier clock, or repeating
the same production timestamp, can leave the transaction pending. Increase
the base time for each additional block. The override does not change the
genesis or advance the running daemon's clock.

## Run a node or reopen existing data

For a long-running observer or validator, follow [TCP node operation](../operations/tcp-node-runtime.md).
For an actual network finality test, use the [four-process devnet](../operations/local-testnet.md).
Before reusing data from an older build, check [storage and reload](../architecture/storage-and-reload.md).
See the [CLI reference](cli.md) for role-specific options and defaults.
