# Verified CLI walkthrough

Build the [single-configuration CLI](build.md) first. Add the repository's
`build` directory to your PATH and run these commands in a new, empty working
directory. The examples use Bash syntax. On Windows the executable is
`nodo.exe`. Use only disposable data and loopback ports on an isolated
development machine. Stop the daemon before using offline commands on its files.

The [CI runner](../../scripts/check_documented_commands.py) reads the marked
command blocks from this page and the [genesis guide](../operations/networks-and-data-directory.md).
It substitutes temporary paths, public genesis inputs and available ports.
It runs each CLI invocation as a separate process.

## Create and reopen localnet

The built-in genesis timestamp is `1900000000`. Use the fixed test clock below
even if the machine clock is earlier. `tx submit` adds 10 seconds to the
argument and `block produce` adds 20. Each subsequent block needs a later
timestamp. These arguments do not change genesis or the live daemon clock.
Localnet keys are deterministic and unsuitable for real assets.

<!-- nodo-example: local -->
```bash
nodo help
nodo init --network localnet --data-dir validator --timestamp 1900000000
nodo status --network localnet --data-dir validator
nodo keys create --network localnet --data-dir validator --type both --timestamp 1900000000
nodo keys list --data-dir validator
nodo tx submit --network localnet --data-dir validator --timestamp 1900000000
nodo node reload --network localnet --data-dir validator
nodo block produce --network localnet --data-dir validator --timestamp 1900000000
nodo node reload --network localnet --data-dir validator
nodo chain audit --network localnet --data-dir validator
nodo init --network localnet --data-dir validator
nodo status --network localnet --data-dir validator
nodo inspect --network localnet --data-dir validator
nodo diagnostics --network localnet --data-dir validator
nodo validator list --network localnet --data-dir validator
```

Expect height 0 and one pending transaction on the first reload. The
transfer uses the automatic fee printed as `Fee raw units`. The command
check verifies that the artifact records this entire amount as burned
and that an underpriced second transfer leaves state unchanged. The second
reload recovers one finalized block and zero pending transactions. The audit,
repeated initialization and final status should agree on height 1 and the
committed state root. Repeating `init` checks an existing installation. It
does not reset it. `node reload` reconstructs state and exits.

## Inspect storage

<!-- nodo-example: storage -->
```bash
nodo storage status --data-dir validator --json
nodo storage migrate --data-dir validator
nodo checkpoint status --data-dir validator --json
nodo checkpoint list --data-dir validator --json
nodo checkpoint backfill --data-dir validator
nodo pruning status --data-dir validator --mode normal
nodo pruning run --data-dir validator --mode normal --dry-run
nodo archive status --data-dir validator --json
nodo archive segments --data-dir validator --json
```

At height 1 the archive segment and checkpoint lists are empty. The first
scheduled localnet checkpoint is at height 8. Both pruning commands report
a dry run with block body pruning blocked. Migration reports an already
current schema. See the [compatibility table](../status.md) before touching
older data.

## Start an observer

Use a separate directory with only a user key. The default validator key
is looked up automatically even when the validator flag is absent.

<!-- nodo-example: observer -->
```bash
nodo init --network localnet --data-dir observer
nodo keys create --network localnet --data-dir observer --type user
nodo keys list --data-dir observer
```

Set `P2P` and `RPC` to unused endpoints, for example
`P2P=127.0.0.1:19000` and `RPC=127.0.0.1:18545`. Discovery may also bind
UDP on all interfaces at the P2P port plus one. Keep these services private.

<!-- nodo-example: observer-run -->
```bash
nodo node run --network localnet --data-dir observer --identity-key local-user --listen "$P2P" --rpc-listen "$RPC"
```

From a second terminal, check `GET /health` and `GET /status` at the RPC
endpoint. Expect the localnet genesis tip with no peers. Stop with Ctrl+C
and repeat the same command to restart. Check the tip again.

## Start a validator

Stop the observer first if reusing ports. The first section created the
localnet bootstrap validator and funded user. Confirm its address in
`validator list` before starting.

<!-- nodo-example: validator-run -->
```bash
nodo node run --network localnet --data-dir validator --identity-key local-user --validator-key local-validator --listen "$P2P" --rpc-listen "$RPC"
```

Check the RPC tip against the height-1 audit above, then stop and restart.
The RPC validator count describes the chain's set in both modes. A running
process alone cannot prove that this node is signing or reaching consensus.
See [TCP operations](../operations/tcp-node-runtime.md) and the
[multi-validator test](../operations/local-testnet.md) for peer setup and limits.

## Create keys before an operator genesis

For each of four testnet-candidate operators set `OPERATOR` to a different
empty directory. Supply a private password at the prompt. CI supplies a
temporary password through `NODO_KEY_PASSWORD`. Keep secret material local.

<!-- nodo-example: operator -->
```bash
nodo keys create --network testnet-candidate --data-dir "$OPERATOR" --type user --key-id owner
nodo keys create --network testnet-candidate --data-dir "$OPERATOR" --type validator --key-id signer
nodo keys migrate --data-dir "$OPERATOR" --key-id owner
```

The last command reports `ALREADY_UP_TO_DATE` for a new encrypted key. It
checks the encryption envelope, independently of the data-directory schema.
Give the coordinator only the validator public key, proof of possession,
owner address and exact stake in raw units. Continue with [genesis creation and inspection](../operations/networks-and-data-directory.md).

## Check a copy of an incompatible directory

Set `OLD` to a disposable copy of an initialized schema 1, 2, 3 or 4 directory.
Each command below should exit unsuccessfully. Run them individually. Do
not replace the version marker to try to recover an installation.

<!-- nodo-example: incompatible -->
```bash
nodo status --network localnet --data-dir "$OLD"
nodo storage status --data-dir "$OLD" --json
nodo storage migrate --data-dir "$OLD"
nodo node reload --network localnet --data-dir "$OLD"
nodo chain audit --network localnet --data-dir "$OLD"
```

Preserve the original for the matching historical software. Initialize a
separate directory with a supported genesis and compatible history.
