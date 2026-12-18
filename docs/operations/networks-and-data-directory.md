# Networks and Data Directory

The CLI defaults to `--network localnet` and `--data-dir .nodo`. Use a
separate directory for each node and each genesis. Keep selecting the
network on subsequent commands such as `status`, `node reload` and
`node run`. See [Storage and reload](../architecture/storage-and-reload.md)
for the on-disk compatibility checks.

## Network profiles

[NetworkProfileRegistry](../../src/config/NetworkProfileRegistry.cpp) selects
the profile. [NetworkParameters](../../src/config/NetworkParameters.cpp)
defines its limits and [GenesisRegistry](../../src/config/GenesisRegistry.cpp)
selects its genesis.

| Profile | Chain ID | Minimum validators | Initial minimum fee in raw units | Genesis |
| --- | --- | ---: | ---: | --- |
| `localnet` | `nodo-localnet-1` | 1 | 0 | Built in, timestamp 1900000000 |
| `localnet-soak` | `nodo-localnet-soak-1` | 3 | 0 | Built in, timestamp 1700000000 |
| `testnet-candidate` | `nodo-testnet-1` | 4 | 1000 | Operator document |
| `mainnet` | Unavailable | — | — | Startup blocked |

`testnet` appears in key policy code but has no selectable network profile.
All runnable profiles use the wire version from
[ProtocolVersion.hpp](../../include/config/ProtocolVersion.hpp).
The software release comes from [VERSION](../../VERSION).

## Local profiles

Initialize the directory before creating keys. These profiles reject
`--genesis-file` at startup and reconstruct genesis from the binary.
Their deterministic development keys are reproducible. Never use them for
custody. A newly created validator key does not by itself grant a place
in the active set.

For local block production follow the [verified commands](../getting-started/verified-commands.md).
The localnet genesis timestamp is ahead of some host clocks. Use the example's
explicit, increasing test timestamps. A successful startup alone does not
show that the node can finalize a block.

## testnet-candidate genesis ceremony

Each bootstrap operator first follows
[Create keys before an operator genesis](../getting-started/verified-commands.md#create-keys-before-an-operator-genesis)
in a separate directory. This profile permits key creation before
initialization and uses the operating system random generator. Keep key
files and passwords private.

Share the `Public key` and `Proof of possession` from `signer` and the
`Address` from `owner` with the coordinator. The coordinator sets each shell
variable `V1` through `V4` to one operator's
`BLS_PUBLIC_KEY_HEX:POP_HEX:OWNER_ADDRESS` triple. All four validator keys
must be distinct.

The coordinator runs the first command once with a new output path and
distributes that file. Each operator runs the remaining commands against a
local copy. Use your own operator directory in place of `candidate` for
the last two commands. Compare the inspected genesis ID with the agreed
ID before initialization. The example has no funded accounts. To fund accounts,
append one `--genesis-account ADDRESS:BALANCE_RAW` per unique address to
the creation command before distributing the document.

<!-- nodo-example: genesis -->
```bash
nodo genesis create --network testnet-candidate --output candidate.nodo --genesis-validator "$V1" --genesis-validator "$V2" --genesis-validator "$V3" --genesis-validator "$V4"
nodo genesis inspect --genesis-file candidate.nodo
nodo init --network testnet-candidate --data-dir candidate --genesis-file candidate.nodo
nodo node reload --network testnet-candidate --data-dir candidate
```

[GenesisDocumentCodec](../../src/config/GenesisDocumentCodec.cpp) stores
network, chain ID, protocol version, timestamp, memo, validator keys and
proofs, activation epochs, bootstrap weights, metadata, owner addresses
and accounts with balances and nonces. `genesis create` sets each activation
epoch and bootstrap weight to 1 and each account nonce to 0. Network limits,
fees and quorum parameters come from the compiled profile. Bootstrap weights
still lack proof of locked coin lots (roadmap 3.16).

`init` writes the encoded document to `candidate/genesis.nodo` and pins
the genesis ID in the manifest. Later commands resolve the document there
unless given `--genesis-file` explicitly. A different genesis ID is
incompatible even if the chain ID matches.

## Running a node

Both observers and validators need an Ed25519 peer identity
(`--identity-key`, default `local-user`). For the ceremony above, create
a separate peer identity with the walkthrough's user-key command using
`--key-id local-user`, and select `--validator-key signer` for consensus.
The peer identity is needed for `node run` only. For an observer use a separate
directory with only the identity key. `node run` tries the validator key
(`--validator-key`, default `local-validator`) and can run without a
consensus signer if that key fails to load. A loaded key that fails the
network safety check stops startup. Confirm the intended signer and
frozen-set membership before relying on validator participation.

`testnet-candidate` requires locally encrypted keys meeting `TESTNET_SAFE`.
See [Key management](../security/key-management.md) and
[TCP node runtime](tcp-node-runtime.md) for key selection and operation.
