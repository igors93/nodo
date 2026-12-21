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

Both profiles allocate 1,000,000 raw units (0.01 NODO) in a distinct
locked stake lot to each validator at genesis. These amounts already
count toward supply. The liquid balance of the development user remains
separate.

| Profile | Liquid raw units | Locked raw units | Initial supply in raw units |
| --- | ---: | ---: | ---: |
| `localnet` | 1,000,000,000,000 | 1,000,000 | 1,000,001,000,000 |
| `localnet-soak` | 2,000,000,000,000 | 3,000,000 | 2,000,003,000,000 |

For local block production follow the [verified commands](../getting-started/verified-commands.md).
The localnet genesis timestamp is ahead of some host clocks. Use the example's
explicit, increasing test timestamps. A successful startup alone does not
show that the node can finalize a block.

## Single-author genesis for the successor

This is the planned [ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md)
workflow. The current CLI has no commercial genesis command. One person
can prepare a draft alone and assemble the final file offline from public
records. Nobody needs to attend a joint ceremony.

1. Prepare the public network manifest. Pin the qualified rules, launch
   time, creator wallet, grant schedule, reserve purposes and exact funding
   rows. Verify the creator address and test its backup offline.
2. Collect public operator records asynchronously. Each independent
   operator generates its own keys and supplies signed ownership evidence,
   validator credentials, operating address, principal and proof of possession.
   Bind each record to its network and allocation. No operator sends a
   private key, seed, password or signing device to the author.
3. One author sorts the records canonically, checks totals and unique lots
   and validates each proof. Compare the result with the approved manifest.
   The creator wallet signs those exact canonical inputs. Publish the signed
   document and reproducible inputs after approval. Reject missing operators,
   extra funds, changed addresses, backdated time and test identities.
   A partial draft cannot be installed as a production genesis.
4. Independent operators regenerate the bytes and compare the approved
   digest, rule hash, state roots, bootstrap voting weights, vesting state
   and initial balances. Pin the same identity before starting. Rebuilding
   a file never awards the builder another allocation.

Single-author assembly conveys no authority over service reserves. Production
still needs the [Phase 10 checks](../roadmap.md#phase-10--commercial-mainnet-readiness)
and independent voting weight. A lone operator can use localnet for development.
The following procedure describes today's separate development profile.

## testnet-candidate genesis ceremony

Each bootstrap operator first follows
[Create keys before an operator genesis](../getting-started/verified-commands.md#create-keys-before-an-operator-genesis)
in a separate directory. This profile permits key creation before
initialization and uses the operating system random generator. Keep key
files and passwords private.

Agree on the exact stake for each validator in raw units. Share the
`Public key` and `Proof of possession` from `signer`, the `Address` from
`owner` and the agreed amount. The coordinator sets each shell variable
`V1` through `V4` to one operator's
`BLS_PUBLIC_KEY_HEX:POP_HEX:OWNER_ADDRESS:STAKE_RAW`. All four BLS keys
must be distinct. Use unsigned decimal integers with no leading zeros
for amounts. The minimum is `1000000`. A missing or insufficient stake
fails the ceremony.

The coordinator runs the first command once with a new output path and
distributes the file. Each operator runs the other commands against a
local copy. Compare the inspected genesis ID, owners, stake amounts, lot
IDs and initial supply with the agreed allocations before initialization.
Use your own operator directory in place of `candidate` for the last two
commands.

The example creates only locked funds. At the minimum per validator,
four validators account for 4,000,000 raw units in total. To allocate
additional liquid funds, including funds for transaction fees, append
one `--genesis-account ADDRESS:BALANCE_RAW` per unique address to the
creation command. Include only spendable funds in that argument. The
staking allocation is a separate part of genesis issuance.

<!-- nodo-example: genesis -->
```bash
nodo genesis create --network testnet-candidate --output candidate.nodo --genesis-validator "$V1" --genesis-validator "$V2" --genesis-validator "$V3" --genesis-validator "$V4"
nodo genesis inspect --genesis-file candidate.nodo
nodo init --network testnet-candidate --data-dir candidate --genesis-file candidate.nodo
nodo node reload --network testnet-candidate --data-dir candidate
```

[GenesisDocumentCodec](../../src/config/GenesisDocumentCodec.cpp) writes
`NODO_GENESIS_DOCUMENT_V3`. It stores network, chain ID, protocol version,
timestamp, memo, validator keys and proofs, activation epochs, metadata,
owner addresses, stake allocations, liquid accounts and nonces.
`genesis create` sets activation epochs to 1 and account nonces to 0.
Network limits, fees and quorum parameters come from the compiled profile.

For each validator, `stakeRaw` must equal `stakeLotAmountRaw`.
`stakeLotOwner` must match `ownerAddress` and `stakeLotValidator` must
match the BLS-derived address. The [lot ID](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
must be unique and consistent with all three fields. The reader rejects a
missing or conflicting allocation and any total supply outside the
[monetary range](../economics/monetary-policy.md#monetary-values-and-historical-data).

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
