# Key Management

## Current local keys

There are two key types in [KeyStore](../../src/crypto/KeyStore.cpp).

| CLI type | Algorithm | Runtime use |
| --- | --- | --- |
| `user` | Ed25519 | User and owner transactions or peer identity. Use different key IDs to separate roles. |
| `validator` | BLS12-381 | Consensus proposal and vote signatures. Key creation also prints a proof of possession. |

`--type both` creates the default `local-user` and `local-validator`
keys. A custom `--key-id` requires a single type. Governance and treasury
transactions use existing signing roles. The CLI does not create separate
governance or treasury key types.

Key IDs contain 1 to 80 ASCII letters, digits, underscores, hyphens or
periods. The file name has a fixed prefix and suffix, `keys/key_<id>.nodo`.
Even `.` and `..` are literal IDs within that file name. Use descriptive
IDs without leading punctuation to avoid confusion in operator scripts.

## Enforced policy today

[NetworkProfileRegistry](../../src/config/NetworkProfileRegistry.cpp)
selects networks. [ProductionKeySafetyGate](../../src/node/ProductionKeySafetyGate.cpp)
checks profile and custody metadata on signing paths.

| Profile | CLI creation and custody |
| --- | --- |
| `localnet` and `localnet-soak` | Initialize first. The CLI creates deterministic plaintext keys. Default IDs use built-in seeds. Other IDs use the genesis ID, key type and ID. All are derivable from public data. |
| `testnet-candidate` | Key creation is allowed before initialization. The CLI uses the OS random generator and password encryption. The safety gate requires `TESTNET_SAFE` and rejects localnet-only keys. |
| `mainnet` | Startup and mainnet key use are blocked. |

The [built-in genesis records](../../src/config/GenesisRegistry.cpp)
assign the localnet validator a different owner from the funded
`local-user`. The default pair can sign user transactions and consensus
messages but does not include that owner key. On `localnet-soak` even
the funded user and bootstrap validators use different seeds from the
CLI defaults. Creating the default pair there does not grant a funded
account or a voting role.

The name `testnet` appears in policy helpers but has no selectable CLI
profile. Follow the [operator genesis guide](../operations/networks-and-data-directory.md#testnet-candidate-genesis-ceremony)
for the supported candidate network.

The interactive creation prompt checks for at least eight bytes and a
matching confirmation. A nonempty `NODO_KEY_PASSWORD` bypasses both
prompt checks in [executeKeysCreate](../../src/app/CommandLineInterface.cpp).
Choose a strong unique password and protect the environment. Avoid
storing passwords in shell history or scripts.

## Observer and validator roles

The CLI requires a usable Ed25519 `--identity-key` for `node run`,
defaulting to `local-user`. It also tries the consensus key selected by
`--validator-key`, defaulting to `local-validator`. If that load fails, startup
can continue without a signer. A loaded key that fails the network safety
gate causes an error. For an observer, keep the consensus key out of the
directory. For a validator, verify the key, address, historical eligibility
and actual participation. The startup banner alone cannot identify the
role. See the [verified CLI walkthrough](../getting-started/verified-commands.md).

## File compatibility and migration

[KeyStore.cpp](../../src/crypto/KeyStore.cpp) expects the outer format
`NODO_KEY_FILE_V4`. Older files can encode addresses derived under an
obsolete rule and are rejected. On Unix-like systems the key load and
migration checks also require a regular file without group or other access.

`keys migrate` requires a key ID and password. It operates on the
[encrypted envelope](../crypto/cryptography.md#key-file-encryption-argon2id)
inside a compatible file. Successful results are `MIGRATED` or
`ALREADY_UP_TO_DATE`. It cannot convert plaintext, import old outer
formats, change the network binding or upgrade the blockchain directory.

## Planned wallet and merchant separation

[ADR 0021](../spec/adr-0021-everyday-payments.md) requires independent
spending and request-signing credentials. A till receives public accounts
and approved requests. It cannot sign debits or refunds. A protection task,
peer session, merchant application or RPC provider never receives a wallet
secret. The signer decodes the exact approved transaction independently.

Before using new receiving accounts, test recovery of funds and the address
inventory. Keep separate protected records of issued requests, attempts,
completed matches and refunds. Restoring keys can recover access to funds
without recovering the private order records. Reconcile those records
before resuming checkout. Follow [ADR 0022](../spec/adr-0022-privacy.md)
for recovery, selective exports and retention. These are future client
requirements. The current CLI key types and production restrictions remain.

## Safety requirements

Never entrust real value to development keys. `OutofProcessSigner` exists
as a component. The CLI still loads local keys. Each validator signature
passes a [persistent double-sign guard](../crypto/cryptography.md#shared-signing-guard)
that every process holding the key must share. External signing, operator
key rotation, revocation, backup and incident procedures remain production
requirements in [roadmap Phase 8](../roadmap.md).
