# CLI

Run `nodo help` for usage and see the [executable walkthrough](verified-commands.md)
for complete examples. A command goes before its options. The default profile
is `localnet`, the default data directory is `.nodo`, and command failures
return exit code 1. Use `--network NAME` and `--data-dir PATH` consistently.
`localnet-soak` and `testnet-candidate` are separate profiles. The CLI rejects
`testnet` as an unknown profile and blocks `mainnet`.

## Directory and network operations

| Command | What to expect |
| --- | --- |
| `init` | Initialize the directory for the selected genesis. On compatible existing data it can report that initialization already happened. |
| `status`, `inspect` | Read manifest information and check the selected network. `status` prints the protocol version. `inspect` prints the serialized manifest. Neither performs full chain replay. |
| `node reload` | Load and validate the persisted runtime, report the tip and loaded counts, then exit. |
| `chain audit` | Reload and run the chain auditor, including monetary and treasury report checks. |
| `node run` | Start a foreground daemon with an Ed25519 peer identity and optional consensus signer. See [TCP node operation](../operations/tcp-node-runtime.md). |
| `genesis create`, `genesis inspect` | Assemble or inspect an operator genesis. See the [candidate ceremony](../operations/networks-and-data-directory.md#testnet-candidate-genesis-ceremony) for the validator proof format and `--genesis-file`. |
| `diagnostics`, `testnet readiness` | Collect offline diagnostics. Both require `--key-id ID` on `testnet-candidate`. Interpret the [reported checks](../operations/diagnostics-and-observability.md). |

`--peer-id` defaults to `local-node` and `--endpoint` to `127.0.0.1:9000`.
For the daemon use `--listen` to set the peer endpoint and `--rpc-listen` to
set a separate HTTP endpoint. Specify just one of `--listen` and `--endpoint`
because the parser writes both to the same field.

## Keys, submissions and local finalization

- `keys create` defaults to `--type both` and creates `local-user` and
  `local-validator`. For a custom `--key-id ID`, specify `--type user` or
  `--type validator`. Development profiles require initialization first.
  The candidate ceremony allows key creation before genesis. `keys list`
  requires a readable manifest.
- `keys migrate --key-id ID` handles encrypted key envelopes. See
  [key management](../security/key-management.md) for the supported formats.
  Directory schema handling is separate.
- `tx submit` signs a transfer with `--from KEY_ID` (default `local-user`).
  Use `--to ADDRESS`, `--amount RAW_UNITS`, `--fee RAW_UNITS` and optionally
  `--nonce VALUE`. The development defaults are `nodo-localnet-recipient`
  and 1,000 raw units. A zero or omitted nonce selects the next nonce from
  the loaded account. For other profiles choose a funded key and a valid recipient.
- Omit `--fee` to sign a transfer, stake or governance action with the
  minimum offer for its measured work at the next block price. The command
  prints `Fee raw units`. An explicit offer below that minimum, including
  zero, fails admission. The entire accepted offer burns on execution,
  including any amount above the minimum. If the price rises before inclusion,
  the signed offer may no longer qualify.
- `block produce` uses `--key-id ID` (default `local-validator`), requires
  pending transactions and is restricted to `DEVELOPMENT_LOCAL`. One local
  signer must meet quorum. The [quick start](quick-start.md) covers the
  single-validator timestamp rules.

## Governance, validators and staking

These are command names and argument requirements. Submitting a change
places a signed transaction in the persistent mempool. Its effect depends on
block inclusion and execution.

| Command group | Arguments and scope |
| --- | --- |
| `governance propose` | Use `--target`, `--value` and `--effective-height` for a parameter change or `--to` and `--amount` for a treasury spend. A `--proposal-type text` motion requires `--body` with 1 to 1024 bytes, excluding bytes below 0x20. The transaction commits `H("GOVERNANCE-MOTION", body)`. Distribute the exact text separately. The CLI omits `--title` and non-motion `--body` annotations from the signed data. |
| `governance vote`, `governance execute` | Supply `--proposal-id` as 64 lowercase hexadecimal digits. For votes pass `--validator ADDRESS`, `--key-id ID` for the Ed25519 owner and `--vote YES\|NO\|ABSTAIN`. The default vote key ID `local-validator` normally selects a BLS key, unsuitable for signing user transactions. |
| `governance status`, `list`, `show`, `audit` | Use `--proposal-id` for `show`. The audit runs the chain auditor on the reloaded runtime. |
| `validator list`, `validator status` | Use `--validator ADDRESS` for `status`. |
| `validator exit`, `validator unjail` | Specify `--validator ADDRESS` and `--key-id ID` for the funded Ed25519 owner. |
| `stake lock`, `deposit`, `top-up`, `unlock`, `withdraw` | Supply the validator address or `--validator-key ID`, amount and owner key. Here the validator key identifies the target and `--owner ID` selects the transaction signer. |
| `stake status`, `positions`, `audit` | `status` needs a validator target. `positions` supports owner and validator filters. |
| `rewards status`, `slashing evidence` | Supply `--validator ADDRESS`. Without it the fallback is the transfer recipient. These inspect only the tip artifact for the development validator. [Hourly protection](../overview/proof-of-protection.md) has no command in this version. |

## Storage and history

The history command groups include `storage status|migrate`,
`checkpoint status|list|show|verify|backfill|verify-bootstrap|install|audit-suffix`,
`pruning status|run` and `archive status|segments|enable|self-audit`.
The separate `node prune` and `node pruning-status` commands use the older
pruning interface. Check [storage and reload](../architecture/storage-and-reload.md)
before using any writing command. The presence of a migration command
does not imply that the binary can read a particular prior schema.
