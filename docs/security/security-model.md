# Security Model

The [threat model](threat-model.md) lists conditions to test. This page
summarizes current controls and their limits.

## Current protections

| Boundary | What the node checks | Remaining limitation |
| --- | --- | --- |
| User input | Transaction authorization, chain, fee, nonce, metering, pending debit and [coin-lot checks](../economics/coin-lots.md). | Admission does not establish final payment to an intended merchant. |
| Network | Signed peer identity, encrypted sessions, message policy, rate limits and peer penalties. | Blocking peer I/O shares a tick with consensus. RPC access needs external restrictions. |
| Consensus | Signed proposals, registered BLS proofs of possession, historical sets and aggregate PRECOMMIT verification. | Earlier vote admission, lock changes, nil voting and durable signing have known gaps. |
| Storage | Schema and replay checks, a journaled finalization transaction and [durable file replacement](../architecture/storage-and-reload.md#durable-file-replacement). | Physical storage requires [power-loss qualification](../getting-started/testing.md#external-power-interruption-checks) for each filesystem, device and cache configuration. |
| Economics | Supply deltas, governance summaries, treasury evidence and recorded slashing decisions. | These checks do not establish conservation across all balances, lots and penalties or a frozen governance electorate. |
| Keys | Network-specific local-key policy and encrypted candidate-network keys. | The daemon uses local signing material. See [key management](key-management.md). |

## Privacy and payment boundaries

The [privacy decision](../spec/adr-0022-privacy.md) requires minimal
collection and explicit sharing. Settlement, lot flows and obligations
remain publicly verifiable. An encrypted peer connection cannot conceal
the public ledger or prevent a remote provider from observing queries.
The development RPC has no built-in access control. Keep it private.

The [payment plan](../spec/adr-0021-everyday-payments.md) assigns separate
roles to a request signer, a payer and an observing register. Verify
the merchant independently. Verify the exact finalized credit before
delivery. Neither a payment request nor an exported proof grants spending
authority. Wallet and register controls still need qualification.

## Security assumptions

Treat peers, RPC requests, supplied data files and old snapshots as
untrusted. A valid signature authenticates its signed fields. The
application must separately check the role, network, height, round and
state that authorize the action. Local development seeds are public.

## Fail-safe preference

Rejected imports, invalid recovery files and mismatched roots require
investigation. Preserve the original evidence and directory. Do not
manually edit version fields, discard signing records or assume that a
successful status query validates the history.

## Current limits

The [V1 specification](../spec/protocol-v1.md) and bounded consensus
model are design work. They do not demonstrate production safety of the
running protocol. [The roadmap](../roadmap.md) tracks outstanding runtime,
audit, public testnet and release requirements. Mainnet remains disabled.
