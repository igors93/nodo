# Transactions and State

## Transaction admission

The development node checks transaction shape, signing policy, sender
authorization, chain ID, fees and pending account state.
[TransactionAdmissionValidator](../../src/node/TransactionAdmissionValidator.cpp)
checks duplicate IDs, sender existence, nonce progress and whether the
sender can cover the transaction and other reserved debits. A conflicting
pending nonce requires replacement to be enabled and the fee bump to be
sufficient. Admission can accept a nonce ahead of the next executable
nonce. Pending transactions have no finality.

Type-specific checks also use `TransactionAdmissionPolicy`. A user
transaction signs a binary payload containing the chain ID. Its runtime
ID hashes that payload under `TXID`. V1 has its own identity and encoding
rules, including a signed genesis hash.

## State transition

Block execution rechecks the ordered records. `StateTransitionEngine`,
`StateTransitionPreview`, `TransactionExecutionRouter` and
`ProtocolTransactionDomainExecutor` apply the account and domain changes.
The latter handles stake and validator operations, governance, fee and
epoch settlement, burn records and slashing.

The [protocol domain codec](../../src/node/ProtocolDomainCodec.cpp)
supplies `burns`, `governance`, `slashing`, `staking`, `supply`,
`validators` and `validator_weights`. The account view is committed
separately within the combined state root. Treasury balances are accounts.
Governance execution and reward records also contribute to replay.

## Balance origin

Canonical execution uses account balances and nonces. The optional
[coin-lot preview](../economics/coin-lots.md) can add a `coin_lots`
commitment. The normal runtime context does not install a mandatory
coin-lot registry. Full per-lot ownership and supply reconciliation remain
open in [roadmap 3.16, 3.18 and 6.10](../roadmap.md).

## Receipts

Successful execution produces ordered transaction receipts and a receipt
root. Candidate validation errors return rejection results. A submitted
transaction need not receive an on-chain receipt if it never executes.

## State-root rule

In protocol-commitment mode a non-genesis block must match both state and
receipt roots recomputed by execution. Reload checks the rebuilt tip against
the manifest. Historical fee selection can still differ between live and
replay paths after a [governance change](../governance/governance-overview.md).
