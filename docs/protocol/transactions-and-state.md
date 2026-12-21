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

The [incremental domain commitments](../architecture/incremental-state-commitment.md)
cover `burns`, `coin_lots`, `governance`, `slashing`, `staking`, `supply`,
`validators` and `validator_weights`. The account view is committed
separately within the combined state root. Treasury balances are accounts.
Governance execution and reward records also contribute to replay.

## Balance origin

Every current transaction must pass the [monetary ledger](../economics/coin-lots.md)
check. A transfer may sign a strictly ordered list of up to 128 lot IDs.
The sender must own all named inputs and they must cover the entire debit.
For debits without named inputs, execution takes up to eight available
lots in descending amount order, then ascending ID order. A spent,
unauthorized or missing input rejects the operation.

The executor checks the derived owner balances and nonces after each
transaction and includes unsettled fees until the block closes. Settlement
reconciles burns, reward lots, proposal deposits, stake and treasury
payments with the finalized supply. A failed operation rolls back the
tentative state. [Protocol V1](../spec/state-transitions-v1.md) uses
explicit inputs and a separate binary state tree.

## Receipts

Successful execution produces ordered transaction receipts and a receipt
root. The current development receipt includes `coin_lots` in its sorted
list of affected domains and commits the post-transaction state root. Candidate validation errors return rejection results. A submitted
transaction need not receive an on-chain receipt if it never executes.

## Payment verification in the successor

An [off-chain request](../spec/adr-0021-everyday-payments.md) adds no
field to a native transfer. The order ID, customer and commercial details
remain with the parties. Verify the canonical transaction and its matching
receipt or execution at one authenticated finalized height, including
the actual credit to the requested destination. Check the historical
ordering and proof rules. A balance change, submission response or
transaction inclusion alone cannot establish the expected payment.
The [client requirements](../spec/adr-0021-everyday-payments.md#when-a-merchant-may-mark-an-order-paid)
depend on roadmap 5.12 and 8.10–8.11.

## State-root rule

In protocol-commitment mode a non-genesis block must match both state and
receipt roots recomputed by execution. Reload checks the rebuilt tip against
the manifest. The [historical reader](../architecture/storage-and-reload.md#storage-schema)
preserves its original fee rules and seven domains. A missing `coin_lots`
domain invalidates a current tip or snapshot.
