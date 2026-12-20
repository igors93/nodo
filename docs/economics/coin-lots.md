# Coin Lots and Ledger

## Current runtime

The live node updates account balances and nonces. It records ordered
ledger entries and commits the account view with the
[protocol domains](../protocol/transactions-and-state.md#state-transition).
A record's inclusion in a block proves the bytes included at that position.
It cannot by itself prove that a particular unspent lot backs a balance.

## Locked stake at genesis

In the development [genesis ceremony](../operations/networks-and-data-directory.md#testnet-candidate-genesis-ceremony)
each validator receives one separately issued, locked lot. The amount
declared for the validator must equal the lot amount. The lot commits its
owner and the validator address derived from the BLS key. The validator
set starts with one unit of weight per locked raw unit. A duplicate ID,
mismatched field, absent lot or allocation below the minimum invalidates
the entire genesis.

Initial supply includes each locked lot once in addition to the liquid
allocations. For example, an owner with a liquid allocation of 2,000,000
units and two stakes of 1,000,000 units contributes 4,000,000 units to
initial supply. Only 2,000,000 are available for liquid transfers.
[Staking records](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
track the remaining locked amount separately from withdrawals and penalties.

## Coin lot lifecycle

The repository also contains a separate lot registry, ownership checks
and transfer planning. In
[StateTransitionPreview](../../src/core/StateTransitionPreview.cpp)
a caller can supply a working coin-lot registry. The preview can then
check transfer inputs and include the registry digest under `coin_lots`.
[Preview tests](../../tests/core/StateTransitionPreviewTests.cpp) explicitly
enable this mode.

[ProtocolStateTransition](../../src/node/ProtocolStateTransition.cpp)
does not enable that mode for normal execution. The domain list in
[ProtocolDomainCodec](../../src/node/ProtocolDomainCodec.cpp) omits a
mandatory ledger for liquid transfer lots. Stake commitments alone cannot
establish per-lot conservation across all account movements.

## Validation goals

[Protocol V1](../spec/protocol-v1.md) requires traceable creation,
ownership, spending, locking, release and retirement of lots. A live lot
must count once toward supply. A locked lot cannot back two validators.
A unified ledger must also trace liquid genesis allocations, transfer
inputs, change, fee burns, issuance, governance deposits and treasury
flows. See [roadmap 3.18 and 6.7](../roadmap.md).

## Audit rule

Reconcile live lots with account, stake and treasury balances and compare
their total with genesis plus minting less burns. This is a production
acceptance criterion. Current account and supply reports alone do not
certify it.
