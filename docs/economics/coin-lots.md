# Coin Lots and Ledger

## Current runtime

The live node updates account balances and nonces. It records ordered
ledger entries and commits the account view with the
[protocol domains](../protocol/transactions-and-state.md#state-transition).
A record's inclusion in a block proves the bytes included at that position.
It cannot by itself prove that a particular unspent lot backs a balance.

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
mandatory lot ledger. Reload and snapshot checks cannot establish
per-lot conservation from these domains alone.

## Validation goals

[Protocol V1](../spec/protocol-v1.md) requires traceable creation,
ownership, spending, locking, release and retirement of lots. A live lot
must count once toward supply. A locked lot cannot back two validators.
The remaining work covers genesis allocations, transfer inputs, change,
fee burns, staking, penalties, issuance, governance deposits and treasury
flows. See [roadmap 3.16, 3.18 and 6.7](../roadmap.md).

## Audit rule

Reconcile live lots with account, stake and treasury balances and compare
their total with genesis plus minting less burns. This is a production
acceptance criterion. Current account and supply reports alone do not
certify it.
