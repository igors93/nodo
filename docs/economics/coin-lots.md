# Coin Lots and Ledger

## Current runtime

The `nodo/0.18` development profile commits a mandatory `coin_lots`
domain alongside accounts and the other [execution domains](../protocol/transactions-and-state.md#state-transition).
[MonetaryLots](../../src/node/MonetaryLots.cpp) starts from the genesis
allocation and records signed user transactions, epoch reward evidence,
deposit decisions and effective slashes. Replaying these events reconstructs
each owner's spendable lots, consumed IDs, balances, nonces and obligations.
A balance by itself cannot authorize a debit.

## Locked stake at genesis

The [genesis ceremony](../operations/networks-and-data-directory.md#testnet-candidate-genesis-ceremony)
assigns a distinct locked lot to each validator. Its ID binds the owner,
original validator and amount. A duplicate ID, missing allocation, owner
mismatch or stake below the minimum invalidates genesis. Each positive
liquid allocation gets a separate ID derived from the genesis ID and
account. The treasury allocation is reserved for approved spending.

For example, an owner with 2,000,000 liquid units and two stakes of
1,000,000 units contributes 4,000,000 to initial supply. Only 2,000,000
are available for transfers. Each stake backs its own validator.

## Coin lot lifecycle

A transfer may name up to 128 strictly increasing, nonzero lot IDs in
its signed payload. Every named input must exist, belong to the sender
and remain unspent. The entire list is consumed. If it falls short, the
transfer fails even when other lots would cover the difference.

For a debit without named inputs the runtime takes the sender's largest
lots first, breaking ties by ascending ID. Selection stops when the debit
is covered or the [eight-input limit](../../include/core/TransactionTypePolicy.hpp)
is reached. Insufficient funds within this limit reject the operation.
Replay uses the same rule. The meter reserves the declared input count
or the full automatic window, plus two output slots. This keeps the charge
reproducible from the signed transaction even when change is zero.
For example, paying 70 units plus a fee of 5
from lots of 60 and 40 consumes both inputs and creates 25 in change.

| Movement | Development accounting |
| --- | --- |
| Transfer | Output 0 pays the recipient. Output 1 returns positive change. Consumed IDs retain the spending transaction ID. |
| Fee or voluntary burn | The signed debit funds the fee. Settlement burns the full fee total once. A voluntary burn has its own record. |
| Stake and withdrawal | Registration, deposit and top-up each reserve the transaction ID for one stake. Unlocking leaves principal locked. Withdrawal returns released principal with any change. |
| Proposal | A positive deposit is reserved at output 0. Approval refunds the original owner at output 2. Rejection burns the deposit. |
| Treasury payment | Execution draws once from the reserved allocation and creates output 0 for the approved recipient. It must match the proposal, amount and execution height. |
| Epoch reward | The ledger derives the distribution from the parent supply and canonical epoch records. Each credit uses its deterministic reward ID. |
| Slash | The ledger subtracts the actual principal burned and checks it against stake movements and burn history. |

The development [proposal builder](../../src/core/TransactionBuilder.cpp)
signs a deposit of one raw unit in addition to the fee. A signed proposal
can commit a larger amount. V1 uses the minimum from its own historical
parameters.

Transaction output IDs use `H("LOT", transaction_id || u32(index))`.
A spent or reserved ID cannot fund a new output. A rejected transition
discards its tentative account and domain changes.

## Audit rule

[Execution](../../src/node/ProtocolTransactionDomainExecutor.cpp)
compares the derived account root and balance sum after each transaction.
During execution, collected fees remain a separate pending amount until
the fee burn. At a finalized height both sides must satisfy

```text
genesis supply + issued rewards - all burns
    = ordinary liquid balances + remaining treasury
    + active stake + pending activation + unbonding stake
    + undecided proposal deposits
```

The treasury appears once in the account sum. Each stake's original
principal equals locked plus withdrawn plus slashed principal. A matching
aggregate cannot excuse an incorrect owner, nonce or proposal payment.
[Pipeline tests](../../tests/node/MonetaryLotsPipelineTests.cpp) exercise
these checks through voting, finalization, peer import, reload and
[checkpoint installation](../development/sync-pruning-snapshots.md#bootstrap-from-a-checkpoint).

## Successor genesis and reserve audit

For [ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md), distinguish
restricted native holdings by purpose and origin. The service reserves
have no spendable address. The creator lock has a fixed future beneficiary.
The initial validator principal has individual owners. Reject overlapping
IDs, missing principal and any extra allocation even if the total matches.
At every finalized height independently reproduce the following identity.

```text
24,000,000 NODO + cumulative fresh issuance - all burns
    = ordinary liquid balances + treasury + all locked validator principal
    + proposal deposits + custody bonds + native backing of VM balances
    + remaining protection reserve + remaining validator service reserve
    + remaining creator lock
```

Use raw units throughout and count each holding in one category only.
Include inactive, pending and unbonding stake and restricted exit balances.
Count effective slashes once among burns. A VM claim is already backed
by the execution reserve. Pending budgets and fractional obligations
encumber backing without adding to supply.

For each service, reconcile initial principal with outstanding principal
plus all reserve debits. Prove that each settled credit equals its reserve
debit plus any separately authorized mint. Require a single receipt binding
both sources to that payment. A treasury spend consumes treasury lots.
For the creator, reconcile outstanding principal plus cumulative releases
to 1,200,000 NODO even after transfers or burns of released lots.
An installment consumes existing principal and can never create issuance.
Restore all source totals, time and release cursors, lot links, pending
credits and consumed IDs from checkpoints. Compare them with full replay.

## Cooperative protection credits in the proposed successor

Under [ADR 0018](../spec/adr-0018-cooperative-protection.md), an estimate
for a running cycle creates no coin lot, balance, stake or treasury claim.
An incomplete hour therefore requires no debit or burn. The ledger
distinguishes a completed cycle's base credit from a later supplement
for redistributed shares. The supplement excludes the base already
credited for the same work.

Each positive credit must identify the beneficiary, original interval
allocations, governing rules and unique settlement authorization.
The ledger must reject duplicate credits even when evidence is presented
in a different batch. A recipient with no prior lots must be able to
receive a first credit. A zero payment creates no lot.

Replay must reconstruct eligibility and amounts from the committed work
history, match credits to the [service budget](monetary-policy.md#emission-principle)
and reconcile the resulting owner balances and supply. Recovery and
checkpoint import must preserve both pending cycles and consumed
authorizations. The development validator reward bundle remains specific
to its original execution profile.

## Profile boundaries

The `nodo/0.13` historical reader preserves its original seven domains
and fee policy. Its typed projection cannot supply missing lot history.
Older development histories require their matching binaries. See
[storage compatibility](../architecture/storage-and-reload.md#storage-schema).

[Protocol V1](../spec/state-transitions-v1.md) uses its own authenticated
lot leaves, explicit inputs, scheduled treasury issuance and permanent
spent or burned rows. The [V1 audit](../../src/consensus/V1ExecutionState.cpp)
checks balances, stake assignments, deposits and treasury payments against
those leaves. Execution also checks the original allocations and issuance
against the pinned genesis. These codecs and policies are separate from
the development event log.

[Keyed rows](../architecture/incremental-state-commitment.md) retain event
frames, signed orders, live balances and spent IDs. A new transaction
updates only changed paths. The 0.17 object remains available for small
archives and the [pinned projection](../development/commitment-migration.md). Item 6.3 covers historical liability and jail
expiry, 6.10 covers independent checks of effective slashes against every
receipt and lot, and 7.7 covers treasury destination policy and end-to-end
spending tests.
