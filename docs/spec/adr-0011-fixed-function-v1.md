# ADR 0011: Fixed-function v1 without smart-contract execution

**Status.** Accepted for v1. The development runtime uses its own
[transaction and execution paths](../protocol/transactions-and-state.md).
The [V1 verifier](../protocol/v1-verification.md) applies the closed
registry during native execution and historical replay. Phase 3 still
requires production execution and storage before live activation.

## Decision

Nodo v1 is a fixed-function ledger for noncommercial qualification.
It forbids virtual machines, smart-contract deployment, arbitrary code
execution, scripts, programmable accounts and user-defined transitions.
The only user transactions are the 13 numbered types in protocol v1
section 4. The only governance actions are
the five numbered kinds in section 3. An unknown type, action, enum, field,
trailing byte or noncanonical payload is invalid. There is no reserved
"contract call" type, opaque extension, fallback handler or plugin registry.
Relayers, wallets and off-chain programs may construct and submit valid typed
transactions but gain no new on-chain authority by doing so.

This choice keeps the V1 state machine finite and reviewable. A VM would
add a separate consensus surface for instruction semantics, gas accounting,
storage growth and contract authority before the existing block, fee and
state rules are implemented. The v1 implementation therefore concentrates
review on staking, finality, governance and supply accounting.

The transaction `payload:bytes` is a length-delimited container for one exact
type-specific binary schema, not calldata. The `GOVERNANCE_PROPOSE`
`action:bytes` is likewise one exact action schema. Validators must decode the
entire payload, verify the type-specific amount and field rules, and re-encode
the same bytes before signature acceptance. No content in `title_hash`, text
proposals, network envelopes, peer records, transaction memo-like fields or
upgrade manifests can be interpreted as executable instructions under v1.
Governance `TEXT` has no state effect beyond its ordinary proposal lifecycle.
The [V1 user sequence](state-transitions-v1.md#user-sequence) assigns
all thirteen transactions their exact coin and queue writes. The deposit
remains a status 7 lot owned by the proposer until the mandatory decision.
Only approved non-TEXT actions can be executed, in body order.
Governance may change only the allowlisted v1 parameters, spend treasury
lots under its fixed rule, or schedule/cancel a future protocol version as
specified by [ADR 0010](adr-0010-protocol-upgrades.md). It cannot deploy or invoke code
under v1 or grant a new transaction type by parameter vote.

V1 state has only the thirteen tagged domains in protocol v1 section 3. There
is no contract account, storage namespace, code hash, code cache, call stack,
host function, event log or user-program-controlled privileged API. Every
state mutation is a deterministic effect of a named v1 transaction, accepted
evidence or required system transition. The proposer supplies data, never a
new execution procedure. Validators replay every effect and its receipt.
Unknown effects invalidate the block. Coin creation, burn, staking, slashing,
treasury use and governance cannot be delegated to an unmetered script or
off-chain operator.

The bounded v1 resource meter in [ADR 0009](adr-0009-resource-fees.md)
charges exact transaction/receipt bytes, signatures, coin-lot operations,
recorded effects, evidence and system transitions. Its 13 type surcharges
cover only those fixed handlers. There is no VM gas schedule, execution
refund, dynamic call cost or contract storage rent in v1. Adding one without
a version change would make independent validation and fee agreement
impossible. Every handler must have a bounded input, bounded state access and
deterministic output under the existing block, transaction and system-work
limits. The implementation must use the same dispatch and rejection rules
in mempool admission, block production, voting, replay, sync and import.

[V1FixedFunctionPolicy](../../src/consensus/V1FixedFunctionPolicy.cpp)
checks payload and action shapes and amount classes. The
[v1 codec](../../src/serialization/V1CanonicalCodec.cpp) invokes it for
encoding and decoding. Signature, state, governance and fee validation
remain separate requirements. Phase 3 must remove every permissive
fallback in live execution before v1 activation.

## Boundary with programmable V2

[ADR 0017](adr-0017-programmable-l1.md) requires programmable V2 for
commercial launch after V1 qualification. EVM compatibility is the preferred
candidate. Neither a parameter vote nor a new binary can enable it in V1.
A V1 header can commit to successor rules without authorizing V1 to execute
them. On an existing network, only the finalized schedule under ADR 0010
selects the version. Preserve historical V1 decoding, signatures, fees,
failure semantics, receipts and roots even on a V2-capable node.

Keep the [execution boundary](../architecture/programmable-l1.md#what-v1-must-preserve)
at the level of a complete versioned state transition. A new engine needs
separate schemas, deterministic metering, isolation, rollback semantics,
state and history proofs, migration vectors and independent review.
V1 clients must halt at an unsupported activation. No V1 object acquires
a second interpretation by being read on a newer node.
