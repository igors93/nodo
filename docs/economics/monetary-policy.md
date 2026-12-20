# Monetary Policy

## Development policy

[RuntimeMonetaryValidation](../../src/node/RuntimeMonetaryValidation.cpp)
selects `MonetaryPolicy::localnetDefault`. Epoch settlement uses
`EpochEmissionPolicy::developmentDefaultPolicy`. Selecting
`testnet-candidate` does not install a separate production monetary
schedule.

## Monetary values and historical data

One NODO equals 100,000,000 raw units. The development ledger stores an
[Amount](../../include/utils/Amount.hpp) as an unsigned 64-bit value in
the inclusive range 0 to 9,223,372,036,854,775,807. The upper bound preserves
the range of the original nonnegative signed fields. The high bit is
reserved. A historical negative value always fails decoding.

| Operation | Rule |
| --- | --- |
| Construct or convert | Check the sign and original width before narrowing. Whole NODO must fit after scaling. |
| Add or subtract | Check the available headroom or balance first. Reject overflow and overdraw. |
| Multiply and divide | Use the full unsigned 128-bit product of 64-bit operands. Reject zero divisors and out-of-range quotients. |
| Record a change | Use `AmountDelta::between(after, before)`. A negative change can debit a balance only through checked subtraction. |
| Decode text | Accept decimal digits without signs, whitespace, a fractional part or redundant leading zeros. Only `0` encodes zero. |
| Decode binary | Read eight big-endian bytes and check the monetary range before building an amount. |

The previous eight-byte representation of every valid amount is identical
to its new encoding. This preserves transaction and receipt commitments,
historical staking events and account roots. No storage migration is needed.
The separate [V1 verifier](../protocol/v1-verification.md) retains its
versioned unsigned wire rules. Its values are never narrowed through the
development amount codec.

A block checks gross issuance against the parent supply before subtracting
burns. A burn cannot mask an overflowing issuance. Across a whole epoch,
earlier burns may free capacity for later issuance. The report therefore
reconciles the signed change in supply with issuance less burns after
validating each block in order.

[Monetary regression tests](../getting-started/testing.md#monetary-arithmetic-checks)
cover individual balances, transfers, lots, fee rounding, aggregate limits,
historical encodings and restart.

## Fees

[FeeEconomics](../../src/node/FeeEconomics.cpp) computes the split on
the block's total fee in raw units.

| Destination | Calculation |
| --- | --- |
| Validator fee pool | Floor of 50% |
| Protocol treasury | Floor of 30% |
| Burn | Remaining amount, including rounding |

`ProtocolStateTransition::settleFees` credits the pool and treasury
accounts. Block finalization in `ProtocolTransactionDomainExecutor`
subtracts the fee burn from supply. Epoch distribution receives zero in
its collected-fees input. A pool credit alone does not pay an individual
validator.

## Emission principle

[EpochEmissionPolicy](../../src/economics/EpochEmissionPolicy.cpp)
uses a target of 400 basis points divided across 365 assumed epochs and
a 100 NODO zero-supply bootstrap cap. Development validator epochs span
43,200 blocks. [ControlledIssuance](../../include/node/ControlledIssuance.hpp)
uses a separate 525,600-block window. These counts do not enforce a
calendar year. Actual issuance depends on settlement and work records.
See [staking and rewards](staking-rewards-and-penalties.md).

## Supply audit

The target conservation equation is genesis supply plus minted coins
less voluntary, fee and effective penalty burns. Treasury movements and
ordinary transfers should conserve total supply. The current supply
delta includes fee and voluntary burns and issuance. The stake-slashing
transition does not feed an equivalent debit into supply. Account,
stake and live-lot reconciliation therefore remains essential.

## Open work

[Protocol V1](../spec/protocol-v1.md) specifies an exact genesis issuance
schedule and full fee burn. Its resource and fee calculator is a reference
implementation. Activation requires historical policy selection, bounded
work, independent supply checks, simulation and external review.
See [roadmap 3.12, 6.1–6.10 and 7.8](../roadmap.md).
