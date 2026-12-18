# Monetary Policy

## Development policy

[RuntimeMonetaryValidation](../../src/node/RuntimeMonetaryValidation.cpp)
selects `MonetaryPolicy::localnetDefault`. Epoch settlement uses
`EpochEmissionPolicy::developmentDefaultPolicy`. Selecting
`testnet-candidate` does not install a separate production monetary
schedule.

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
