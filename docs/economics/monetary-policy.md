# Monetary Policy

## Selected successor policy

[ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md) defines the
candidate economic rules for a fresh commercial V2 genesis. They still
require implementation, independent review and qualification. A test
network, a restored directory and a V1 upgrade cannot trigger this grant.
The [reference specification](../spec/genesis-funding.md) fixes the
isolated profile. Its [worked cases](../spec/genesis-funding-vectors.md)
include capacity refusal and the separate treatment of prior claims.

| Quantity | Selected limit |
| --- | --- |
| Genesis | Exactly 24,000,000 NODO, including all restricted principal |
| Network reserves | 12,000,000 for protection and 9,600,000 for validator service, both without spending keys |
| Creator | 1,200,000 locked for four years, then 7,300 daily installments over at least twenty years |
| Bootstrap operators | 1,197,600 locked as stake and 2,400 liquid for initial operations |
| Treasury at genesis | Zero |
| Annual authorization | 3% of genesis in year one, falling 0.25 percentage points each year to 0.50% from year eleven |
| Budget split | 50% protection, 40% validator duties, 10% treasury |
| Charged fees | Fully burned |

The [annual table](../spec/adr-0020-genesis-and-monetary-policy.md#annual-authorization)
sets a ceiling on combined rewards and treasury funding. In year one,
360,000 NODO of verified protection and 288,000 of consensus duties
could come entirely from reserves. Up to 72,000 could be newly issued for
approved treasury needs. As an accounting upper bound with all ceilings
used, no burns and year-one commitments fully settled, total supply is
**24,072,000** and the two reserves hold **20,952,000**. Excluded duties,
gaps and rounding can leave more principal. The creator would still
have zero released.

After a service reserve runs out, the same budget can fund qualified
service through fresh issuance. The long-term combined annual ceiling is
120,000 NODO. A year has 31,536,000 seconds of authenticated protocol time.
The creator and founding principal locks use a separate progress limit
to prevent a single large release after a halt. The [creator release test](../spec/adr-0020-genesis-and-monetary-policy.md#creator-release-schedule)
can defer an installment indefinitely when active stake is too low.
Unused service allowances expire.
Protocol funding requires no market price, external customer or promised
return. [Merchants](../spec/adr-0021-everyday-payments.md) can quote a
price privately. The approved native amount remains exact in raw NODO
units. No trade, refund or application can replenish a burned fee, spend
restricted principal or enlarge these budgets. See the
[supply audit](coin-lots.md#successor-genesis-and-reserve-audit).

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
historical staking events and account roots for the amount conversion.
The [lot ledger](coin-lots.md) changes the state commitment separately.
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

Starting with the first block of a `nodo/0.18` history, a transaction
must offer at least `fee_base + base_fee_per_unit * resource_units` raw
units. The [meter](../spec/adr-0009-resource-fees.md) derives units from
the executed transaction and its receipt. The committed parent supplies
the congestion inputs and the governance decision effective for the child.
The CLI can calculate the minimum for the next block. A later change in
price may invalidate that offer.

The entire offer, including overpayment, is burned. A successful block
debits each sender once, credits neither the validator pool nor the
treasury, and reduces supply by the sum of those fees. The
[artifact check](../../src/node/FeeBurnValidation.hpp) binds the unique
fee burn to the height, epoch, source, amount and supply delta. Voluntary
burns are accounted for separately. A rejected preview publishes no debit,
burn or reward. The [V1 verifier](../protocol/v1-verification.md) also
checks the remaining live lots against issuance and cumulative burns.

The explicit `nodo/0.13` historical reader preserves the old aggregate
split of 50% to the validator pool, 30% to the treasury and the remainder
to burns, including rounding. It cannot select the policy for a current
block. The [wire boundary](../spec/adr-0016-runtime-binary-profile.md#metered-blocks-and-receipts)
requires a separate data directory for the current profile.

## Emission principle

### Development validator rewards

[EpochEmissionPolicy](../../src/economics/EpochEmissionPolicy.cpp)
uses a target of 400 basis points divided across 365 assumed epochs and
a 100 NODO zero-supply bootstrap cap. Development validator epochs span
43,200 blocks. [ControlledIssuance](../../include/node/ControlledIssuance.hpp)
uses a separate 525,600-block window. These counts do not enforce a
calendar year. Actual issuance depends on settlement and work records.
See [staking and rewards](staking-rewards-and-penalties.md).

### Authorized protection budget in the proposed successor

[ADR 0018](../spec/adr-0018-cooperative-protection.md) defines the
allocation rules for [Proof of Protection](../overview/proof-of-protection.md).
Each work interval has a maximum budget within the protection allocation.
Cooperative protection includes any eligible archival service.
Its budget, consensus and other allocations share one overall limit.
An accepted proof
can earn credit once across all services. Each payment records reserve
debits and any authorized new issuance separately. Neither fee burns nor
treasury balances authorize extra issuance.

Bind each interval to the policy and budget that applied when the work
occurred. Keep enough headroom for unresolved shares across epoch and
upgrade boundaries. Pending shares do not increase circulating supply.
Account separately for base credits and later redistribution supplements.
Every settled base amount counts toward the recipient's final share.
Credit only the difference once all overlapping cycles are resolved.
Apply the specified integer rounding without awarding a residual to
the last beneficiary. Unallocated budget expires. No future interval
can claim it or draw again on an earlier authorization.

The [work scheduler](../spec/adr-0019-protection-work.md#from-a-finalized-block-to-a-paid-service)
can shift future assignments and weights toward overdue audits, missing
replicas or proof backlogs. Use finalized evidence and versioned limits.
The five services share one protection pool. They have no fixed entitlement
to a percentage of issuance. Unused capacity and waiting time earn zero.
An aggregate proof retains the identities of its component tasks, so
the same execution cannot earn an additional credit through aggregation.

The reference [budget split](../../include/economics/ProtectionWorkType.hpp)
reserves at least 60% for consensus and its
[implementation](../../src/economics/ProtectionWorkType.cpp) allocates
zero to useful compute. Both settings apply only to the reference model.
The successor requires its own versioned allocation and work rules. The
[archival calculator](../../src/economics/ArchivalRewardSchedule.cpp)
alone cannot authorize issuance. Verify each assignment and outcome
against finalized evidence first.

## Supply audit

Initial supply includes liquid allocations and the exact principal of
each distinct genesis stake lot. Issuance increases live supply. Fees,
voluntary burns, rejected deposits and effective slashes decrease it. A slash consumes at
most the available principal. The burn uses the evidence ID, offense
key, execution height and amount actually debited from the lots.

[MonetaryLots](../../src/node/MonetaryLots.cpp) reconstructs the supply
from the original funding, reward records and burns. It accumulates issued
and destroyed units in unsigned 128-bit counters while enforcing the
`Amount` range on live supply. [Stake verification](../../src/node/StakeBacking.cpp)
also checks the sum of liquid accounts, locked principal and open proposal
deposits at each finalized height. The account sum includes the treasury.
[The audit equation](coin-lots.md#audit-rule) describes the treatment of
pending fees and the separate check on each original stake.

## Open work

The development emission policy still differs from the genesis issuance
schedule in [Protocol V1](../spec/protocol-v1.md). V1 retains its finite
schedule to treasury. [Roadmap phases 6 and 7](../roadmap.md) cover both
profiles separately, including successor allocation, release timing,
historical penalty liability, receipt audits and treasury restrictions.
