# ADR 0001: Stake-proportional validator voting weight

**Status.** Accepted for v1. The development registry introduced linear
weight in `nodo/0.2`. [ValidatorRegistry](../../src/core/ValidatorRegistry.cpp)
computes eligible weight. Since `nodo/0.16` the development
[genesis](adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
commits a distinct locked allocation for each validator. The
[live staking path](../economics/staking-rewards-and-penalties.md)
retains lot identity through stake changes and key rotations.

## Threat and decision

An adversary can create any number of validator keys, divide its locked stake
among them, and coordinate all votes. Key count is therefore not an economic
resource. A safe weight rule must preserve the adversary's aggregate voting
weight under every partition of its stake, subject to one stake unit backing
at most one validator at a time.

For eligible validator `i`, set `weight_i = locked_active_stake_i` in raw
units (1 NODO = 100000000). Set `W = sum(weight_i)` over the active set,
using checked arithmetic. Reject any state for which an individual stake or
the aggregate cannot be represented. The quorum and proposer algorithms use
these exact weights from the validator-set snapshot at the relevant height.
Stake must be authenticated by the canonical state transition, be locked and
slashable, and be allocated exactly once. Genesis stake has the same backing
requirement. [V1 execution](state-transitions-v1.md#initial-state-and-invariants)
binds one self-owned position per registered ID, with unique lot links.
Only activated units of that position count. Pending additions and
unselected positions have no independent voting right. Entry requires at least 0.01 NODO in the current development
runtime; v1 commits its minimum in genesis. Increasing the minimum only
increases the cost of extra identities; it does not substitute for the linear
rule.

For a partition `S = s_1 + ... + s_k`, the attacker's total is exactly
`sum(weight(s_i)) = S` for eligible parts. Parts below the minimum contribute
zero, so splitting cannot increase voting power. If the honest set owns `H`
active units, the attacker's fraction is at most `S/(S+H)`. The familiar
less-than-one-third Byzantine assumption is thus stated in **locked stake
weight**, not validator count. A party with enough stake can still dominate;
the protocol does not promise a wealth-distribution property.

## Rejected alternatives

- `floor(sqrt(stake))`, logarithms, equal votes per key, and fixed or soft
  per-validator weight caps reward splitting. With `m = 1,000,000` raw units,
  one key holding `100m` has square-root weight 10,000, while 100 keys holding
  `m` each have aggregate weight 100,000.
- A naive top-K active-set cap also rewards splitting even with linear
  weights. With two seats, 100 attacker units and one honest unit give the
  attacker 100/101 of voting weight. Dividing the 100 into two 50-unit keys
  displaces the honest key and yields 100% of selected weight. V1 therefore
  has no top-K cap. Its [active-set bound](#membership-bound) follows from
  stake backing and never chooses between eligible validators.
- A higher minimum stake alone does not prevent a well-funded attacker from
  creating many identities. Identity attestation would add a trusted
  admission authority and would not prove unique economic ownership.

## Membership bound

V1 objects hold at most 9,619 members
([ADR 0008](adr-0008-canonical-binary.md#size-limits)). The bound comes from
backing. Let `M` be `min_validator_stake` and `S` the genesis allocation plus
all scheduled issuance. Every entry of a selected set weighs at least `M`,
and each unit of weight is backed by a distinct live staked unit. Live supply
never exceeds `S`. A set therefore has at most `floor(S/M)` members, however
stake is split. Genesis is valid only if `floor(S/M) <= 9619`. Both values are
immutable in V1, so no later block can break the bound.

Splitting stake cannot displace another validator, because no eligible
validator is ever left out. The price is a floor on `M` of slightly more than
1/9620 of the maximum supply. A network that needs more or smaller validators
requires another certificate format in a new protocol version.

## Consequences and verification

The current development registry uses one weight per stored stake raw unit,
requires 0.01 NODO per eligible validator, rejects aggregate `u64` overflow,
and rejects individual stake above the [development monetary limit](../economics/monetary-policy.md#monetary-values-and-historical-data). Registration,
activation, unjailing, stake update and key rotation reject and roll back
invalid updates. See the [version sources](../protocol/protocol-overview.md#which-version-runs)
for current compatibility rules. Regression tests
partition stake across keys, compare quorum thresholds and historical weight
snapshots, and test the minimum and overflow boundary.

Production qualification still requires independent review of dynamic
validator sets, the complete lot ledger, quorum safety and proposer fairness.
Those rules are required before production.
