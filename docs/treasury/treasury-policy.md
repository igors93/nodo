# Treasury Policy

The development node reserves the genesis allocation of
`treasury-protocol-account` for approved spending. Metered blocks burn
[transaction fees](../economics/monetary-policy.md#fees) in full. Only
the historical fee split credits the treasury from fees.
A successful [governance vote](../governance/governance-overview.md)
queues a spend. Its earliest execution height is the decision height
plus the network's `treasuryTimelockBlocks`.

## Protection and treasury accounting

[Protocol V1](../spec/protocol-v1.md) directs scheduled issuance to the
treasury. In the development runtime,
[ProtectionTreasury](../../src/node/ProtectionTreasury.cpp) builds a
plan from the genesis allocation and validator reward data. A planned
grant alone authorizes neither a spend nor a mint.

The [cooperative protection proposal](../spec/adr-0018-cooperative-protection.md)
uses a distinct authorization within the issuance limit. When an hour
is incomplete, its provisional share stays within the original interval
for eligible peers. If none qualify, the share expires unissued. Neither
outcome moves treasury funds.

## Spending path

1. A `GOVERNANCE_EXECUTE` transaction identifies the queued proposal.
   [ProtocolTransactionDomainExecutor](../../src/node/ProtocolTransactionDomainExecutor.cpp)
   rebuilds the decision and requests approval through the
   [governance bridge](../../src/economics/GovernanceApprovalBridge.cpp).
2. [GovernanceExecutor](../../src/node/GovernanceExecutor.cpp) checks the
   queued state and timing. [TreasurySpendValidator](../../src/economics/TreasurySpendValidator.cpp)
   checks the approval, policy, balance, amount and per-proposal and
   cumulative per-epoch limits.
3. The executor writes the treasury debit and recipient credit and
   records execution. The block pipeline builds [execution evidence](treasury-execution-evidence.md).

## Limits

Execution and evidence construction supply an unlocked treasury and
`DefenseModeState::INACTIVE`. Tests of a locked account or active defense
mode in the validator alone cannot demonstrate a live emergency freeze.
The spend validator and [lot ledger](../../src/node/MonetaryLots.cpp)
reject payments back to the treasury. Complete recipient restrictions
for other reserved addresses and independent balance checks across
admission, execution and import remain open.
[Roadmap 7.5 and 7.7](../roadmap.md) track these gaps. This development
path is unsuitable for custody of real funds.
