# Treasury Policy

The development node credits the `treasury-protocol-account` with the
treasury share of [transaction fees](../economics/economics-overview.md).
A successful [governance vote](../governance/governance-overview.md)
queues a spend. Its earliest execution height is the decision height
plus the network's `treasuryTimelockBlocks`.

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
The recipient checks also lack a reserved-account exclusion. If the
recipient equals the treasury, the credit can overwrite the debit.
[Roadmap 7.5 and 7.7](../roadmap.md) track these gaps. This development
path is unsuitable for custody of real funds.
