# Treasury Execution Evidence

The block pipeline snapshots governance statuses before execution.
[TreasuryExecutionEvidenceBuilder](../../src/node/TreasuryExecutionEvidenceBuilder.cpp)
compares them with the resulting statuses and considers proposals that
became `EXECUTED` during the block.

For a treasury spend the builder reconstructs the
[decided lifecycle](../governance/lifecycle-audit.md), derives the
approval and reruns the [spending policy](treasury-policy.md). It skips
entries for which it cannot build a decision, obtain approval or
validate the spend. The evidence ID hashes the proposal ID bytes under
`TREASURY/EVIDENCE-ID`. Each entry carries the proposal, approval, policy,
pre-spend treasury account, execution height and time, epoch spending
input, spend record and governance approval context.

## Finalized section

[FinalizedTreasurySectionValidator](../../src/node/FinalizedTreasurySectionValidator.cpp)
accepts an empty section. For nonempty sections it checks evidence
validity, governance context, matching counts and corresponding spend
IDs. Spend records alone fail validation. These section checks cannot
establish completeness or conservation of account balances on their own.

See the [execution tests](../../tests/node/TreasuryGovernanceExecutionE2ETests.cpp)
and [section tests](../../tests/node/FinalizedTreasurySectionTests.cpp)
for examples of the two paths.
