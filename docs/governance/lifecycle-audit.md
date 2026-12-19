# Governance Lifecycle Audit

[GovernanceArtifactValidator](../../src/node/GovernanceArtifactValidator.cpp)
checks stored policy and guards, replays the block and compares the
governance summary, including proposal counts and the state digest.

## Local audit

The [CLI](../../src/app/CommandLineInterface.cpp) loads the data directory
and runs `ChainAuditor::auditLoadedRuntime` for `governance audit`.
It checks proposal and tally IDs and rebuilds eligible treasury
lifecycles from the replayed governance state. The reported proposal
count can exceed the number of verified lifecycle records.

[GovernanceLifecycleRecordBuilder](../../src/node/GovernanceLifecycleRecordBuilder.cpp)
builds decision records for approved or rejected treasury spends. It
skips undecided proposals, expirations for lack of quorum, text and
parameter changes. The audit adds an execution transition for executed
spends and calls [GovernanceLifecycleVerifier](../../src/economics/GovernanceLifecycleVerifier.cpp).

## Versioned treasury evidence

Historical proposals (kind `297`) keep the `nodo-treasury-governance-v1`
policy, the original purpose and the transition IDs derived from the
length-prefixed step names. Verify the original decision and evidence
against the historical state before computing a migration preview.
An audit that spans a future activation must replay the original profile
for each historical decision.

Typed proposals (kind `321`) use `nodo-treasury-governance-v2` and the
fixed treasury action identifier. Compute seven hashes using
`H("GOVERNANCE/TRANSITION-ID", proposalId[32] || u8(i))` for
`i = 1..7` and sort all seven by unsigned bytes. Reject duplicates.
Assign the sorted IDs in order to submission, review, voting, tally,
decision, approval and execution. The first five apply even when a
proposal is rejected. Reserving the last two IDs up front keeps the
decision unchanged at execution and gives same-height transitions
strictly increasing IDs. [The regression tests](../../tests/node/GovernancePresentationTests.cpp)
include independent hash vectors for both policies.

## Limits of the evidence

The builder reconstructs the proposal, [vote evidence](vote-evidence.md),
vote-set audit, tally, decision and transitions. For the economics
verifier it derives an absolute quorum and an approval threshold in
basis points from the observed tally and decision flags. This policy
reproduces that outcome. It cannot independently establish the original
threshold fractions or the opening electorate.

The [approval bridge](../../src/economics/GovernanceApprovalBridge.cpp)
uses the verified decision to produce a treasury approval. See
[treasury execution evidence](../treasury/treasury-execution-evidence.md)
for the separate checks on the resulting spend.
