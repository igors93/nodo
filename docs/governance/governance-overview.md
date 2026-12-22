# Governance Overview

The development node processes governance through signed transactions.
[ProtocolTransactionDomainExecutor](../../src/node/ProtocolTransactionDomainExecutor.cpp)
applies them in block order. The transaction ID of `GOVERNANCE_PROPOSE`
identifies the proposal and the sender is the proposer. The proposal
carries the voting delay, voting period, quorum and approval ratios.

## Voting and decision

[GovernanceExecutor](../../src/node/GovernanceExecutor.cpp) records total
eligible weight at submission. The first voting height is the submission
height plus the delay. The last is the first plus the period minus one.
Both ends are inclusive. Individual [votes and weights](vote-evidence.md)
use the registry at execution.

During block settlement the node advances governance to the next height
using the block timestamp. After voting ends, insufficient quorum yields
`EXPIRED` and insufficient approval with quorum yields `REJECTED`.
Approved proposals take one of three paths.

- **Text** records the motion commitment on chain and is marked `EXECUTED`.
  The author distributes the motion body separately. The CLI and RPC
  derive titles, descriptions and outcome text from typed data. Changing
  a display label leaves the transaction and governance state unchanged.
- **Parameter changes** are applied or queued until the effective height.
  The runtime reads the governed minimum fee, but some replay paths use
  the genesis fee. An execution record alone cannot show that every
  consumer applied the same value at the same height.
- **Treasury spending** enters `QUEUED_FOR_EXECUTION`. A later
  `GOVERNANCE_EXECUTE` transaction must satisfy the timelock and
  [spending policy](../treasury/treasury-policy.md).

## Successor limits

[ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md) keeps the
genesis allocation, service reserves and creator lock outside ordinary
parameter and spending proposals. No author, emergency signer, vote or
contract can appoint a reserve owner, redirect principal, accelerate the
grant, change its beneficiary or create a second grant. A treasury vote
is subject to the [successor limits](../treasury/treasury-policy.md#successor-treasury-limits).
A policy change for future budgets requires a versioned protocol review,
independent economic analysis and delayed activation. Preserve prior
commitments and the original lock through upgrades and recovery.

A [successor service pause](../spec/adr-0023-hybrid-archival.md#pause-one-faulty-verifier)
requires a dedicated decision signed by more than two thirds of frozen
voting weight from at least two qualified operators and finalized on
chain. It applies from the next height to a named verifier and its
dependent checks. A pause grants no spending, confiscation, upgrade or
restart authority. Restoring service requires a reviewed, delayed upgrade.
Preserve [offline verification material](../spec/protocol-archive.md)
for each release with its approval, cancellation and activation records.

## Scope

The [lifecycle audit](lifecycle-audit.md) reconstructs evidence for
decided treasury spends. The [V1 specification](../spec/protocol-v1.md)
sets a separate target for deposits, voting rules and policy activation.
[Roadmap Phase 7](../roadmap.md) tracks the opening electorate, thresholds,
parameter limits, propagation, historical replay and treasury controls.
