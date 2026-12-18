# Governance Vote Evidence

## Transaction authorization

A `GOVERNANCE_VOTE` is an Ed25519 account transaction. The vote payload
names a proposal, validator and choice. The transaction target must
match the proposal ID. The [executor](../../src/node/ProtocolTransactionDomainExecutor.cpp)
checks that the validator is eligible and the sender is its registered
owner. If the owner is empty it requires the validator address itself.

For [CLI voting](../../src/app/CommandLineInterface.cpp), supply the
validator address with `--validator` and explicitly select the funded
owner's Ed25519 key with `--key-id`. The default `local-validator`
normally holds a BLS consensus key, which cannot sign an account transaction.
The [default localnet keys](../security/key-management.md) also lack
the genesis validator's owner key.

## Recorded vote and tally

[GovernanceExecutor](../../src/node/GovernanceExecutor.cpp) accepts one
vote per validator within the [voting window](governance-overview.md).
It stores the choice, weight, height, timestamp and transaction ID. The
weight comes from the current registry and must be positive and at most
the total eligible weight recorded at submission. The node does not
freeze the individual weights or identities at submission.

Quorum compares the sum of YES, NO and ABSTAIN weights to the recorded
total. Approval requires positive YES plus NO weight and compares YES
to that sum. Both comparisons accept equality at the proposal's ratio.
These rules differ from the [consensus quorum](../protocol/consensus.md#quorum-rule).

## Derived evidence

For [treasury lifecycle verification](lifecycle-audit.md), the builder
derives a [vote proof](../../src/economics/GovernanceVoteProof.cpp) by
hashing the proposal ID, validator address, choice, weight, cast height
and policy version. The vote record references the transaction ID.
Checking this hash verifies consistency of the derived record. To check
the sender signature and authorization, replay the signed transaction
against the corresponding account and validator state.
