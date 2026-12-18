# Threat Model

This is a review checklist. See the [security model](security-model.md) for current controls and their limits.

## Network threats

- malformed peer messages
- peer spam
- transaction flooding
- vote flooding
- invalid block gossip
- eclipse attack
- peer-table poisoning
- replayed messages
- delayed or withheld messages
- connection-slot exhaustion.

## Consensus threats

- double signing
- conflicting votes
- invalid proposals
- proposer equivocation
- validator-set confusion
- stale quorum evidence
- restart/recovery divergence
- forged or malformed quorum certificates
- PREVOTE weight affecting a lock before signature verification
- valid votes in different steps classified as a conflict
- stalled idle heights and blocked evidence inclusion.

## Storage threats

- corrupted manifest
- missing finalized block
- reordered fields
- duplicate fields
- storage schema downgrade
- partial file write
- inconsistent publication of the artifact, manifest and recovery records
- tampered runtime snapshot
- malformed persistent mempool entry.

## Economic threats

- balance without origin
- fake reward work
- duplicate reward evidence
- double spend of coin lots
- unauthorized emission
- penalty applied twice
- treasury spend without valid approval
- treasury debit and credit targeting the same account
- unreconciled slashing burns.

## Governance threats

- duplicate votes
- invalid vote weight
- expired proposal execution
- replayed execution
- forged decision record
- parameter changes outside safe limits
- historical validation using a different fee from live execution.

## Out of scope today

The current repository does not yet claim production defense against nation-state actors, fully permissionless mainnet economics, or real-value custody risk.
