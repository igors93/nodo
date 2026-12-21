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

## Cooperative protection review

The [successor proposal](../spec/adr-0018-cooperative-protection.md)
requires independent checks before activation.

| Risk | Required evidence |
| --- | --- |
| Unfunded enrollment consumes verification capacity | Bounded admission and task queues preserve progress for consensus, ordinary transactions and a new participant with zero NODO. |
| Duplicate assignments, collusion or forged work | Independent replay accepts each authorized service once and rejects self-reports, replayed challenges and unsupported coverage. |
| Missing blocks or repeated execution inside a proof | Verify the exact assigned range, rule versions, intermediate commitments and unique coverage. Reject gaps, overlaps and reordered subproofs. |
| Redundancy or sampling mistaken for retention | Validate coding and distinct fragments, then recover the original committed bytes independently. Publication samples cannot authorize pruning. |
| Artificial demand consumes the protection budget | Reproduce assignment limits from finalized inputs. Test idle capacity, expiry, reassignment and simultaneous recovery requests without creating duplicate obligations. |
| A remote audit report interrupts consensus | Treat an unverified report as a request for independent review. Only the established local certified-divergence procedure may raise its signing barrier. |
| Withheld proofs or selective exits divert provisional shares | Staggered sessions and related identities cannot manufacture demand, move rewards across intervals or invalidate completed hours. Measure censorship and review the redistribution incentives. |
| Clock jumps, restarts or a protocol upgrade change eligibility | Reconstructed coverage and deadline decisions match the original signed records on both sides of each boundary. |
| Offline credit or rounding creates duplicate money | An independent auditor reconciles each basic share, supplement, unissued amount, fractional obligation and monetary lot. |
| Tasks exceed the operator's limits or access spending keys | Device tests demonstrate opt-in execution, enforced limits, immediate stop and separation of task credentials from wallet and validator keys. |

## Governance threats

- duplicate votes
- invalid vote weight
- expired proposal execution
- replayed execution
- forged decision record
- parameter changes outside safe limits
- historical validation using a different fee from live execution.

## Programmable V2 review scope

These are required test scenarios for [Phases 9A–9D](../roadmap.md).
Neither the development node nor V1 executes contracts.

| Threat | Required evidence |
| --- | --- |
| Engine divergence, host escape or unmetered work | Independent replay across architectures, bounded host capabilities, fuzzing and worst-case block measurements |
| Reentrant withdrawal, fee rounding or forged token events | Nested rollback tests and independent reserve, lot and supply reconciliation |
| Replay across signing domains or a substituted upgrade | Wrong-network vectors, boundary QC checks, unsupported-client halt and crash recovery |
| State exhaustion, withheld code or archival starvation | Recovery from verified history and proof deadlines under saturated VM, RPC and sync load |
| Contract control of native privileges | Negative calls against staking, slashing, protection rewards, governance, treasury and key access |

## Out of scope today

The current repository does not yet claim production defense against nation-state actors, fully permissionless mainnet economics, or real-value custody risk.
