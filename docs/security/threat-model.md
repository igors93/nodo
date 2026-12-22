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

## Payment and privacy review

The [payment](../spec/adr-0021-everyday-payments.md) and
[privacy](../spec/adr-0022-privacy.md) decisions add the following
qualification requirements for clients and operators.

| Risk | Required evidence |
| --- | --- |
| A substituted request changes the payee, network or amount | Independent issuer verification and an exact signer display prevent approval of altered terms. Parsing a link has no network or spending side effects. |
| A merchant acts on a false or incomplete notification | Verify the actual recipient credit in one authenticated finalized block. Keep missing, stale and pruned evidence unresolved. |
| A receipt or restored register triggers a second delivery | Persist the unique order match and fulfillment identity. Reconcile external delivery and refunds after every interrupted step. |
| Public evidence reveals more than the intended transaction | Export a selected receipt with a disclosure preview. Demonstrate that contacts, order details and unrelated wallet records stay local. Explain residual ledger linkage. |
| A provider or operator correlates queries and identities | Test provider consent, route templates, bounded local counters, disabled telemetry, reviewed support copies and aggregate publication. Preserve original signed evidence. |
| A spending key crosses into a worker or register | Test role separation, recovery, disconnection and authorization on the actual device. |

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
| A failed job is relabeled or a helper confirms its own repair | Require fresh independent evidence for a new round. Keep one consumption key. Separate the worker, destination and checker under [ADR 0023](../spec/adr-0023-hybrid-archival.md). |
| A faulty service verifier or false incident report disrupts unrelated work | Require dedicated scoped approval, independent validation of the pause, prequalified fallback and preserved historical settlement. Test progress of unrelated services and transfers. |
| Old rules become unavailable or an archive supplies unsafe executables | Rehearse [offline restoration](../spec/protocol-archive.md) from independent sources. Verify provenance, rebuild in isolation and prohibit automatic execution. |
| A remote audit report interrupts consensus | Treat an unverified report as a request for independent review. Only the established local certified-divergence procedure may raise its signing barrier. |
| Withheld proofs or selective exits divert provisional shares | Staggered sessions and related identities cannot manufacture demand, move rewards across intervals or invalidate completed hours. Measure censorship and review the redistribution incentives. |
| Clock jumps, restarts or a protocol upgrade change eligibility | Reconstructed coverage and deadline decisions match the original signed records on both sides of each boundary. |
| Offline credit or rounding creates duplicate money | An independent auditor reconciles each basic share, supplement, unpaid amount, fractional obligation and monetary lot. |
| Tasks exceed the operator's limits or access spending keys | Device tests demonstrate opt-in execution, enforced limits, immediate stop and separation of task credentials from wallet and validator keys. |

## Successor genesis and funding review

[ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md) requires
independent checks even when a single author prepares the public file.

| Risk | Required evidence |
| --- | --- |
| Substituted beneficiary or common control of founding operators | Verify the approved manifest, wallet proof, operator records, ownership review and exact independent rebuild. Check stake concentration beyond public key counts. |
| A reserve becomes spendable through an alternate path | Demonstrate that only verified native service settlement can consume the matching principal across governance, VM, emergency, upgrade and recovery paths. |
| Early unlock or duplicate installment | Reproduce the clock and prior payments from finalized history. Check missed days, stake contraction, both epoch snapshots, imports and immutable beneficiary. |
| A payment uses two sources for the same unit | Reconcile principal debits, fresh mint, fractions, expired limits and all lots against supply. Test the last reserve unit under concurrent obligations. |
| Voting power or liquid balances concentrate after release | Measure accumulated releases, validator exits and related ownership against actual stake and liquid supply. A release threshold cannot constrain later transfers. |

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
