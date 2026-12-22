# ADR 0019 — Work that protects Nodo

**Status.** Design direction for the successor network. The five services
below are research and implementation targets. None currently earns NODO.
[ADR 0018](adr-0018-cooperative-protection.md) governs complete hours
and payment. [ADR 0014](adr-0014-bounded-storage-and-proof-of-archival.md)
governs custody and recovery. This decision changes no V1 bytes, validator
duties, spending rights or deletion rules.

The [successor profile](cooperative-protection.md) fixes clock,
admission, evidence, funding and settlement for Phase 1. Its
[service catalogue](protection-services.md) specifies each underlying
need, renewal, cancellation, evidence predicate and limit. Use those
rules for conformance. The [evidence codecs](protection-evidence.md)
version the public inputs of replay ranges, proof aggregation, encoding
metadata, fragment recovery and sampling. Examples of larger ranges and candidate proof
systems below remain qualification work.

[ADR 0023](adr-0023-hybrid-archival.md) adds successor rules for
continuous custody, temporary assistance, independent checks and
selective suspension. Apply the existing service classes to eligible
[protocol packages](protocol-archive.md) under their own predicates.

## Decision

Keep the chain independently verifiable and recoverable as its history
grows. Finalized commitments identify data that the network may need
to check. Older data can need a custody check, repair or fresh audit even on a day with
no user transactions. Open a task only when it answers a specific need.
Stop issuing tasks once the need is covered.

The five services below are in engineering priority order. Priority
determines which capabilities to qualify first. Actual assignments depend
on current demand. Useful service to other networks remains a separate
future decision. No external customer or token price is an input.

## 1. Preserve history and demonstrate recovery

Assign custody of finalized segments, checkpoint data and historical
protocol packages to providers.
Challenge selected pieces using unpredictable, verifiable requests after
the commitment is fixed. Verify the response against the object, the
assigned operator, the challenge and its deadline. Schedule independent
retrieval of complete objects and compare their canonical bytes with the
original authenticated commitments.

Keep four questions separate.

| Question | Evidence to evaluate | Limit |
| --- | --- | --- |
| Could the provider answer this request? | Timely pieces and Merkle paths under a possession challenge | The paths authenticate those pieces only. |
| Can the data be recovered? | A reviewed proof of retrievability with explicit assumptions, plus independent restore drills | A proof alone does not measure delivery time to peers. |
| Does a requested replica exist? | Replica-specific evidence and operator independence checks | Addresses, copies of a hash and fragment counts cannot establish independent operators. |
| Did the provider sustain the obligation? | Scheduled proofs over time with defined coverage, misses and expiry | One successful response cannot establish an hour of service. |

Compare [possession, replication and spacetime proofs](https://docs.filecoin.io/protocol/proofs.md)
and [proofs of retrievability](https://hovav.net/ucsd/papers/sw13.html)
before selecting a scheme. Preserve the bonded custody rules separately
from the basic CPU path. Keep recovery evidence available independently
of a provider's eligibility for payment.

## 2. Reconstruct and repair missing data

When a finalized inventory shows a shortfall, assign the missing fragment
or replica and its destination. Authenticate the original segment and
encoding parameters. Collect distinct, valid fragments, reconstruct the
canonical bytes and check the original commitment. Have an independent
node retrieve and verify the repaired range before restoring it to
service. Record the repaired obligation
once. Returning an already published digest does not repair anything.

For example, a [Reed–Solomon code](https://www.rfc-editor.org/rfc/rfc5510.html)
could encode ten source fragments into sixteen. Any ten distinct, correct
fragments of that encoding suffice to reconstruct the source, allowing
six erasures. With nine, report insufficient data and seek another source.
Reject corrupt fragments before counting. Verify the encoding against
the original data before relying on it. Ten fragments held by one
operator still represent one operator. The example sets no network
parameters and grants no authority to delete bodies.

## 3. Audit finalized history continuously

Maintain a bounded queue of ranges due for independent replay. Give
priority to gaps in audit coverage, overdue ranges, restored segments,
checkpoint boundaries and rule transitions. Advance a persistent cursor
so older ranges cannot be starved by a busy tip. Reserve any independent
recheck explicitly. Repeating a successful range without a new reason
earns no additional units.

### Example assignment

A household computer accepts a range starting **after height 100,000**
and ending at **101,000 inclusive**. The task covers exactly 1,000 blocks.
These heights are illustrative. The protocol must support smaller ranges
that fit a modest CPU and bounded memory without a full local archive.

1. Verify the starting state and its link to finalized history. Use genesis
   or an independently trusted checkpoint and verified continuation to
   the start. A worker cannot choose an arbitrary opening balance or root.
   Fetch the bounded data and state witnesses necessary for this range.
2. For each increasing height, verify the parent link, header, signatures,
   historical validator set and finalization certificate. Select the exact
   codec, transaction rules and monetary parameters for that height.
3. Execute the ordered transactions and mandatory protocol operations.
   Check fees, burns, authorized issuance, lot ownership and consumption,
   locked funds, rewards, penalties, deposits and treasury transfers.
   Reconcile the resulting supply independently with the prior supply.
4. Compare receipts and state commitments at **each** height. At a
   checkpoint also check the snapshot, predecessor, archive commitment
   and continuation data. Do not let matching endpoints hide an omitted
   block or a different intermediate result.
5. Return the assigned bounds, authenticated input and output commitments,
   rule versions, coverage and independently checkable evidence. The
   evidence must identify the exact transitions it covers. A suffix says
   nothing about execution before its trusted starting point.

A mismatch triggers independent reproduction with the original inputs.
Keep missing input, failed local reads, invalid submissions and a locally
reproduced certified divergence distinct. A worker's report alone cannot
halt signing, reverse a finalized block or slash a participant. Route a
confirmed local discrepancy through the applicable
[certified block alarm](../operations/certified-block-alarms.md).
Neither finding a problem nor reporting success is a payment authority.

## 4. Prove and aggregate execution

Evaluate established validity proof systems such as SNARKs and STARKs
for bounded execution ranges. The [Ethereum validity proof overview](https://ethereum.org/en/developers/docs/scaling/zk-rollups/)
illustrates batch verification. Nodo has selected no proof system,
trusted setup or hardware minimum.

Bind the computation to its versioned program, network, assignment,
authenticated opening state, ordered input commitment, height range,
historical rules and outputs. Check the certified chain independently of
any facts the proof omits. A proof of a state transition alone establishes
neither who ran the computation nor how long a device was active.

Allow small assigned ranges on CPUs and larger ranges or aggregation
on capable devices. For an aggregate, verify ordered adjacency, parent
hashes, state continuity, full coverage and unique component identities.
Reject omissions, overlaps, substituted programs and wrong rule versions.
Preserve the underlying work IDs. An aggregate can compress evidence
without paying the same execution twice. Only a separately assigned,
useful aggregation service could earn additional units.

Use the resulting proof for qualified consumers such as checkpoint
verification, sync and independent historical audits. Keep full replay
available as an independent reference. Before enabling payment, show
that verification is substantially cheaper than repeating the claimed
computation, including data access and aggregation overhead. Publish
latency, memory, power, bytes, verification cost and proof size on
ordinary CPUs and professional devices. A costly or unverified proof
format stays disabled.

## 5. Sample publication availability

Light participants can check whether newly published data can be obtained.
Select assigned sample positions after a commitment to the encoded data
is finalized. Request the shares, verify inclusion and the applicable
encoding checks, and record timely results within the publication window.
Specify the sampling distribution, sample count, peer independence
assumptions and confidence bound. Check the result against independent
reconstruction trials under partial withholding.

[Data availability sampling](https://docs.celestia.org/learn/celestia-101/data-availability-faq/)
gives probabilistic evidence about publication. It cannot establish
long-term retention, independent custody or execution validity. A worker
can sample for its own safety without earning a reward. Paying an observer
requires verifiable evidence of the assigned check. Paying a supplier
requires independent evidence of delivery. Two parties reporting the
same transfer cannot authorize a credit on their own.

## From a finalized block to a paid service

1. **Identify demand.** A finalized block contributes its authenticated
   data, executed workload and any new checkpoint or segment. Update
   bounded counters and queues for publication, pending proofs, missing
   replicas, recovery tests and the age of the last accepted audit.
   Service deadlines in finalized time also generate work on older
   history. A block can create zero, one or several obligations.
2. **Set priorities.** Apply the published rule to finalized inputs.
   For example, a verified loss of redundancy can raise repair priority.
   An overdue audit can raise the priority of a historical range. Bound
   each class so a backlog cannot starve the others or delay consensus.
   Adapt future assignments, integer work weights and capacity limits
   within the single [authorized budget](adr-0018-cooperative-protection.md#one-bounded-pool-per-slice).
   Freeze terms before assignment. No permanent percentage split or
   automatic increase in issuance follows from a longer chain.
3. **Assign once.** Record a unique demand ID, purpose, permitted copies,
   source commitments, challenge, executor, beneficiary, coverage rule,
   deadline, expected output, maximum units and verification cost. Bind
   the order to the chain, historical rules and finalized anchor. Expire
   or reassign unfinished work under the same demand limit. A retry or a
   new signature cannot turn one result into two paid services.
   Preserve a persistent need after exhaustion. Only the [review
   procedure](adr-0023-hybrid-archival.md#a-persistent-need-can-outlive-a-work-round)
   can authorize a later round for that key.
4. **Verify and record.** Independent verifiers check assignment,
   timeliness, evidence, uniqueness and cost before accepting any units.
   Persist the result and actual inclusion height. Coverage of a time
   slice must be established separately from correctness of the result.
   Every validating node must reach the same result using the rules
   active for the assignment. Task completion never mints coins directly.
5. **Settle and retain.** Apply [complete cycles and redistribution](adr-0018-cooperative-protection.md#hourly-credit-and-redistribution).
   Preserve enough authenticated evidence for replay, restart and
   independent recovery. Recheck the demand only when new evidence,
   a changed condition or the next scheduled deadline justifies it.

## When more computers volunteer than the network needs

Before admitting **each** hour, reserve compatible demand and verification
capacity for every slice under the [admission rules](cooperative-protection.md#admission-before-every-hour).
Give waiting clients a clear status and allow them to remain idle.
Respect user limits even
during a shortage of workers. Idle capacity, unnecessary repetitions,
invented traffic and synthetic calculations earn zero. A client may
perform local safety checks without consuming the protection budget.

If demand disappears before an assigned slot opens, try a replacement
within the participant's limits through opening. Once open, only the
existing assignments can cover it. Record a network shortfall separately
from a user departure. Never fabricate coverage, impose a penalty or revoke a completed
hour. Under ADR 0018 an uncovered hour cannot qualify. Before activation,
test the admission rule and publish how the network limits involuntary
loss of partial hours. A reconnect window cannot turn idle time into work.

## Qualification

[Roadmap 6.4](../roadmap.md) requires independent evidence and rejection
tests per service. Use the [workload trials](../development/testing-strategy.md#proposed-protection-workloads)
to compare demand and cost. Establish at least one practical CPU-only path without
a full archive. Keep each unqualified task at zero payable weight.
The order above gives priority to preserving and recovering history.
It creates no obligation to consume every available processor. Periodic
recovery drills, versioned verification and review of long-term costs
remain necessary as the chain and its rule sets change.
