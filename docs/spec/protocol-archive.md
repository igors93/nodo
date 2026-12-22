# Preserving the protocol for independent replay

This successor requirement extends the custody scope of
[hybrid archival](adr-0023-hybrid-archival.md). It covers the instructions
and tools needed to interpret the chain as well as the chain's original
bytes. A new operator must be able to recover and verify history with
the project repository, package registries, release servers and original
authors unavailable. These are qualification requirements. The 1.21
[qualification profile](hybrid-archival.md#protocol-packages-and-recovery)
freezes the inventory, window and drill checks. The current node provides
no such end-to-end guarantee.

## What the network keeps

Retain every activated rule set for the lifetime of its history. Keep the
artifacts of approved but canceled upgrades with the corresponding public
decision. Cancellation grants no authority to apply their rules. A later
release, expired evidence window or retired service never replaces the
original bytes. Preserve the following together through a verifiable index.

| Material | Required contents |
| --- | --- |
| Authority | Original genesis and independently distributed pins, chain identity, version, rule hash, exact approved manifests, schedules, cancellations, activation boundaries and governance evidence. |
| Rules | Normative specifications, codecs, field and resource limits, signature and hash domains, public verification parameters, historical validator and quorum rules, state transitions, fee schedules, service policies and migration procedures. |
| Verifiers | Reviewable source of the reference verifier and independent replay implementation, including cryptographic verification, historical libraries, public constants, test inputs and positive and negative vectors. Include the qualified VM, host functions, gas tables and execution formats when applicable. |
| Reproduction | Exact redistributable build inputs, transitive dependencies, toolchain and runtime sources, offline bootstrap instructions, platform assumptions, licenses, provenance, deterministic build recipes and expected outputs. Keep approved binaries as supplementary evidence where permitted. |
| Replay history | Authenticated references to original blocks, receipts, evidence, QCs, set changes, checkpoints, state and migration witnesses, outstanding claims, deployed code and data needed to reproduce execution. Use existing history segments for those bytes. |

Package public verification material only. Exclude private keys, signing
devices, credentials, private orders and operational logs. Retain mandatory
signed safety records under their [existing access controls](payment-privacy.md#diagnostics-and-evidence).
An external URL, a digest alone, a container tag or an inaccessible
proprietary tool cannot satisfy a required dependency. A release needs a
redistributable offline verification route and documented bootstrap trust
assumptions. Rehearse it from a clean environment without developer caches.

## Identity and publication order

1. Build the immutable verifier and dependency inventory first. Publish
   a bounded descriptor of lengths, file and page commitments, formats
   and dependencies. For new successor releases include its commitment
   in the approved rule bundle. Exclude that bundle, its resulting rule
   hash, the final genesis hash, approval signatures and future block
   commitments from the inputs to the inventory. Build tools must take
   chain-specific inputs separately.
   The [package record](protection-evidence.md#protocol-packages) encodes
   this descriptor for the isolated successor.
2. Publish the exact rule, vector and applicable migration manifests.
   Follow [ADR 0010](adr-0010-protocol-upgrades.md#decision) for its
   canonical bytes and commitments. Each such manifest is limited to
   4,096 files and 16,777,216 bytes. A zero migration hash indicates
   no migration. Never substitute a missing nonzero artifact with an
   empty file. Do not normalize paths, line endings or signed records.
3. Pin the release candidate before genesis or the upgrade vote. Once
   genesis or a schedule event is final, append an index record binding
   the chain ID, genesis hash, version, rule hash and event identity to
   the package and its original decision evidence. Do not mutate the
   package. Add later activation, cancellation, drill and recovery
   evidence as separate records.
   Validate each against the applicable history. No index entry can
   authorize a version or create its own trust anchor.
4. For historical V1 and development releases keep the original codec,
   rule commitments and original trust model. Distribute supplementary
   verifier inventories with independently pinned provenance. Label
   any missing provenance explicitly. Never retrofit a commitment into
   old signed bytes or claim V1 authenticated an external release file.
   A [fresh V2 genesis](adr-0017-programmable-l1.md) and a governed V1
   upgrade have separate histories. Preserve both independently.

An offline reader starts with a public description of the inventory and
manifest formats, authenticated network pins and an independently trusted
bootstrap verifier. Preserve this starting material on independently
administered mirrors and exportable offline media. Keep older encodings
readable after any media or storage transition. Record new attestations
alongside the originals. An archive cannot replace an independently
trusted checkpoint when the historical rules require one.

## Bounded storage and recovery

The isolated qualification profile limits a package to 65,536 chunks
of at most 1 MiB each, including packaged dependencies. Limit an index
page to 64 entries and 64 KiB, with at most 64 proof siblings. Bind
ordinal, exact length, total count, object type and root to each checked
page or chunk. Enforce ordered, complete coverage and reject duplicates,
gaps, overflow, cycles, unsafe paths and inconsistent lengths. Stream
canonical bytes without implicit decompression. Check limits before
allocation and enforce the tighter transport and proof limits. The
history references above are separate bounded archive objects. Reject
an oversized release before approval. A larger profile needs review.

Commit the authenticated index root and bounded resumable cursors in
the successor. A normal node can obtain just the verified pages needed
for its height and recovery path. Serve pages through multiple providers
and support offline export and import with the same checks. Full builds
and restores run outside consensus. Validators check bounded authenticated
evidence under a separately qualified predicate. Local reports alone
never authorize payment or deletion. Before accepting a release,
demonstrate capacity to retain, transfer, verify and periodically
rebuild both it and all older required packages. A shortfall blocks
the new release. Existing obligations remain in force.

For each package require at least `max(3, approved replication target)`
complete recoverable copies under distinct, independently reviewed
permanent operators. Count a position only when the same operator can
serve all its required chunks and dependencies. A union of partial
caches cannot fill a permanent position. Check shared infrastructure
and correlated failure domains separately. Keep an export on offline
media outside the online providers' common failure domains. Test that
copy during recovery drills. It provides no extra online replica or
payment. Preserve shared objects while any retained version needs them.
A service handoff requires verified recovery from the replacement
before releasing the old obligation.

Use the [protection clock](cooperative-protection.md#clock-and-order-of-decisions)
with 60-second slices. For the isolated profile, let `b` be the slice
of the first finalized package binding. Require a successful initial
recovery before counting each copy. For each successive half-open
window of 129,600 slices (90 protocol days) starting at `b`, require
an independent full retrieval from **each** permanent position. Also
require two independent offline builds and replay checks per package
per window. Spread work across the window. Keep the last successful
recovery and completion window per position and package. Changing
providers or replaying an old report never restarts the schedule.
Assign a finalized result in slice `j >= b` to window
`(j - b) // 129600`. A result at the upper bound counts only toward
the next window. Check expiry directly when using a record, even
if an indexed background sweep has yet to visit it. Compute skipped
windows by division. Missed retrieval requires fresh recovery before
counting that position again. Missing independent builds or replay
checks block release qualification until repeated successfully. Never
backfill missed checks or generate arrears.

Record the authenticated package root, assignment, provider, independent
checker, challenge, actual completion height, fetched coverage, build
identities, tested heights and reproduced roots. Require the stricter
freshness and evidence conditions of any applicable
[service assignment](protection-services.md#evidence-for-one-slot).
These drills do not guarantee a payable assignment or fill an hour.
Apply the existing custody, repair and audit rules only to independently
qualified work. Do not pay separately for each chunk, mirror, report,
repackaging or shared dependency. A failed retrieval follows the
[same unresolved need](adr-0023-hybrid-archival.md) until verified
restoration. A failed build or verifier disagreement requires investigation
of the release and its evidence. Copying the same bytes again cannot
resolve a semantic discrepancy.

## Offline verification and release gates

Restore into a separate, resource-limited environment without production
keys, network access, writable node data or a signing interface. Treat
all retrieved code as untrusted. Never execute an archive response
automatically. Require independent review and explicit installation
of a verified implementation. Preserve original behavior for replay
without exposing a historical service on the live network.

For each drill recompute the manifest commitments and applicable rule
hash. Rebuild both verifiers, compare each with its own reproducible
outputs and run all historical vectors. Replay the activation boundary
and a rotating authenticated range within the version. For genesis
start at height zero. For upgrades verify the parent QC in the old
format, execute the committed migration once and compare both roots,
receipts, lots, obligations and supply. For canceled entries verify the
cancellation and continued use of the old rules. Report exact coverage.
A suffix alone cannot certify the earlier history.

Before publishing a candidate for a vote require complete inventories,
verified independent copies, offline reproduction and a full replay of
the applicable existing chain to a pinned tip. Rehearse the candidate
transition on isolated data.
Before a fresh launch use independently provisioned copies, reproduce
genesis and rehearse the first transition. Pre-approval copies create
no paid demand. Confirm successor custody assignments after launch
before relying on them. Fail qualification on
missing files, unsupported formats, disputed results or an untested
recovery path. Recheck early enough to complete a governed cancellation
by height `A-2` for an activation at `A`.

If support is lost, seek timely governed cancellation under ADR 0010.
The archive never delays activation or cancels a vote. Without verified
support at activation a validator must stop validation and signing.
For an unrelated historical outage preserve remaining copies, block
dependent pruning and claims of complete replay, and continue only the
operations whose required evidence remains independently verifiable.
No promise of perpetual availability survives the loss of every copy
or every trusted starting point.

[Roadmap](../roadmap.md) 5.9, 6.4.1, 6.9, 7.1 and 8.5 must qualify
distribution, recovery, version dispatch and offline builds. Repeat
under 9B.4, 9C and 9D with the original repository and package servers
unreachable, one provider lost, a corrupted dependency, missing pages,
stale reports, canceled upgrades and interrupted handoff. Preserve V1
and the [physical retention gates](adr-0014-bounded-storage-and-proof-of-archival.md#physical-retention)
throughout.
