# ADR 0004: Evidence, unbonding and weak-subjectivity windows

**Status.** The development network introduced these windows in
`nodo/0.5`. [AccountabilityWindow](../../include/node/AccountabilityWindow.hpp)
defines the current limits. The v1 BFT-time and light-client checkpoint
rules remain separate implementation gates.

## Decision

The development protocol admits equivocation evidence only when its signed
offense height is earlier than its inclusion height and no more than 907200
blocks old (21 validator epochs). This rule is checked both before gossip
admission and when a finalized block executes; a peer's `detectedAt` value
cannot reset the age of an old offense. Duplicate evidence remains invalid.

Unlock and validator exit start unbonding for at least 1209600 blocks (28
validator epochs) **and** 28 days plus a 300-second future-block margin from
the finalized block timestamp. Both deadlines must pass before a withdrawal
can execute. A second unlock of an already unbonding position extends its
whole pending amount to the later deadline. The position stores both
deadlines in canonical state and snapshots. See [storage and reload](../architecture/storage-and-reload.md)
for current format compatibility.
Mempool admission checks against the latest finalized block timestamp, so a
transaction may enter one block after its exact execution deadline; final
execution checks the candidate block timestamp again.

At every withdrawal, execution examines all selected validator sets that
could still support admissible evidence. It retains at least the maximum
historical voting weight of the validator across its old and new keys.
Other validators of the same operator have independent lots. Neither their
funds nor pending activation can cover this liability. Missing history rejects the
withdrawal. Thus queued exits and the churn cap cannot release collateral
while the old key may still vote or be punished. A key rotation records the
old-to-new staking address in canonical lifecycle state; later evidence for
the old key slashes and jails the successor account.

The weak-subjectivity period for a new node or one returning after a long
absence is **14 days**: operators must obtain a trusted recent checkpoint out
of band before accepting a chain after the trust period. Full replay from
genesis audits state transitions but does not by itself resolve competing
long-range histories signed by keys whose stake has already unbonded.
[Local bootstrap verification](../development/sync-pruning-snapshots.md#bootstrap-from-a-checkpoint)
checks the age of a supplied anchor. Automated enforcement on peer sync,
authenticated light-client transitions and checkpoint distribution
remain Phase 5 work.

## V1 settlement

The [V1 evidence rules](state-transitions-v1.md#evidence-and-epoch-work)
use the historical signer under a permanent validator ID. Actual release
starts a per-lot BFT deadline after backing leaves the voting set. Slashes
take the ceiling on historical voting weight once per proof and cap at the
remaining linked collateral. A partial lot produces a fresh remainder with
the old owner, origin and deadline. Replayed IDs invalidate the block.
The development height windows above are specific to that runtime.

## Boundaries and production gates

The two height windows give a deterministic seven-epoch gap between the last
admissible evidence and earliest withdrawal. The calendar deadline prevents
fast blocks from compressing unbonding; the extra 300 seconds compensates for
the present future-block timestamp allowance. Block timestamps are not yet
the v1 BFT time specified in [protocol v1](protocol-v1.md), so the calendar
rule still depends on honest wall-clock bounds. The v1 evidence age must also
be checked against authenticated BFT time, not only height. The [development genesis](adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
commits distinct stake lots. Censorship of evidence through the window and
automated weak-subjectivity checkpoint enforcement remain open production
risks tracked in roadmap item 4.9 and Phase 5 respectively.
