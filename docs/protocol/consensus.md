# Consensus

The [development protocol](protocol-overview.md) uses weighted PREVOTE
and PRECOMMIT rounds. This page describes the live daemon. The [V1
contract](../spec/protocol-v1.md) defines a separate target.

## Current model

The CLI drives `NodeDaemon::tick`. `NodeOrchestrator::tick` runs
[ConsensusEventLoop](../../src/node/consensus/ConsensusEventLoop.cpp)
synchronously. An observer with a peer identity can receive proposals and
votes, relay messages, assemble certificates and import finalized history.
Voting requires a signer eligible for the current height. Proposing
requires the scheduled signer. A successful daemon start alone proves
neither role.

Rounds start at 1 in the runtime. `ProposerSchedule` hashes the chain ID,
height and round under `PROPOSER-TICKET`. It interprets the first eight
digest bytes as a big-endian integer, reduces modulo total weight and
selects by cumulative eligible weight. The V1 priority-vector reference
does not select runtime proposers.

### Proposals and locks

The event loop considers current and next-round proposals for the current
height. It checks the network genesis, future-time margin, scheduled
proposer and signature on a fixed-size header before decoding the entire
proposal. Conflicting block IDs for that proposer, height and round can
produce compact evidence even if the node already has a candidate. Header
observations are discarded as the node advances.

[ADR 0016](../spec/adr-0016-runtime-binary-profile.md) defines the 469-byte
signed header and 954-byte double-proposal proof. The signed bytes bind the
block header, genesis ID, proposer, round, proposal timestamp, optional
valid round and PREVOTE certificate hash. Full proposal decoding compares
the block header and attached justification with those commitments. The
two-header proof carries no block bodies or certificates.

Every complete proposal is tied to the local network, genesis and finalized
tip. Any attached PREVOTE certificate must then certify exactly that block
ID, height and parent, in an earlier round, with a quorum of the validator
set frozen for the height. The check runs before the node buffers, relays or
votes on the proposal. It does not depend on the validator's lock: an
unlocked validator and one already locked on the same block reject the same
attachments. The local proposer applies it before signing. A rejected
attachment does not cancel the signed header, which still counts as a
proposal of its signer for equivocation.

To switch a lock the runtime additionally calls
`ProposalJustification::permitsUnlock`. The certificate round must be
strictly above the lock and below the proposal round, as in
[ADR 0015](../spec/adr-0015-consensus-formal-model.md). A certificate
from the lock's own round or from the proposal's round never unlocks.

### Valid values and reproposals

Each validator keeps the highest value it has seen certified by PREVOTEs
at the current height: the complete block, its round and the PREVOTE
certificate. Three sources can raise it, and none can lower it:

- a PREVOTE quorum for the current proposal;
- the verified certificate attached to the current proposal;
- a PREVOTE quorum that completes after the node left the round of an
  earlier proposal. The loop keeps the last two such proposals and their
  late PREVOTEs. The pool still refuses earlier rounds, and late votes are
  never relayed.

The valid round never falls below the lock. At the lock's round it must
name the locked block. Only individually verified signatures from the
frozen set count toward the certificate. When the validator holds a
matching PREVOTE, one reservation records the certificate, the lock and
the PRECOMMIT intent.

The scheduled proposer signs its valid value again with the certificate
attached, through `BlockProposalPhase::proposeRound`. A runtime block has
no round field, so its ID does not change. `NodeDaemon` builds a fresh
block only when there is no valid value. A proposer locked on a different
block can sign the valid value only when the certificate is newer than
its lock.

The unsigned proposal is saved as `consensus_round.nodo.proposal` before
it is signed. A later request in the same height and round, including
one after a restart, signs that same header again, and the
[signing guard](../crypto/cryptography.md#shared-signing-guard) accepts it
as an exact retry. The guard refuses any other proposal for a round it
has signed, even without the journal. An unreadable journal or a refusal
halts the validator. A proposal that reached no peer is sent again in a
later second, and the local loop receives it once.

## Quorum rule

For positive total eligible weight `W` at the height, the threshold is
`floor(2W/3)+1`. Exactly two thirds is insufficient. The configuration
requires numerator 2 and denominator 3. See [ADR 0002](../spec/adr-0002-fault-model-and-quorum.md).

Under the active development policy `VotePool` skips cryptographic
verification on admission, so unverified votes can still be stored,
relayed and compared for conflicts (roadmap 4.13). Pooled PREVOTE weight
only triggers the check. Before the loop locks, signs a PRECOMMIT or
records a valid value, it verifies each PREVOTE against the frozen set and
builds a PREVOTE certificate. The [finalization path](blocks-and-finalization.md)
verifies PRECOMMIT signatures and historical identities when building a
QC. A PREVOTE certificate cannot finalize a block. The [BLS certificate
format](../crypto/cryptography.md#bls-aggregate-quorum-certificates) includes
the signer bitmap and vote timestamps.

### Round steps and nil quorums

With default settings a round has a 3-second proposal timeout, a
3-second prevote timeout and a 9-second round limit. A validator without a
safe proposal signs a nil PREVOTE at the proposal timeout. After its own
PREVOTE, a quorum of nil PREVOTEs for the round makes it sign a nil
PRECOMMIT at once. Otherwise it signs one at the prevote timeout. A nil
PRECOMMIT keeps any lock.

The first time the loop sees a quorum of PRECOMMITs of any value for the
round, nil included, it starts the 3-second precommit timeout. If the
height is not decided when it expires, the round ends. The round limit
still ends any round, so a late quorum never extends it. Both rules count
only signatures verified individually against the frozen set, each
validator once. The development pool's unverified admission cannot
trigger them. The quorum time is not persisted. After a restart only
votes received again count, and the round limit applies.

Nil votes are saved before broadcast and relayed like other votes. In a
line of four daemons the nil votes reach the far end only through relays,
and the nil round ends at its precommit timeout. Timeouts still use whole
seconds and do not grow per round (roadmap 4.6). Rounds still advance on
each node's own clock (roadmap 4.5).

## Validator weights

`ValidatorSetHistory::setAt(height)` selects the frozen voting registry.
The runtime projects linear stake weight across 43,200-height epochs,
with delayed activation and a 3,333-basis-point churn budget. The economic
registry can change while the voting set stays fixed. See [ADR 0003](../spec/adr-0003-epoch-validator-sets.md).

Each development validator starts with a [locked allocation](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
committed by genesis. The initial weight equals the exact locked amount in
raw units. Adding keys without distinct lots cannot increase that weight.
See [staking and penalties](../economics/staking-rewards-and-penalties.md)
for the development windows and remaining accountability gaps and
[ADR 0001](../spec/adr-0001-validator-weight.md) for the V1 rule.

## Consensus time

The daemon uses second-resolution timestamps and fixed round timeouts. A
PRECOMMIT quorum can end a round before its limit.
The finalized record must match its block, including PRECOMMIT times no
earlier than the block timestamp. The reference `BftTime` calculation
from [ADR 0006](../spec/adr-0006-bft-time.md) uses a historical-weight
median from a verified parent QC. Live block production, replay and import
do not enforce that complete V1 rule.

## Epoch cadence

[ADR 0007](../spec/adr-0007-epoch-cadence.md) specifies a genesis-bound
cadence and exact per-epoch issuance for V1. The runtime uses separate
development block constants. Ordinary idle heights can stop progressing
when there are no transactions or eligible evidence. A configured target
block interval cannot guarantee wall-clock finality or withdrawal times.

## Recovery and remaining consensus work

The daemon checks the stored consensus round against the working height,
round, proposer and start time after replay. For a stale round at an
already finalized height it can save the current state instead.
The loop restores locks and signed votes and can rebroadcast matching votes.
The round file names the valid value's proof file. Restart reads that
exact file and requires its block to extend the tip and its certificate to
verify against the frozen set. A missing, altered or inapplicable file
stops startup.

Every vote, nil or not, follows one order. A reservation records the
exact digest and timestamp. The signed vote is then saved, and only then
submitted to the pool and broadcast. A PRECOMMIT's reservation also
records the lock and the PREVOTE certificate. A failed or uncertain write
of a reservation, vote, proof file, valid value or new round halts the
validator. Nothing is signed until a restart reconciles the directory.

After a restart, a reservation binds its round. The same digest is signed
again with its original timestamp, including after a lost reply from the
external signer, whose watermark accepts only that digest. A competing
proposal or a timeout cannot obtain another vote in that round. Only a
durable round advance frees the slots. A saved vote is resent only with
its own block, and a saved nil vote with any candidate.

Nil votes sign the specific PREVOTE or PRECOMMIT step with absent block
and parent IDs. The vote pool indexes each step separately, so an honest
nil PREVOTE and nil PRECOMMIT never form evidence. A nil and a block vote
in the same step do. Current evidence verification checks for a conflict
within the same phase. Historical replay retains the old predicate and
the decoder preserves the former `REJECT` decision. The
[signing boundary](../crypto/cryptography.md) and the consensus loop have
separate persistence responsibilities. The daemon has no option for the
external signer yet (roadmap 8.1).

[Roadmap Phase 4](../roadmap.md) tracks authentication before locking,
conflict classification, evidence backlog, lock changes, round catch-up,
timeouts and recovery. These issues prevent production safety and
liveness claims under the target Byzantine bound `3B < W`.

## Formal model

[ADR 0015](../spec/adr-0015-consensus-formal-model.md) and
[NodoConsensusV1.tla](../spec/NodoConsensusV1.tla) describe a bounded
single-height model. [The C++ checker](../../src/consensus/V1ConsensusFormalModel.cpp)
replays individual delivery, persistence, restart and decision events.
The [TLC job](../../scripts/check_v1_models.py) checks asynchronous
safety and conditional progress in separate configurations. Its
[decision witness](../spec/adr-0015-consensus-formal-model.md#decision-witness)
keeps the original block ID through a crash and a change of proposer.
The model assumes a successful synchronization window and durable signing.
The live node still has to establish those conditions under Phase 4.

## Consensus and cooperative protection

Consensus determines finality. The [economics layer](../economics/economics-overview.md)
uses finalized participation and other records for development rewards
and accountability.

Under [ADR 0018](../spec/adr-0018-cooperative-protection.md), finalized
time and accepted service evidence determine each protector's complete
hours. Voting power still comes from the frozen validator set. A proof
of useful work grants no authority to vote, propose or finalize blocks.
Validator participation alone earns no share of the cooperative pool.
