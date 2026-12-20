# Blocks and Finalization

## Block lifecycle

1. `NodeDaemon::maybeProposeBlock` checks the scheduled proposer, then
   asks `NodeOrchestrator::produceBlock` for a candidate.
2. `BlockProductionPhase` selects transactions and adds eligible slashing
   records and any required settlement records. It can trim user records
   when the draft exceeds canonical block limits. On ordinary heights
   without pending evidence the producer requires at least one transaction.
3. The producer executes the draft to compute state and receipt roots,
   constructs the committed block and validates it. `BlockProposalPhase`
   signs the proposal commitment, broadcasts the full proposal and returns
   the bytes for local delivery.
4. A receiving node checks the [proposal and vote rules](consensus.md).
   `BlockFinalizationPhase` groups PRECOMMITs by authenticated reason,
   selects the group with the highest eligible weight and asks
   `QuorumCertificateBuilder` to build a certificate for that block.
5. `RuntimeBlockPipeline::commitCertifiedBlock` applies the certified block
   to a staged copy and persists it when a data directory is configured.
   It publishes the copy only after the persistence call succeeds. The
   daemon announces a finalization record and a block after success.

The local development command `block produce` uses a separate single-signer
path. It builds one PRECOMMIT and checks the same quorum requirement.
It cannot substitute for a multi-validator network test.

## Validation before voting

[BlockHeader](../../src/core/BlockHeader.cpp) encodes height, parent ID,
timestamp, ordered record count and root, and optional state and receipt
roots. The block ID hashes the encoded header under `BLOCK`. The signed
proposal header adds the genesis, proposer, round, proposal time and any
PREVOTE justification commitment. The network and validator-set fields
of a V1 header are absent from this development block header.

The event loop checks chain extension, the candidate transition and epoch
reward records before selecting the candidate. In protocol-commitment mode
`BlockStateTransitionValidator` compares both recomputed roots for
non-genesis blocks. [Coin-lot verification](../economics/coin-lots.md)
is optional in the preview API. Producers and validators enforce the
same [protocol capacity limits](block-capacity.md) before signing.
A producer can select fewer transactions under its local configuration.

## Finalized artifacts

The local artifact stores the block, post-state commitment, QC, finalized
record, supply delta, and derived audit sections for rewards, fees,
validator lifecycle, governance, treasury and penalties. The artifact
digest in [FinalizedBlockArtifact.cpp](../../src/node/FinalizedBlockArtifact.cpp)
hashes a binary encoding of its fields. The finalized record alone carries
neither the full block nor every audit section.

## QC persistence

The artifact contains the PRECOMMIT QC used on reload and in the live
[sync path](networking-and-sync.md). The separate `sync/qc/` store can
receive a matching finalization record through gossip. Its presence at
every height is not a prerequisite for serving the canonical block from
the artifact.

## Rejection principle

The runtime, synchronization and import paths authenticate the next
block's PRECOMMIT QC against the finalized parent and historical validator
set before arming the execution alarm. If local execution then rejects
the block, signing stops. The [operator recovery procedure](../operations/certified-block-alarms.md)
requires replay and explicit approval before the node can resume.
An invalid certificate or a malformed peer envelope cannot trigger that
halt. The consensus loop can pair a complete gossip certificate with a
proposal that failed its local preview. A proof without a matching body
prompts synchronization. Individual PREVOTEs or a minority of PRECOMMITs
cannot turn a rejected proposal into a certified execution incident.
Publication failures use [finalization recovery](../architecture/storage-and-reload.md#finalized-block-persistence).
