# Networking and Sync

## Network components

The daemon uses TCP, static peers, signed peer identity, encrypted sessions,
gossip, peer exchange, rate limits, temporary penalties and reconnection.
The development transport uses X25519, HKDF and AES-GCM. Its binary frame
codec writes raw bytes for the nonce, ciphertext and authentication tag.
Synchronous transport work shares the daemon tick with consensus.
From an authenticated peer each poll takes only the bytes that have arrived
and keeps one incomplete frame, up to the 5 MiB frame limit. A block of the
maximum size therefore arrives over several ticks, whatever the size of the
kernel buffer, while other peers are served. An unauthenticated peer gets no
such buffer. Writes can still wait up to 250 ms for a peer that stops reading.
Transport review and nonblocking I/O remain open in [Phase 5](../roadmap.md).

## Peer admission

Peer handshake checks and message admission are distinct. A connected peer
can still supply a message that fails protocol, network, timestamp, size,
replay, rate or payload checks. The peer's Ed25519 identity is separate
from any BLS validator role.

When both peers dial at once, the [TCP transport](../../src/p2p/TcpTransport.cpp)
keeps the connection initiated by the lower node ID. The ordering settles
which socket carries the handshake. Each endpoint still validates the
other peer's response to a fresh challenge. The receiver processes a TCP
`PEER_HELLO` before reading encrypted traffic queued behind it. Negotiated
session keys belong to that connection ID. A closed socket drops out of
the RPC session count and a new socket requires a fresh handshake.

## Gossip

`NodeOrchestrator` drains the gossip inbox and applies inbound message
policy. `NodeDaemon` handles transaction gossip, locally submitted pending
transactions and finalization records. A governance operation travels as a
transaction and takes effect only through block execution.

### Consensus relay

- `ConsensusEventLoop` forwards a newly accepted vote as `VALIDATOR_VOTE`.
  The collector considers the current height and current or next round.
  Duplicates and conflicts rejected by the pool do not follow this relay
  path. Under the development policy, pool acceptance alone does not verify
  the vote signature or prove eligibility. See [consensus](consensus.md).
- A proposal can be relayed when it becomes the current candidate. Loopback
  proposals are excluded and the relay skips the delivering peer.
- The per-peer `VALIDATOR_VOTE` window scales the base gossip budget by
  validator count, with a minimum multiplier of one and a `uint32_t` cap.
  Slashing evidence has separate admission and synchronization limits.

## Sync

A `FINALIZED_BLOCK_ARTIFACT` announcement contains a finalized record.
If the block is missing, the daemon can initiate block sync. Serving
`BLOCK_SYNC_REQUEST` reads the local artifact and checks its block ID
against the runtime. A `BLOCK_SYNC_RESPONSE` batch includes the encoded
block, root and embedded finality record. The current batch cap is one
block. The orchestrator drains legacy `BLOCK_RESPONSE` messages without
using them for canonical sync.

`PersistentBlockStateSyncApplier::importFinalizedBatch` verifies and
stages the certified transition, checks the rebuilt record and persists
the result. Live catch-up does not install a peer-provided state snapshot
as the durable replay base. The separate checkpoint verifier and history
message codecs are covered in [ADR 0014](../spec/adr-0014-bounded-storage-and-proof-of-archival.md).

## Restart safety

An existing directory goes through [storage and reload](../architecture/storage-and-reload.md).
The sync checkpoint is a local progress marker. A mismatch with the
runtime tip causes the orchestrator to use the local tip for sync progress.
It cannot serve as independent proof of finality.

## Public API

The RPC server accepts JSON-RPC at `POST /rpc` and `POST /jsonrpc` as
well as REST routes. Keep access restricted. The server lacks separate
authenticated administrative and public method classes. A proof response's
local verification flag does not establish a trusted chain of headers or
an account's complete path to the finalized state root.
