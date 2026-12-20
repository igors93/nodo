# Verifying a V1 chain with the node

The `verify-v1` command runs the node's fixed-function Ed25519 validation
paths without a signing key. It never starts a listener, advertises a
capability, sends a vote or connects to the development network. The
[development profile](../spec/adr-0016-runtime-binary-profile.md) continues
to use its own binary version, storage and BLS consensus. There is no
decoder fallback between profiles.

## Trust and version selection

Supply the expected chain ID, genesis object digest and initial rule-set
digest from an independently reviewed network configuration. Hashes are
32 bytes in hex. A peer's genesis, manifest, STATUS, checkpoint, snapshot
or list of validators cannot establish those pins. A user who takes all
three values from a received archive has chosen to trust its origin.

[Genesis derivation](../../src/consensus/V1GenesisState.cpp) reconciles the
initial accounts, individual lots, treasury, self-bond positions, validator
weights, issuance limits and initial schedules. It produces canonical state
leaves. [The context](../../src/node/V1ValidationContext.cpp) has no public
setter for a root, height, validator list or schedule. It obtains the next
height from the verified history. It takes the active parameters, electorate
snapshots, proposer priorities and pending upgrades from the executed state.

At height `h` the signed proposal envelope and the final QC use the frozen
set at `h`. A reproposal must also preserve the value and authenticate the
creator at the original round. Parent PRECOMMIT signatures and BFT time
use the set at `h-1`. Evidence uses the key and proposer order at the
offense height and the finalized parent's time for age. The node retains
historical sets across rotation. It checks the supplied QC for the exact
value, allowing another valid signer subset or a delayed decision.

The validator selects rules **before** interpreting a block as admissible.
It checks the active version and rule hash, executes the block and checks the
next pair against the resulting upgrade schedule. A V1-only installation
can verify and retain the last V1 block committing to an authorized successor.
It halts there. It can replay that history again. It cannot execute that
successor, extend the old rules past activation or authorize a change through
a wire tag. See [ADR 0010](../spec/adr-0010-protocol-upgrades.md).

The [capacity rules](block-capacity.md) describe how the verifier checks
the active byte and work limits, re-executes receipts and reserves space
for the parent and final certificates in a singleton range response.

## Local inputs

Use a dedicated, local, writable directory for each test chain. Replace the
capitalized arguments below. `GENESIS_FILE` contains one complete kind 1
object. Each invocation takes the exclusive writer lock and replays
`history.v1` from genesis before doing anything with the input.

```text
nodo verify-v1 CHAIN GENESIS_HASH RULES_HASH GENESIS_FILE DATA_DIR OP [INPUT_FILE]
```

| Operation | Input and effect |
| --- | --- |
| `reload` | No input file. Verify the stored chain and report the finalized height and root. |
| `migrate` | No input file. Install or resume the supported [storage migration](../architecture/storage-and-reload.md#v1-boundary) at a verified final boundary. |
| `verify-migration` | No input file. Require complete, matching generations. A pending append or migration fails without recovery. |
| `produce` | Kind 7. Rebuild the unsigned block from its original round, parent QC, transactions and evidence. Compare the value and verify the supplied envelope. |
| `vote` | Kind 7. Run the PREVOTE validation path, including execution and the valid-round proof. |
| `finalize` | A length-prefixed kind 7 followed by a length-prefixed kind 8 PRECOMMIT QC. Compute receipts locally and commit the resulting kind 12. |
| `store` | One complete kind 12. Verify the final QC and replay the artifact before committing. |
| `import`, `sync` | One or more length-prefixed kind 12 objects in consecutive height order. The local command accepts up to 4096 objects and 64 MiB per batch. A validation failure rejects the entire batch. After a storage failure, reload to determine the durable tip. |
| `snapshot` | One kind 13 page. Check the exact previously finalized header and its range proof. This verifies one page and installs no state. |

Each local length is a big-endian `u32` counting the following bytes,
including the object's prefix. The history file uses the same framing
as `import`. Under the writer lock, the verifier validates the entire batch
and atomically publishes `history.v1.pending` before appending to history.
The journal holds the previous file size and batch length as big-endian
`u64` values followed by the framed batch. It is removed after the append
has been flushed.

If a write fails, reopen and replay. When the journal exists, replay checks
the complete prefix from genesis and revalidates the entire pending batch.
Any bytes already appended must match the batch exactly. Recovery appends
only the missing bytes. A mismatched journal, an invalid batch or a
truncated frame without a journal is an error. A shorter valid history can
only establish its own tip. Detecting removal of a complete suffix requires
an independent tip commitment. There is no fast path from snapshot to tip.

The [execution overlay](../../src/consensus/V1Execution.cpp) generates the
records, per-operation receipts, effects, metered work and roots from the
previous state. It checks the actual body, receipt budget, price, next set
and conservation of supply. The [production and voting phases](../../src/node/V1BlockPipeline.cpp)
and [storage and synchronization](../../src/node/V1ArtifactStream.cpp)
use these same checks. State versions share immutable entries. Replacing
an existing value updates the affected Merkle paths. Inserting or removing
a key also changes the indices of later leaves, which must be recomputed.
The verifier caches up to 32 finalized headers with proposer orders and
four validator sets. It reads older entries from private, checksummed
[temporary files](../../src/storage/VerifiedHistory.cpp) built from verified
history. A rejected batch restores the previous ranges. Closing the context
discards the files. Restart rebuilds them by replaying canonical artifacts
from genesis. Live consensus and network bootstrap remain in Phases 4 and 5.

## Authenticated peer traffic

The [network receiver](../../src/node/V1NetworkAdmission.cpp) checks the
negotiated keys, signed handshake, fresh local challenge, direction,
sequence, timestamps, request bindings and nested objects. Incoming
FINALIZED messages and requested block ranges go through the same replay
and atomic batch checks. A snapshot stream must also cover the entire
committed range in order. Transaction bodies are checked on disposable
state at the earliest next block time and checked again at inclusion.

The [pending queue](../../src/node/V1PendingTransactions.cpp) belongs to
one verification context. It stages all bodies in an authenticated
response together, simulates each affected sender in nonce order and
limits each to 64 entries and one quarter of the next block budget. At
4,096 entries it compares the fee rates of removable nonce tails by
exact multiplication. A rejected batch changes no queue. A successful
durable commit revalidates against the new parent. Selection can shorten
the user prefix while retaining all mandatory work. These limits apply
only to local selection. The verifier does not sign V1 proposals or keep
pending transactions across CLI invocations.

An operator can replay one recorded frame from an independently authenticated
session. The command takes both public keys, the externally pinned signing
digest `H("SIGN/HANDSHAKE", transcript)` and the capture time in Unix seconds.

```text
nodo verify-v1 CHAIN GENESIS_HASH RULES_HASH GENESIS_FILE DATA_DIR peer LOCAL_KEY PEER_KEY TRANSCRIPT_HASH CAPTURE_TIME INPUT_FILE
```

The file contains three length-prefixed byte strings in order, the canonical
handshake transcript, the peer's AUTH frame and one subsequent peer frame.
Each network frame includes its transport length. The command checks the
transcript pin, signed HELLO, CHALLENGE, AUTH and peer frame at the supplied
time. It discards the session after that packet. A fully verified FINALIZED
message can extend local history. No outbound requests exist in this mode,
so unsolicited responses fail. Live challenge consumption is separately
required on every new network session.

## Reproduction

The public keys and test seeds in the [node fixtures](../spec/v1-node-vectors.json)
are for deterministic tests only. Use the [build guide](../getting-started/build.md)
and the pinned Python vector environment used in CI. With an external CMake
build tree and an empty scratch directory, run the following from the checkout.

```sh
python scripts/generate_v1_node_vectors.py --check --chain-dir "$SCRATCH"
"$BUILD/nodo_v1_epoch_replay" "$SCRATCH/chain.bin"
python scripts/test_v1_node.py --node "$BUILD/bin/nodo"
```

The two Python engines generate all 2881 consecutive heights. The native
test consumes the full chain, including heights omitted from the published
sample. The CLI test also creates certified but inconsistent histories.
The [activation test](../../tests/node/V1ActivationTests.cpp) separately
executes governance and the old-rule boundary through height 2592. It checks
recovery of authenticated state pages and rejection of a second certified
schedule with an unsupported migration hash. None
of these checks authorizes signing, public deployment or V2 execution.
