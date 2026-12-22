# JSON-RPC Public API

## Endpoint

Start a [TCP node](../operations/tcp-node-runtime.md) and send one JSON
object per HTTP request to its configured RPC listener. Both `POST /rpc`
and `POST /jsonrpc` reach the same dispatcher. Send a `Content-Length` and
set `Content-Type` to `application/json`. Keep the listener private.

The [HTTP parser](../../include/node/HttpRequestParser.hpp) limits the
complete request to 65,536 bytes, including at most 16,384 bytes for the
request line and headers. Chunked requests are unsupported. The
[server](../../src/node/NodeRpcServer.cpp) rate limits connections by IP
before dispatch. Each state query pins one
[committed view](../architecture/storage-and-reload.md#committed-rpc-views).
The node can finalize another block while the query runs. Separate requests
may observe different heights.

Status and chain information include `height`, `latestHash`, `finalizedHeight`,
`finalizedHash` and `stateRoot`. Account responses and the REST account proof
include `height`, `blockHash` and `stateRoot` for the version used to build
the response. The account proof also contains its separate `accountStateRoot`.
Compare heights and hashes before combining results from different requests.
Storage, pruning, archive and stored-checkpoint queries can report an error
during publication. Retry once the directory has a stable manifest.

## Wallet and checkout limits

These endpoints describe the development node. An RPC provider can see
queried addresses and transaction IDs. The optional transaction argument
to the current fee estimator is a signed envelope. Sending it discloses
an already signed transaction. The [successor wallet](../spec/adr-0022-privacy.md#network-and-operational-defaults)
must be able to estimate locally without exposing a signed payment before
broadcast. Never send a private order, address book or recovery material
to RPC.

No current method certifies a merchant order. A successful submission,
an inclusion response or a server's verification flag is insufficient.
The [future verifier](../spec/everyday-payments.md#proving-a-credit)
must bind the credit and receipt to authenticated finality. Treat local
`NOT_FOUND`, `PRUNED`, `UNAVAILABLE`, errors and timeouts as inconclusive.
Reconcile the original transaction and replacements before any new debit.
Apply the [service consent rules](../spec/payment-privacy.md#remote-queries-and-consent)
before sending a query. A read grant cannot authorize submission.

## Example

```json
{
  "jsonrpc": "2.0",
  "method": "nodo_getChainInfo",
  "params": {},
  "id": "1"
}
```

Check `result.networkName`, `result.chainId` and `result.genesisConfigId`
before using the reported heights and `result.latestHash`. Call
`rpc_methods` with empty params for the running server's method list.
[The command checks](../../scripts/check_documented_commands.py) compare
that list with the names below and send this example to live nodes.

## Core methods

```text
rpc_methods
nodo_getStatus
nodo_getChainInfo
nodo_getBlockByHeight
nodo_getBlockByHash
nodo_getTransactionById
nodo_getAccountState
nodo_getAccountProof
nodo_getValidators
nodo_getPeers
nodo_getMempoolStats
nodo_estimateFee
nodo_sendTransaction
nodo_sendRawTransaction
```

Use `height` or `hash` for the corresponding block lookup, `id` inside
`params` for transaction lookup and `address` for account queries. Fee
estimation requires `urgency` set to `low`, `medium` or `high` (uppercase
also accepted). An optional `tx` parameter takes the same signed envelope
as `nodo_sendTransaction`. Estimation reads the transaction shape without
admitting it, reserving funds or verifying its signature.

The quote identifies the candidate `height` and `parentHash`. For a metered
chain it returns `resourceUnits`, `baseFeePerUnit` and `feeBaseRawUnits`.
The required `minimumFeeRawUnits` equals the fixed fee plus the product of
price and units. The `estimatedFeeRawUnits` field applies a local urgency
multiplier of 1, 2 or 4 to this minimum. The entire offered fee is burned,
including any premium. A changed parent may require a new quote.

If `tx` is omitted, `upperBound` is true and the calculation uses the
maximum units for one transaction. Use this value for budgeting only.
Include `tx` to price a concrete operation. Changing only its fixed-width
fee and signature leaves the estimated units unchanged. Repeat estimation
after changing the input lots, recipient, payload or transaction type.
The block lookup exposes the committed `baseFeePerUnit` and `resourceUnits`.
The chain info method reports `nextBaseFeePerUnit` and retains its
`minimumFeeRawUnits` field for the fixed fee alone.

The [history indexes](../architecture/storage-and-reload.md#block-and-transaction-indexes)
resolve full block hashes and transaction or ledger record IDs. For a
repeated source ID, `nodo_getTransactionById` returns the earliest retained
match. A transaction proof requires the record ID or the ID of its originating
transaction. Lookups cover retained finalized bodies only. A checkpoint
header cannot supply the corresponding block or a transaction proof.

### Historical availability

`nodo_getStatus`, `nodo_getChainInfo` and `GET /status` include the
`storageMode`, physical `firstAvailableBlockHeight` and logical
`firstRetainedHeight`. The last field starts the inclusive window for
body queries, which ends at `finalizedHeight`. Genesis is always queryable
if locally present. A checkpoint installation starts its body window at
the next height, even before a successor arrives. The physical first
height is null when no body is available.

In `ARCHIVE` the window includes every local body. In `NORMAL` it follows
the selected retention length and network minimum. The server publishes
one window for both indexes at each finalized height. At an unchanged
height, explicit publication or restart loads the policy immediately.
The daemon also checks on its first tick after the five-second polling
interval. A request already running keeps its original window. These
limits affect queries. The [safety gate](sync-pruning-snapshots.md#retention-and-pruning)
continues to protect physical bodies for replay and audit.

Check `result.status` together with `result.error` for an unsuccessful
block, transaction or transaction proof lookup. The operational routes
`GET /block/{height}`, `GET /block/hash/{hash}`, `GET /tx/{id}` and
`GET /light/tx/{id}` return the same JSON directly. Lookup outcomes keep
HTTP 200 for compatibility.

| Status | Meaning |
| --- | --- |
| `PRUNED` | The indexed body or record is outside the local query window. An archive node can serve it. |
| `NOT_FOUND` | No matching entry exists in the local finalized index or the requested height exceeds the pinned tip. This supplies no proof about history omitted by a checkpoint installation. |
| `UNAVAILABLE` | The requested height lies in an uninstalled prefix, or the hash identifies a checkpoint with no local body. |

An index read or integrity failure produces a JSON-RPC internal error.
It cannot establish a negative lookup. `light_getHeaders` continues to
serve local finalized headers and their certificates across the window
boundary. Transaction proofs require the retained body.
When a source ID occurs more than once, the transaction lookup selects
its earliest visible record. Proofs only consider record IDs and actual
transaction IDs. An economic source ID alone yields `NOT_FOUND` for a
proof, even if its record is outside the query window.

## Operations and history methods

```text
nodo_getHealth
nodo_getMetrics
nodo_getPrometheusMetrics
nodo_getEvents
nodo_getStorageStatus
nodo_getCheckpoint
nodo_getPruningStatus
nodo_getArchiveStatus
nodo_getArchiveReplication
```

`nodo_getStatus` and `GET /status` expose `certifiedBlockAlarm` alongside
`running`. When a certified block halt is published, `nodo_getHealth`
reports `UNHEALTHY` and the last authenticated prefix remains queryable
while RPC runs. The [alarm investigation and reconciliation commands](../operations/certified-block-alarms.md)
are available only through the local CLI.

See [metrics and health](metrics-health-observability.md) for live status
and its limitations. Event queries accept optional `afterSequence`, `type`
and `limit`. The checkpoint query selects the latest stored checkpoint
unless given `height`. An empty checkpoint store yields `NOT_FOUND`.
A checkpoint can remain accessible after snapshot removal. Check
`snapshotStatus` in its result alongside `snapshotAvailable`. A local
regular snapshot file with a portable length within the configured
bounds gives `FOUND`. For paged snapshots the node checks the local
manifest and its checksum. The query does not read every shared page.
An absent snapshot recorded in the committed pruning manifest gives
`PRUNED`. Any other missing snapshot gives `NOT_FOUND`, including gaps
from older manifests that only recorded a count. Availability reports
file presence. Snapshot installation still requires full verification.

`nodo_getStorageStatus` reports the active window in
`pruning.firstRetainedHeight` and `pruning.retentionBlocks`. A zero
retention length means all available history. Physical deletion is
reported separately through `pruning.prunedHeight` and
`pruning.bodyDeletionBlocked`. `nodo_getPruningStatus` includes the same
window start and the reasons for blocking body deletion.
`blockBodyCandidateBelowHeight` accounts for local retention floors.
Only `blockBodySafeBelowHeight` expresses authorized removal and stays zero in V1. Storage and
checkpoint requests can return a retry error while a journal is pending
or a policy change awaits publication.

`nodo_getArchiveStatus` and the archive section of `nodo_getStorageStatus`
report `firstLocalIndex` and `inventoryReadable`. A node installed at an
authenticated checkpoint can have a nonzero starting index and no local
segments. Sealed counts include the historical prefix. Local counts and
byte totals cover only the published suffix. Check `inventoryReadable`
before interpreting a zero count. A gap in that suffix makes
`nodo_getArchiveReplication` return an error. A readable inventory
establishes neither independent replicas nor deletion authority.

The archive status field `rewardShareBasisPoints` describes a development
reference parameter. With `networkProofOfArchivalActive` false it grants
no payout. [Cooperative protection](../spec/adr-0018-cooperative-protection.md)
will require separate proof and credit queries under roadmap 8.8.

## Light client methods

```text
light_getCheckpoint
light_getHeaders
light_getAccountProof
light_getTransactionProof
```

Header requests require `fromHeight` and `maxHeaders`. The proof methods
require `address` or `transactionId`, respectively.

## Governance methods

```text
governance_status
governance_proposals
governance_getProposal
governance_getVotes
governance_getTally
governance_getDecision
governance_getExecution
governance_submitProposal
governance_submitVote
governance_submitExecution
```

The five `governance_get*` methods require `proposalId`. The decision
method returns the same data as the proposal lookup.

Proposal, decision and execution results include the numeric `outcomeCode`
from [GovernanceOutcome](../../include/node/GovernanceExecutor.hpp),
`proposalType`, `decidedAtHeight`, `executedAtHeight` and `executedAt`.
Parameter changes add `parameterTag`, `parameterValue` and
`parameterEffectiveHeight`. Payments add `treasuryRecipient`,
`treasuryAmountRaw` and `treasuryExecutableAtHeight`. Text motions add the
32-byte `motionId` in lowercase hexadecimal. Use the structured fields
for application logic. The [display text](../../src/node/GovernancePresentation.cpp)
in `detail` and `votes` may change with UI wording.

## Staking methods

```text
stake_status
stake_positions
stake_getPosition
stake_deposit
stake_topUp
stake_unlock
stake_withdraw
stake_pendingUnbonding
stake_validatorStake
stake_auditStatus
```

Pass `validator` to the status, pending unbonding and validator stake
queries. Use `positionId` for one position or an optional owner `address`
to filter the list. A position's `rewardsPendingRawUnits` belongs to
staking. It cannot report a provisional hour or a redistribution.

### Voting power at the next height

`nodo_getValidators` and `GET /validators` read a single finalized block,
identified by `height` and `blockHash`. The existing `validators`,
`validatorDetails`, `count`, `totalConsensusWeight` and `validatorSetRoot`
describe the economic registry at that block. Use the nested `votingSet`
for [consensus membership](../spec/adr-0003-epoch-validator-sets.md).

| Field | Meaning |
| --- | --- |
| `votingSet.height` | Height of the next block, starting at 1 after genesis. |
| `votingSet.validatorSetRoot` | Commitment to the frozen set for that height. |
| `votingSet.totalConsensusWeight` | Total weight eligible to sign at that height. |
| `votingSet.members` | Signing keys and their individual `address` and `consensusWeight`. |

`stake_status`, `stake_validatorStake`, `GET /stake/status/{validator}` and
`GET /stake/validator/{validator}` return the same height and block hash.
The top-level `consensusWeight` comes from the economic registry.
`votingSet.consensusWeight` gives the queried key's power at
`votingSet.height` and is zero for a key outside the set. During a rotation,
the previous key can still sign while the new key holds the stake. Count
only the weights in the frozen set when checking quorum.

## Request validation

[JsonRpcServer.cpp](../../src/node/JsonRpcServer.cpp) parses request bodies
with [nlohmann/json](https://github.com/nlohmann/json), pinned by SHA-256
in [NodoDependencies.cmake](../../cmake/NodoDependencies.cmake).

| Input | JSON-RPC error |
| --- | --- |
| Invalid JSON, including trailing data, invalid UTF-8, repeated object keys or nesting beyond 32 levels | `-32700` Parse error with null id |
| Empty HTTP body, batch or other non-object request | `-32600` Invalid Request |
| Unknown member outside `jsonrpc`, `method`, `params`, `id`, wrong or missing version, empty or non-string method, primitive params or invalid id | `-32600` Invalid Request |
| Unknown method | `-32601` Method not found |
| Missing required named argument or invalid block lookup height | `-32602` Invalid params |

Use an object for named `params`. Arrays pass envelope validation but
provide no named arguments. Only top-level parameter keys count. String
escapes, including `\uXXXX`, are decoded. Block lookup accepts an unsigned
64-bit integer or its decimal string without leading zeros.

The response echoes a string or integer `id` with its JSON type. Requests
with absent or null `id` still receive a response with `id: null`.

## Transaction submission

All write methods call [handleSubmit](../../src/node/NodeRpcServerHandlers.cpp).
Parsing takes place before acquiring the live runtime writer mutex. Only one
submission can wait for that mutex. Additional concurrent submissions return
a result with an `error` field indicating that admission is busy. With one RPC
worker a busy writer also triggers this response immediately. Retry with
bounded backoff. A successful admission refreshes the published mempool.
The transaction becomes part of the finalized history only after publication
of its block.

Use the correct parameter name for the signed envelope.

| Method | Envelope parameter |
| --- | --- |
| `nodo_sendTransaction`, `nodo_sendRawTransaction` | `params.tx` |
| `governance_submitProposal`, `governance_submitVote`, `governance_submitExecution` | `params.tx` |
| `stake_deposit`, `stake_topUp`, `stake_unlock`, `stake_withdraw` | `params.transaction` |

Encode the entire signed transaction with `core::Transaction::encode()`.
Hex-encode those bytes and substitute them for the placeholder below.
Serialize the resulting two lines as a **single JSON string** with
`\n` after each line, including the last.

```text
NODO_RPC_TRANSACTION_SUBMISSION_V2
transaction=<hex of signed transaction>
```

Even `nodo_sendRawTransaction` requires this wrapper. The REST route
`POST /submit` takes the two lines directly as its body, as demonstrated
in the [TCP integration test](../../tests/node/RealTcpThreeNodeEndToEndTests.cpp).
The signed transaction determines the operation. Method aliases submit
the same way and do not create, sign or enforce a particular transaction
type.

Check HTTP status, top-level `error`, then `result.error` and the admission
`result.status`, `txId` and `reason`. A missing parameter yields a JSON-RPC
error while a malformed envelope can yield `result.error`, both with HTTP
200. The node validates network admission, admits successful submissions
to its in-memory mempool and broadcasts them when gossip is attached.
Admission does not guarantee persistence or finalization.

The default local queue allows 256 pending transactions and 4,000,000
estimated units per sender. Submit consecutive nonces. For replacement,
increase both the fee and the fee per estimated unit by at least 10%.
The producer compares the next executable nonce of each sender by fee
per unit. Under pressure the node evicts lower-rate queue tails first.
When a pending transaction expires or falls below the next block price,
its dependent nonces also leave the queue. Check the confirmed nonce and
request a fresh estimate before resubmitting.
