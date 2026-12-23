# TCP Node Runtime

`nodo node run` starts a foreground process. Use the [verified command sequences](../getting-started/verified-commands.md)
to initialize separate directories and exercise the daemon. Give each process
its own peer ID, TCP and RPC endpoints, and peer identity.

## Choose the role before starting

| Role | Required material | How to check it |
| --- | --- | --- |
| Observer | An Ed25519 user key for signed peer identity. In a new local directory use `keys create --type user`. Keep consensus keys out of this directory. | `keys list` should show the intended user key. The daemon can receive, validate, sync and relay without a local vote signer. |
| Validator | The peer identity plus a BLS consensus key for an eligible validator. The single-validator local example creates both with `keys create --type both`. | Compare the validator key address from `keys list` with `validator list`. Check observed participation and finality on peers. |

`--identity-key ID` defaults to `local-user`. A missing, unreadable, wrong-type
or policy-rejected peer identity prevents startup. `--validator-key ID`
selects the consensus signer. If omitted, the CLI still tries
`local-validator`. A failed load of the optional validator key, even for an
explicit ID, can leave the daemon running without that signer. A loaded key
that fails the network safety check blocks startup. The startup banner
does not certify either role.

Every validator signature passes a persistent double-sign guard. By
default it is `runtime/signing_guard.nodo` in the data directory.
`--signing-guard PATH` names another file. Every process that holds the
same validator key, such as a standby, must name the same file. An
unreadable guard, or one for another key or network, prevents startup.
Never delete a guard or restore an older copy: it would forget which
votes and proposals were signed.

On `testnet-candidate`, use the shared [operator genesis](networks-and-data-directory.md#testnet-candidate-genesis-ceremony)
and encrypted keys. If you created a user key with a custom ID, pass the
matching `--identity-key`. The owner address, the peer identity and the
consensus signing key serve different purposes.

## Network endpoints

- `--listen` sets the TCP peer endpoint. The default is `127.0.0.1:9000`.
  Use an IPv4 literal. Repeat `--peer NAME@IPV4:PORT` for static peers,
  using their peer IDs and TCP ports.
- The orchestrator reserves the next port number for discovery, so TCP port
  65535 fails startup. [DiscoveryService](../../src/p2p/DiscoveryService.cpp)
  attempts to bind UDP on **all IPv4 interfaces** at TCP port + 1, even
  when the TCP address is loopback. Isolate the development network or
  restrict inbound UDP. A discovery bind failure can leave TCP running.
- `--rpc-listen` defaults to `127.0.0.1:8545` and accepts IPv4, bracketed
  IPv6 or a resolvable host name. Keep this unauthenticated service private.
  RPC startup failure is nonfatal. Even when the CLI prints
  `RPC listening`, query [health and metrics](diagnostics-and-observability.md)
  and check the network, genesis and local peer ID on the responding server.

## Startup, consensus and restart

The CLI resolves the genesis and loads the keys before starting the daemon.
[NodeOrchestrator](../../src/node/NodeOrchestrator.cpp) initializes an
uninitialized directory if it has the required inputs. Otherwise it reloads
persisted state. Use explicit `init` first for the local CLI flow because
development key creation requires a manifest.

The CLI calls `NodeDaemon::tick` and sleeps 50 ms between iterations.
The orchestrator drives TCP, gossip, block sync and consensus synchronously.
Processing time adds to that interval. Discovery and RPC use separate workers.
RPC state queries use the [published view](../architecture/storage-and-reload.md#committed-rpc-views)
without taking the daemon's writer mutex. Transaction submission is serialized
with consensus and gossip admission. A busy admission response can be retried
with backoff.

[NodeDaemon](../../src/node/NodeDaemon.cpp) scans the local persistent
mempool at most once per second for CLI submissions. It validates pending
transactions before admission and relay. [RPC submissions](../development/json-rpc-public-api.md#transaction-submission)
go directly through live admission. Check block inclusion separately.

The proposer uses the frozen validator set for the height. PREVOTE can
lead to a lock and PRECOMMIT.
An aggregate PRECOMMIT quorum certificate is required for finality.
A connected process may remain idle without a transaction or eligible system
work. The [local genesis time](../getting-started/quick-start.md) also limits
progress on an earlier clock. Use the [networked devnet](local-testnet.md)
to exercise multi-validator finality.

Stop with Ctrl+C and wait for the process to exit. Keep the data directory,
keys and consensus recovery record together. The record names a proof file
beside it (`consensus_round.nodo.valid-<sha256>`). Copy both, or the
daemon refuses to start. With the daemon stopped, use
`node reload` to reconstruct the persisted tip. Use `chain audit` to
verify the monetary and treasury reports against finalized history. Daemon,
CLI and sync publish both reports through the same transaction maintenance
step. If publication is uncertain or maintenance fails, preserve the journal
and reload before signing. See [what restart checks](../architecture/storage-and-reload.md#what-restart-checks).
Restart by
running the original `node run` command with the same profile, data directory,
identity and peer options. The daemon also checks recovery height, round,
start time, historical validator set and expected proposer. Missing or
inconsistent recovery data can prevent consensus startup. Preserve the files
for diagnosis. Never discard signing history or run a second signer for the
same validator. See [storage and reload](../architecture/storage-and-reload.md)
and the [open consensus requirements](../roadmap.md).

## RPC limits

The [Asio server](../../include/node/NodeRpcServer.hpp) defaults to four
workers. An HTTP connection serves one request or upgrades `GET /events` to
a WebSocket stream. Use `POST /rpc` or `POST /jsonrpc` for JSON-RPC.

| Limit | Default | At the limit |
| --- | --- | --- |
| Concurrent connections | 128 including WebSockets | Further connections close unanswered |
| WebSocket sessions | 32 | HTTP 503 |
| Whole request and HTTP response write | 10 seconds each | Connection closes |
| Request and header sizes | 64 KiB total, 16 KiB headers | HTTP 413 or 431 |
| Per-client IP | 3,000 accepted requests per 60-second window | HTTP 429 |
| Queued WebSocket writes | 256 | Further enqueue closes the stream |

Malformed requests get HTTP 400. Transfer encoding gets HTTP 501.
Use `Content-Length` to frame request bodies. Unmasked WebSocket client
frames close the stream.
