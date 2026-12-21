# Diagnostics and Observability

## Offline checks

Use the [CLI walkthrough](../getting-started/verified-commands.md) for the
selected network and directory. On `testnet-candidate`, both
`testnet readiness` and `diagnostics` **require an explicit `--key-id ID`**.
Choose the validator key being evaluated. The development default is
`local-validator`. An observer with only a peer identity can serve RPC
without passing validator key readiness.

- `diagnostics` combines genesis, key policy and manifest data. Inbound and
  outbound connection counts, discovery activity and import status are
  placeholders in this command. Query a running daemon for live data.
- `testnet readiness` uses manifest counts, safety and key checks. With
  finalized blocks above height zero it attempts runtime reload and audit.
  At genesis, chain and treasury checks have no finalized blocks to assess.
  Read the `Readiness` field and individual check results. A report can
  return exit code 0 while reporting `NOT_READY`.
- `alarm status` inspects local certified block evidence without loading
  validator keys. A pending alarm blocks signing and makes readiness fail.
  Use [offline verification and reconciliation](certified-block-alarms.md)
  before restarting a halted signer.

## Live RPC

Use the [daemon's configured RPC endpoint](tcp-node-runtime.md). Call
`rpc_methods` over JSON-RPC at `POST /rpc` or `POST /jsonrpc` to list the
registered methods.

| HTTP GET | JSON-RPC method | Result |
| --- | --- | --- |
| `/status` | `nodo_getStatus` | Local tip, finalized height, round, peer counts, encrypted sessions and mempool size |
| `/health` | `nodo_getHealth` | Status, healthy flag, reasons and metrics |
| `/metrics` | `nodo_getMetrics` | Health status and metrics including governance, events, sync and runtime information |
| `/metrics/prometheus` | `nodo_getPrometheusMetrics` | Prometheus text, returned as a string over JSON-RPC |

HTTP 200 on the health route indicates a successful request. Inspect the
report body. The [default health policy](../../include/node/HealthCheckService.hpp)
uses **local tip height minus local finalized height** as its finality lag.

| Status | Default conditions |
| --- | --- |
| `UNHEALTHY` | Pending certified block alarm, invalid policy, invalid or halted runtime, or lag of at least 50 blocks |
| `DEGRADED` | No unhealthy condition and at least one warning about unavailable RPC, unhealthy sync, a sync failure in the last 300 seconds or lag of at least five blocks |
| `HEALTHY` | No warning or unhealthy condition |

An isolated observer at genesis can report `HEALTHY` with zero authenticated
peers. Check peer sessions and compare finalized heights and hashes across
nodes separately. The health endpoint itself is unavailable if RPC failed
to start.

On a certified block halt, an active RPC listener can still serve the
last authenticated state. Check `certifiedBlockAlarm` on `/status`,
`metrics.runtime.certifiedBlockAlarm` on `/health` and `/metrics`, or
`nodo_certified_block_alarm` in Prometheus. The alarm commands and raw
evidence are local only. If the daemon has stopped, inspect the directory
with the CLI.

## Logs

[Library logging](../../include/utils/Logger.hpp) emits one JSON object per
line on standard error, with `time_unix_ms`, `level`, `component` and
`message`. Set `NODO_LOG_LEVEL` before startup to `TRACE`, `DEBUG`, `INFO`,
`WARN` (default) or `ERROR`. CLI errors can share that stream as plain text.
Human-readable command results and password prompts use standard output.

## Sharing diagnostics

Treat current output as private. Inspect it locally before sharing any
excerpt. Keep credentials, account queries, identifiers, network addresses,
local paths and full payloads out of public reports. Preserve original
evidence and journals in the protected data directory. Prepare a separate
redacted copy for support. Never change a signed record for publication.

[ADR 0022](../spec/adr-0022-privacy.md) requires future operator tools to
offer reviewed exports, explicit consent and retention controls. The
current metrics and debug routes do not establish those guarantees.
