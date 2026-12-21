# Metrics, Health and Observability

## Endpoints

The [RPC handlers](../../src/node/NodeRpcServerHandlers.cpp) collect
metrics from a single [committed view](../architecture/storage-and-reload.md#committed-rpc-views)
per request. The worker samples the event bus separately. Storage metrics
are omitted if the on-disk manifest changes or a journal is pending.
The [operator guide](../operations/diagnostics-and-observability.md)
lists the HTTP and JSON-RPC routes and health thresholds. The JSON-RPC
methods take empty params.

| GET | JSON-RPC | Payload |
| --- | --- | --- |
| `/health` | `nodo_getHealth` | Health report, reasons and runtime metrics |
| `/metrics` | `nodo_getMetrics` | `healthStatus` and `metrics`, including `history` when a data directory is attached |
| `/metrics/prometheus` | `nodo_getPrometheusMetrics` | Text exposition, encoded as a string in JSON-RPC |

## Metrics snapshot

[NodeMetricsCollector](../../src/node/NodeMetrics.cpp) copies values from
the runtime, sync health tracker and event bus. Interpret them as local
observations.

- `height` and `latestHash` identify the local tip. `latestStateRoot` is
  the block's optional root and can be empty at genesis. `finalizedHeight`
  is capped at `height`. A zero `finalityLag` says nothing about remote
  heights.
- `peerCount` counts entries in the peer manager. Check encrypted sessions
  in `/status` separately. `validatorCount` counts active validators on
  the chain, including when the local process is an observer.
- `mempoolSize` counts pending entries. `blockCandidateTransactionCount` is
  the size of the unfiltered preview, capped at 20.
- `governance` counts active, approved, executable at the next height and
  executed proposals. `events` describes the in-memory event buffer.
- `sync` includes status, import and failure counters, and the latest
  failure time and reason. A disabled tracker can report healthy.
- `rpc` and `runtime` describe the process. A listener that failed to
  start cannot report its own startup error through these endpoints.
- `runtime.certifiedBlockAlarm` identifies a halt with pending certified
  execution evidence. The published view keeps the last authenticated
  tip. A plain storage halt can report `halted=true` with this flag false.
  Use [the incident procedure](../operations/certified-block-alarms.md)
  to verify the original evidence offline.

The daemon attaches its data directory for storage collection on both
metrics routes. The health route skips this step. History reports
checkpoint age, pruning, directory size, archive segments and self-audit
results. The collector leaves `archiveReplicationMin` and
`archiveReplicationAvgBasisPoints` at zero. These fields cannot establish
replica coverage.

## Prometheus

The [exporter](../../src/node/PrometheusExporter.cpp) labels metrics by
`chain_id`, `network` and `peer_id`. The `nodo_health_status` gauge maps
`HEALTHY` to 0, `DEGRADED` to 1 and `UNHEALTHY` to 2. Compare
`nodo_finalized_height` across peers and monitor scrape failures alongside
the reported status. The archive replication gauges have the same
limitation as their JSON counterparts.
Alert on `nodo_certified_block_alarm` equal to 1. The gauge uses the
common labels and omits block hashes, operator paths and diagnostic text.

## Privacy requirements for release

Keep the current exporter on a restricted operator endpoint. A future
public exporter must omit stable peer, customer and device labels.
Apply the same field policy to JSON, Prometheus, alerts, traces and
proxy logs. Record method names and route templates instead of request
contents or concrete paths containing account or transaction identifiers.
Use bounded local counters for rate enforcement. Verify aggregate reports
and redacted support copies against [ADR 0022](../spec/adr-0022-privacy.md).
Keep original alarm evidence available locally for verification.
