# Certified block alarms

If Nodo stops signing after receiving a certified block, keep that
validator offline until the incident is understood. Restarting the daemon
cannot approve the block. Only a local operator can request reconciliation.
None of the alarm commands loads a signing key or casts a vote.
These procedures apply to the live node data directory. The separate
[`verify-v1` utility](../protocol/v1-verification.md) checks offline input
and has no runtime signer to halt.

## Identify the failure

| Observation | Meaning | Next step |
| --- | --- | --- |
| Rejected peer message, no alarm | The input failed the checks needed to establish a valid next-block certificate. Examples include an incorrect parent, a bad signature or a mismatched validator set. | Inspect sync and peer diagnostics. A peer's claim of finality alone cannot authorize a block. |
| `EXECUTION_DIVERGENCE` | The block extends the selected history and the node verified the QC, but local execution rejected it. | Compare the commitments and replay the same certified input. Do not replace it with a different block at the same height. |
| `INTERRUPTED_EXECUTION` | The node prepared evidence before executing a verified block and did not finish. | Investigate the interruption. This category alone cannot establish a protocol disagreement. |
| `LOCAL_STORAGE` or `LOCAL_HISTORY` | Local persistence or historical data prevented the operation. | Check disk space, permissions, access conflicts and the integrity of the original history. Preserve the evidence and retry verification after repair. |
| A finalization journal remains, no alarm | Publication, rollback or maintenance needs recovery. | Follow [finalization recovery](../architecture/storage-and-reload.md#finalized-block-persistence). |
| The record cannot be read or verified | The node cannot establish a safe outcome. | Preserve the entire directory. Recover from independently verified material for the same chain and signer, or escalate for investigation. |

During execution the node can briefly hold a prepared record. Inspect an
incident with the daemon stopped and the history writer lock available.
A failed status request or an unavailable RPC endpoint does not establish
that the directory is clear.

## Preserve and inspect

1. Stop automatic restarts and keep other processes using the same signing
   identity offline. Preserve the original directory on protected storage
   before recovery. Include both journals when present, the signer and
   consensus recovery records, the manifest, checkpoint proof, block files,
   store and `runtime/certified_alarm.nodo`. The preparation before
   execution uses this file alone. After a rejection,
   `runtime/certified_alarm.guard` stores a second copy of the diagnostic
   so that losing the primary cannot unblock signing. If either file is
   damaged, restore its exact bytes from verified evidence. Preserve both
   copies. Protect key material separately from any diagnostic information
   you share.
2. Record the build revision, network, genesis ID, directory, logs and
   previous finalized height and hash. Use the installed directory in the
   following commands. The examples use `validator`. An optional
   `--network NAME` must match the installed network.

```sh
nodo alarm status --data-dir validator --json
nodo alarm verify --data-dir validator --json
```

`status` reads the evidence. It does not verify the certificate by replay.
Successful commands print to standard output. A failed command returns
exit code 1 and writes its diagnostic to standard error. With `--json`,
read `success`, `status` and `reason` together. `UNKNOWN` or a failed
inspection should prompt investigation even if `pending` is false.
Retain the complete output, especially `alarmId`, `category`, `source`,
`stage`, `detail`, `baseHeight` and `height`. The base identifies the
published prefix at the time of the incident. The current [wire limit](../../include/core/ProtocolLimits.hpp)
allows one block per sync response. For staged execution beyond the
published prefix, the alarm preserves the intermediate blocks and
certificates needed for replay. Compare `genesisConfigId`,
`baseHash`, `baseStateRoot` and, for a pinned installation,
`checkpointProofHash` against your recorded installation and finalized tip.
The parent's commitments can differ from this base within a batch.

`verify` checks the installed genesis and the authenticated base, replays
the history, verifies the QC against the historical set and tries the
certified transition locally. It can finish journal recovery and rebuild
derived indexes. It leaves the alarm in place and does not publish the
pending block. A successful check of the evidence can still report
`executable=false`. Inspect all three flags.

| Output | Decision |
| --- | --- |
| `pending=true` | Signing remains blocked. |
| `verified=false` after verification | Do not reconcile. Investigate the failure in `reason`. |
| `verified=true`, `executable=false` | The evidence is authentic and the local node still cannot execute it. Keep the signer offline. |
| `verified=true`, `executable=true` | Compare the exact incident against independent evidence before approving it. |

Compare `parentHash`, `parentStateRoot`, `blockHash`, `certificateHash`,
`validatorSetRoot`, `stateRoot` and `receiptsRoot` with a separately audited
history for the same genesis and protocol. Check the historical validator
set, threshold, round and signers, especially at an epoch boundary. Different
valid signer subsets can certify the same block. A different QC hash calls
for independent verification of the actual certificate.
`localStateRoot` and `localReceiptsRoot` are null when execution stopped
before computing them. If execution diverges, reproduce it in an isolated
copy without validator keys, confirm the applicable protocol rules and
correct the local fault before repeating verification. Escalate conflicting
certified histories to the network operators. Peer counts cannot resolve
such a conflict.

## Reconcile and restart

After investigating the cause, copy the reviewed 64-digit lowercase
`alarmId` into the command below. The value is specific to the evidence.
Keep inspection and human approval separate. Never pipe the current ID
directly into automated recovery.

```sh
nodo alarm reconcile --data-dir validator --alarm-id "$REVIEWED_ALARM_ID" --json
nodo alarm status --data-dir validator --json
```

Reconciliation checks the approved ID, verifies the evidence again and
requires local execution to agree. It uses the ordinary finalization
transaction for the approved history. If publication was interrupted,
preserve the journals and check the same incident again. If the exact
block and certificate already reached the durable tip, the retry checks
their bytes against the evidence before completing archival. Never delete or
edit an alarm, roll back a signing watermark, or substitute another
validator's data directory to resume signing.

Confirm `reconciled=true`, `pending=false` and a subsequent `CLEAR` status.
Keep the archived evidence in `runtime/certified_alarm.<alarmId>.resolved`.
Reload the node with the installed network selected. Run `nodo chain audit`
for a chain starting at genesis or `nodo checkpoint audit-suffix` for a
pinned installation. Compare the committed block hash, height and state
root with the reviewed incident. Resume a single signer only after all
checks pass. Monitor [health and finality](diagnostics-and-observability.md)
after restart.

[CLI recovery tests](../../tests/app/CommandLineAlarmTests.cpp) exercise
interruption, malformed evidence, wrong approval, reconciliation, restart
and the next finalized block.
