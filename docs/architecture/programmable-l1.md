# From fixed functions to a programmable Layer 1

[ADR 0017](../spec/adr-0017-programmable-l1.md) sets the release policy.
This review records the requirements for a future V2 specification and the
choices that still need evidence. Nothing here activates V1 or V2. The
[development node](architecture-overview.md) remains a separate profile.

## What V1 must preserve

The reusable unit is a complete, deterministic transition for one version.
Given a pinned network, authenticated parent state, finalized rule schedule,
height, consensus context and canonical candidate bytes, it must either
reject with the specified error or derive exactly one ordered change set,
receipts, resource totals and roots. Consensus validates those results
before voting. Storage publishes the certified result atomically. Peers,
RPC, plugins and local configuration cannot supply execution rules.

| Existing boundary | V1 work that will also support V2 | Roadmap |
| --- | --- | --- |
| [V1 codec](../../src/serialization/V1CanonicalCodec.cpp), [upgrade reference](../../src/consensus/V1UpgradeSchedule.cpp) and [closed dispatch](../../src/consensus/V1FixedFunctionPolicy.cpp) | Keep historical decoders and signing domains immutable. Derive the allowed version and exact hashes from finalized history before accepting a header. Validate every embedded object under its own historical context. | 2.1, 2.13, 7.1 |
| [Transaction router](../../src/core/TransactionExecutionRouter.cpp), [domain executor](../../src/node/ProtocolTransactionDomainExecutor.cpp) and [block pipeline](../../src/node/RuntimeBlockPipeline.cpp) | Replace development shortcuts with one checked transition for building, validating, replaying and importing. Use a bounded transactional view and discard failed previews. Only the native pipeline can publish state. | 3.1, 3.6, 3.10–3.14, 4.8 |
| [Domain codec](../../src/node/ProtocolDomainCodec.cpp) and [state root](../../src/core/StateRootCalculator.cpp) | Keep logical keys, proofs and root algorithms independent of disk layout. The development account tree and domain hashes cannot stand in for V1's 13 ordered domains. Compare incremental updates against full reconstruction. | 1.9, 3.15–3.19, 5.3, 5.10 |
| [Resource meter](../../src/economics/V1ResourceFee.cpp) and [monetary validation](../../src/node/RuntimeMonetaryValidation.cpp) | Bind prices and limits to historical rules. Reconcile receipts, reserve debits, authorized issuance, burns and locked lots independently at each height. Bound every native handler even in the absence of user traffic. | 3.12, 3.16, 3.18, 3.22, 6.1–6.14 |
| [History migration](../../src/node/history/StorageMigration.cpp), [RPC](../../src/node/NodeRpcServer.cpp) and [network profiles](../../src/config/NetworkProfileRegistry.cpp) | Separate local schema upgrades from consensus transitions. Expose bounded snapshots of finalized state to readers. Authenticate every checkpoint and isolate network identities. | 3.9, 3.15, 5.3–5.10, 8.1–8.5 |

These are obligations on the actual consuming paths. V1 needs no VM adapter
or generic transaction escape hatch. Preserve [V1 bytes](../spec/adr-0008-canonical-binary.md),
[fixed dispatch](../spec/adr-0011-fixed-function-v1.md), the
[fee and system work budget](../spec/adr-0009-resource-fees.md) and
[transition vectors](../spec/vectors-v1.md#state-transition-vectors) as
permanent replay tests. The header codec rejects internally inconsistent
versions. A structurally valid successor can still be unauthorized.

## Execution profile selection

Prefer EVM compatibility for contract developers. Assess execution,
transaction encoding, wallet signing, tooling, RPC and proofs separately.
Nodo keeps its own chain identity, finality, economics and history proofs.
Publish a matrix of supported, adapted and rejected features with a test
and rationale for every deviation. Do not claim Ethereum equivalence.

| Candidate | Benefit to test | Cost or reason to reject |
| --- | --- | --- |
| Embedded [EVM](https://ethereum.org/developers/docs/evm/) with a narrow host interface | Solidity bytecode and ABI reuse, wallets, auditors and [execution specifications and tests](https://github.com/ethereum/execution-specs) | Fork maintenance, host call safety, state growth and differences in addresses, fees and proofs |
| Deterministic WebAssembly subset | More control over host functions and resource costs | Must define a deterministic subset, instrumentation, ABI, SDK, wallet support and an independent oracle |
| Custom VM | Direct fit to native capabilities | New toolchain, verifier, semantics, auditors and reference clients require separate justification |

In 9A compare isolated engine benchmarks using the same workloads, reference
hardware and threat model. Publish what was measured and what was modeled.
Define budgets for p95 and p99 execution and finality, worst block validation time,
peak memory, random reads and writes, proof size, state growth, catch-up
and archival recovery. Include token transfers, deployment, nested calls,
storage churn and deliberately expensive failing programs concurrent with
evidence and epoch work. Publish limits **before** trials. Reject any
candidate with nondeterministic results, a privilege escape, unbounded
work or missed safety budgets. Verify the estimates end to end in 9B–9D.

If EVM wins, pin the fork, EIPs, bytecode versions, code and initcode limits,
precompiles, host ABI and test corpus by digest. Specify every environment
opcode including chain ID, height, time, fee recipient, historical block
hashes, base fee and randomness. Use only authenticated data. A proposer
hash cannot be advertised as unbiased randomness. Define call, create,
delegate and static contexts, call depth, memory expansion, return data,
[warm and cold accesses](https://eips.ethereum.org/EIPS/eip-2929),
[refund caps](https://eips.ethereum.org/EIPS/eip-3529) and
[SELFDESTRUCT](https://eips.ethereum.org/EIPS/eip-6780). Reject unsupported
transaction types, blob data and opcodes according to the pinned profile.
An upstream fork or library update never changes consensus automatically.

## One block, one execution order

1. Verify the version, parent and mandatory native work. Define the V2
   order of migration, epoch events, evidence, user operations and settlement
   with explicit tie breaks and error priority. Reserve non-starvable
   bytes, work and proof capacity for each required native step.
2. Order native and contract transactions in one committed sequence. Each
   reads the preceding result. Specify admission, replacement, fee ordering,
   nonce gaps and dependencies across the two pools of operations. Parallel
   execution requires equivalence to this sequential reference.
3. For each VM transaction validate the signed envelope, nonce, intrinsic
   gas, caps and maximum affordability. Debit the specified upfront fee
   and advance the nonce once.
   Run a disposable call frame over a journal. Only allow bounded host
   operations on the caller's permitted state. Specify nested call rollback,
   reentrancy, static context, log ordering and value conservation. No network,
   local clock, file access, validator keys or calls into native governance.
4. Recompute receipts, resource usage, supply and every root before voting.
   Validate block bodies and availability independently of the proposer.
   Publish the certified native and execution results in one crash-safe
   commit. Rebuild derived indexes from that history.

| V2 outcome | Required result |
| --- | --- |
| Invalid envelope, bad nonce, insufficient funds, invalid native transition or block limit violation | Reject the candidate. Publish no writes, fees or receipts. |
| Successful call or creation | Settle one nonce and fee, commit permitted writes, value changes and ordered logs. |
| Top-level [REVERT](https://eips.ethereum.org/EIPS/eip-140) | Discard execution writes, value transfer and logs. Keep the nonce and charge gas used. |
| Out of gas or exceptional halt | Revert that frame and consume its allocated gas per fork. A caller may handle a child failure. A failed top-level call retains its nonce and applicable charge. |
| Local storage failure, unavailable rules or engine fault | Stop signing, preserve recoverable state and diagnose. A local failure cannot manufacture a consensus receipt. |

V1 retains its own rejection and receipt rules. Specify V2 canonical
receipt status, type, transaction index, per-transaction and cumulative
gas, effective price, native effects, created address, logs and bloom.
Bind ordered receipts and state to the QC-authenticated header. Separate
simulation return or revert data from committed fields. Define the precise
mapping to [Ethereum receipt status](https://eips.ethereum.org/EIPS/eip-658).

## Gas, identity and monetary integrity

Keep native 32-byte account IDs and Ed25519 authorization separate from
[Ethereum accounts](https://ethereum.org/developers/docs/accounts/).
Specify 20-byte address derivation for externally owned accounts using
Keccak and secp256k1, and separate rules for contract creation. Define
collision handling, nonces, canonical signatures and checked conversions
between native `u64` amounts and 256-bit execution values. Never truncate
a native ID or infer ownership from an address in another namespace.

Assign distinct numeric execution chain IDs. Pin the mapping to the
original V1 genesis hash in the governed V2 upgrade bundle. Commit it
directly in a fresh V2 genesis. Standard [chain-bound signing](https://eips.ethereum.org/EIPS/eip-155)
covers the numeric ID alone as the network discriminator. Check collisions
before release and reject unprotected legacy signatures. Pin support for
[typed envelopes](https://eips.ethereum.org/EIPS/eip-2718),
[access lists](https://eips.ethereum.org/EIPS/eip-2930) and
[dynamic fees](https://eips.ethereum.org/EIPS/eip-1559). Document any
extra domain binding and its effect on unmodified wallet signatures.

For the dynamic fee candidate, check `maxFee >= baseFee` and
`maxPriority <= maxFee`. Require funds for `value + gasLimit × maxFee`
plus any separately specified charge. Compute
`price = baseFee + min(maxPriority, maxFee - baseFee)` and settle
`chargedGas × price` once. Under [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559)
the observable upfront gas debit is `gasLimit × price`. Refund unused
gas at that price. Test the balance visible inside calls. Specify integer
base-fee evolution, caps, refund order, rounding, overflow and failed-call
fees. Under [ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md)
burn the full charge, including any priority component. No proposer or
treasury credit follows from gas. Document this difference from Ethereum.
Preserve V1's full burn on historical replay.
Every V2 debit needs exactly one destination or recorded burn. Map each
signature, byte, read, write, proof and storage expansion to its charge and
hard limit. Bound aggregate block cost independently of gas refunds.

**Preferred model to test.** Use a native reserve for NODO exposed to the
execution domain. Only explicitly authorized deposits of spendable lots
enter it. Exclude staking, unbonding, proposal deposits, treasury and
provider bonds. Also exclude both native service reserves, the creator
lock and restricted bootstrap exits. A withdrawal consumes the execution
claim once and creates a traceable native lot for an explicit destination.
Specify a bounded,
authenticated reserve ledger with origin commitments, replay protection,
receipt IDs and deterministic consolidation. Avoid scanning all deposit lots
to pay a fee or redeem a claim. Reject a model that loses provenance.

At each settled transaction require both identities, with checked wide
intermediates and range checks before narrowing. Verify changed balances
and aggregate deltas incrementally. Compare with an independent full
reconstruction in audits and recovery.

- `live native supply = genesis + authorized mint - non-slash burns - effective slash burns`.
  Count the execution reserve once, separately from both service reserves
  and the creator lock. A release of principal has zero issuance delta.
- `reserve in native raw units × scale = sum of execution balances + burn remainder`.
  These amounts partition the reserve. Never add them to supply again.
  The committed, unspendable remainder starts at zero and stays below
  `scale`. It is distinct from spendable user dust.

V1 has `10^8` raw units per NODO. Evaluate `scale = 1` with eight decimals
against `scale = 10^10` for eighteen decimals. With the latter, depositing
three raw units credits 30 billion subunits. Considering principal only
with fees funded separately, transferring one subunit leaves 29,999,999,999
with the sender. They can withdraw two raw units and retain 9,999,999,999
subunits. Never round up, erase dust or burn a fraction
of a native lot. One candidate requires prices settled natively, expressed
in execution subunits per gas, to be multiples of the scale, including
base-fee updates and charged priority components. Test minimum prices,
fragmentation, wallet compatibility, overflow, failed withdrawals and
conservation before fixing the scale. Specify reserve debits for every
native payout or burn and reconcile the entire charge once.

Test forced transfers to reserved destinations and
[creation and self-destruction](https://eips.ethereum.org/EIPS/eip-6780)
in one transaction with the contract itself as beneficiary. If the fork
destroys a subunit balance, aligned gas prices alone cannot preserve backing.
One candidate for an authorized sink of `d` subunits is to accumulate
`total = burn remainder + d`, burn exactly `floor(total / scale)` raw
units from the reserve once and commit `total mod scale` as the new
remainder. Include both deltas in receipts and undo both on frame rollback.
Test repeated sinks across transactions and independent supply audits.
Reject the profile if any sink lacks an authorized, exact accounting rule.
Publish any deviation.

Exercise [ERC-20](https://eips.ethereum.org/EIPS/eip-20),
[ERC-721](https://eips.ethereum.org/EIPS/eip-721) and
[ERC-1155](https://eips.ethereum.org/EIPS/eip-1155) transfers, approvals,
callbacks, events, metadata and failure cases. Contract assets and logs
confer no native NODO, fee credit, stake, voting power or reward rights.
Test counterfeit symbols, malicious callbacks and spoofed transfer events.

## Payments and applications

[Native checkout](../spec/adr-0021-everyday-payments.md) uses a direct
transfer and verifies its actual recipient credit. It must remain usable
without depending on any deployed application. Keep orders and merchant
receipts at the client. Preserve public execution receipts.
Make the signing surface visibly distinct for a native transfer, a VM
deposit or withdrawal, a token approval and a contract call.

Use same-chain swaps and conditional escrow to test programmable exchange.
Check actual input, minimum received, exact asset identity, deadlines,
permissions, release and refund conditions. Require bounded execution,
rollback of failed value transfers and reconciliation of any gas charge.
Verify the final exit back to native lots separately. No application event
can authorize a native payment, reward or extra issuance. Treat calldata,
storage and event logs as public under [ADR 0022](../spec/adr-0022-privacy.md).

## State, protection and public interfaces

- Specify a versioned commitment over the native and execution roots.
  Define domain-separated keys and hashes for accounts, nonces, balances,
  code and per-account storage. Commit to code by hash and require verified
  code bytes before execution. Define empty and deleted keys, proof of
  absence, gas and receipt commitments, chunk proofs, database versioning,
  caches and garbage collection. Price persistent growth and bound the
  worst case for full, pruned and archival nodes.
- Preserve [Proof of Protection](../overview/proof-of-protection.md) and
  [Proof of Archival](../spec/adr-0014-bounded-storage-and-proof-of-archival.md)
  as native functions. Authenticate assignments, retained code and history,
  proof deadlines and settlement from finalized data. Require independently
  recoverable replay before pruning code, state changes, receipts or logs.
  Follow [ADR 0019](../spec/adr-0019-protection-work.md) for service
  evidence and [ADR 0018](../spec/adr-0018-cooperative-protection.md)
  for complete hours, redistribution and bounded settlement. Count each
  underlying service once. Neither gas spent nor a contract event
  earns protection credit. No reward can bypass the issuance cap or count
  work twice. Keep governance snapshots, timelocks, validator liability,
  slashing and treasury authorization outside
  the VM. New privileges require a reviewed protocol upgrade.
- Keep `nodo_*` methods and define an explicit [execution API](https://github.com/ethereum/execution-apis)
  subset for chain ID, raw submission, fee estimates, calls, balances,
  code, storage, blocks, transactions, receipts, logs and subscriptions.
  Separate decoders, error codes, native and execution hashes, pending views
  and finalized tags. Specify pagination, retention gaps and index recovery.
  A native proof cannot be returned as an [Ethereum account proof](https://eips.ethereum.org/EIPS/eip-1186)
  without matching verification semantics. Provide a native proof path
  from each exposed commitment to trusted finality.
- Simulate on immutable bounded views outside the consensus lock. Cap gas,
  output, concurrency, history ranges and batches. Separate public, debug,
  administration and signing services. Test hostile workloads against
  validator deadlines, SDKs, explorers and independent wallets.

## Two qualification paths

**Existing noncommercial network.** Publish reproducible rules, vectors
and a nonzero migration commitment. Follow [ADR 0010](../spec/adr-0010-protocol-upgrades.md)
with snapshot voting, timelock, four complete intervening epochs and first
height `A` of a future epoch. Cancel only through `A-2`. Verify the exact
successor commitment and old PRECOMMIT QC at `A-1`. At `A`, authenticate the
old parent under its original rules and apply the pinned migration once
before user work. Keep the network identity, sets, balances, lot lineage,
nonces, schedules, supply counters, pending actions and historical evidence
windows. Preserve all existing obligations, including retained history.
Initialize new execution namespaces and reserve empty. Specify initial gas
parameters and new native domains explicitly. Never infer deposits.

Bind the migration witness to the old finalized root and computed new root.
Use bounded staging and a recoverable journal. Prove restart at each write
selects either the complete prior checkpoint or the complete new result.
Revalidate the mempool. Test conflicting releases, unavailable engines,
malformed snapshots and old offenses after activation. Require two clients,
a clean replay, an upgraded store and restored checkpoints to agree.
Unsupported nodes halt at activation. Recovery cannot rewind finality.

**Fresh commercial network.** Independently rehearse the V2 genesis
schema, network identifiers, keys, allocation, native security parameters,
rule hashes, execution initialization and first contract deployment.
Reject test-network authorizations and checkpoints. Reproduce the
[single-author assembly](../operations/networks-and-data-directory.md#single-author-genesis-for-the-successor)
without importing test keys or allocations. Check the four-year creator
lock, both service reserves and zero opening treasury. The upgrade path
cannot recreate any fresh allocation. Publish separate genesis and upgrade
fixtures, build digests, measurements and audit reports. Both paths must
pass [Phases 9A–10](../roadmap.md) before any commercial use.
