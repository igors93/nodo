# Payment privacy and recovery boundaries

This is the Phase 1 reference policy for [everyday payments](everyday-payments.md)
under [ADR 0022](adr-0022-privacy.md) and [ADR 0021](adr-0021-everyday-payments.md).
The rules apply to reference clients, registers and services used in
isolated qualification. They change no consensus rule, V1 encoding,
signing input, history or node retention requirement. Implementation,
operator testing and deployment review remain open.

## Public facts and private records

Settlement is public and pseudonymous. Anyone with the history can
follow account reuse, funding, reward collection, change, consolidation,
withdrawals and timing. A fresh address cannot guarantee unlinkability.
Explain these links before combining lots or moving funds across accounts.
Never consolidate automatically. No contact upload, real name, phone,
email, cloud account or analytics enrollment is required for a transfer.

| Record | Fields and permitted readers |
| --- | --- |
| Canonical payment | Preserve the original profile's transaction, authorization, addresses, amounts, input and output lots, change, nonce, expiry, fees, burns, order within the block, receipt, state changes, commitments and finality evidence. Contract input, logs and state can also be public on applicable profiles. |
| Public accountability | Keep genesis allocations, required operator attestations and control findings, grant releases, validator ownership and weights, votes, penalties, treasury decisions, custody evidence, protection assignments, session and beneficiary links, results and payments independently verifiable. |
| Request and checkout | Only the parties and their assigned devices receive the signed request, opaque request ID, issuer binding and private order association. A link, file or QR code can be copied. Verify access to the customer session separately from possession of a request or proof. |
| Customer service | Give the assigned fulfillment role only necessary product and delivery details. Restrict contact data, quote history, itemization, disputes and refund instructions to the involved parties and the specific authorized role. Separate these from the payment journal. |
| Operator review | Keep underlying identity documents restricted to designated reviewers. Publish the required attestations and findings. Original incident evidence stays with authorized recovery personnel. |
| Worker | The task process gets only assigned protocol inputs and its scoped work credential. Device model, CPU limit, activity, battery, schedule, games and files stay local. A resource controller may enforce user settings without reporting them to a verifier. |

Never put private order or request IDs, contact details, URLs, customer
records, delivery information or derived encodings of them into transfers,
memo fields, proofs, governance text, contract arguments or events. This
includes encrypted copies and predictable hashes. Reject a checkout that
requires such publication. Warn before a separate contract approval and
refuse opaque calls. Preserve any bytes already finalized.

## Credentials and devices

Separate spending, request signing, work, peer, validator and operator
credentials. Authenticate and encrypt local stores and backups. Restrict
each reader to its role, account, network and task. A read grant cannot
sign, submit, expose recovery material or authorize another account.
Disconnecting an application ends its access. Lock-screen notifications
hide amounts and parties by default. A screen privacy setting can hide
them locally without changing what the signer must review for approval.

- The payer's protected journal records reservations, sender, nonce,
  attempts and replacements before broadcast. Only the wallet may retain
  encrypted retry bytes. Remove them when no valid retry is possible.
  Preserve the identifiers and evidence needed for reconciliation.
- The merchant maintains one authoritative order record across devices.
  Reserve a recoverable address and persist its request assignment before
  display. The request signer uses authenticated inventory. A till sees
  only its assigned public receiving addresses, approved requests and
  necessary order status. It receives no spending or refund key, seed,
  full address inventory or customer database.
- Match the order, unique recipient output and fulfillment instruction
  atomically at the merchant. Persist pending and completed refund amounts,
  authenticated destinations and transaction links separately from
  disposable customer messages. A till with stale or unavailable order
  state must defer delivery. A notification or webhook only prompts a
  check. Authenticate the customer session before collection.
- A receipt export starts empty. Select one payment, preview the exact
  fields and recipient, then explicitly approve disclosure. Include only
  its minimum independently verifiable public evidence. An optional signed
  merchant receipt needs separate selection. Omit unrelated accounts,
  order history, contacts and credentials. Explain that transaction inputs
  can reveal other links and that recipients may keep a copy. If a
  minimal proof is unavailable, defer export. Never substitute a wallet
  dump or modify signed evidence.

## Remote queries and consent

Verify the request signature locally. Opening a request never creates
a signature, submits a transaction or starts a preview, redirect or
asset fetch. Sharing the request with a payer never authorizes sending
its contents or order association to an RPC provider.
Prefer a local validating node. A light client
verifies evidence independently. A provider may associate an IP address,
connection time and queried identifiers even over encrypted transport.

Before an optional remote operation show the provider and exact endpoint,
purpose, fields, network and genesis, affected account if applicable,
duration and recipient retention policy. If required disclosures are
missing, keep the operation disabled. Disclose custody or identification
conditions for a separate service. Require explicit approval bound to
that scope. A single-action grant ends after that action. A subscription
requires a finite end time. Require a new grant on change of scope, expiry
or revocation. Reject unverified endpoints and require authenticated
encrypted transport. Keep read, submission and administration privileges
separate. A read grant never authorizes broadcast.

| Operation | Maximum disclosure beyond transport metadata and the selected network |
| --- | --- |
| Fee estimate | Public parameter or header selector for the verified parent. Estimate locally. If unavailable, defer signing. Never send signed bytes for an estimate. |
| Balance or account history | One approved account, required finalized anchor and bounded page selector. Keep discovery and aggregation local. |
| Receipt, archive or explorer lookup | Selected transaction or block identifier, necessary indices, requested proof and bounded range. Keep the customer and request association local. |
| Subscription | Approved event type, single account or transaction when required, and bounded resume cursor. Stop on disconnect or expiry. |
| Submission | Exact independently approved signed transaction to the chosen submission endpoint. No order envelope or wallet metadata. |
| Optional price service | Asset pair and public quote parameters only. A separately approved checkout fixes the raw amount. |
| Optional synchronization | Explicitly selected encrypted records and necessary opaque routing metadata only. Exclude recovery secrets and the full wallet descriptor. |

Keep all ordinary endpoint quotas, proof and pagination bounds. Never
upload a contact list, device inventory, complete wallet or order database.
On outage or refusal, show unavailable or unresolved as applicable.
Do not switch to another RPC, archive, explorer, relay or price service
without a fresh decision. Revocation stops future collection, cancels
subscriptions and drops unsent optional uploads. It cannot recall data
already sent, cancel a signed transfer, change a fee or alter eligibility.

## Optional retention

The following are maximum lifetimes in this reference profile. Collection
is off by default for optional diagnostics, synchronization, backups of
optional data and telemetry. Treat an unlisted optional store as disabled.
The store owner enforces the same field limits on debug and failure paths.

| Store | Maximum seconds | Contents and access |
| --- | ---: | --- |
| `till_cache` | 900 | Assigned request and status at one till. Clear on logout or reassignment. Recheck the authoritative record before delivery. |
| `peer_quota` | 60 | One local transient quota window for the routing or rate controller. Remove its connection key, timing and counter when the window ends. |
| `request_logs` | 86400 | Operator-only RPC, REST, WebSocket and proxy summaries. Route template, coarse error and latency buckets and counts only. |
| `support_copy` | 86400 | Explicitly requested, reviewed and redacted local report for one support case. No automatic upload. |
| `metric_rollup` | 604800 | Local counts and coarse latency or hardware groups for a selected test campaign. No persistent participant or device labels. |
| `customer_detail` | 2592000 | Optional fulfillment or contact details and messages held by the responsible merchant role. Clear earlier when the purpose ends. |
| `wallet_label` | 31536000 | Optional private labels, contacts, reminders and provider preferences under wallet control. A preference never restores consent. |
| `optional_backup` | 604800 | Explicitly selected encrypted backup of optional records. Each record inherits its earlier deadline. |

Use local elapsed seconds for these lifetimes. They never affect chain
time, payment deadlines or grant clocks. Persist original creation and
expiry with integrity protection. Deny access and expire at
`now >= created + maximum_seconds`, or earlier on deletion, consent
withdrawal or end of purpose. Reads, replication and restore cannot
restart a lifetime. A copy expires at the earlier of its own deadline
and the source deadline. If time or deletion history cannot be verified,
withhold optional data until reconciliation. A rollback cannot grant
more time.

Record deletion durably before acknowledging it. Invalidate access
immediately, remove active copies and propagate deletion to managed
replicas and backups. Resume interrupted cleanup before reopening the
store. An offline device must reconcile deletions before reading or
syncing restored records. Suppress deleted rows in older backups. Keep
only opaque deletion markers until every permitted copy has expired or
acknowledged removal. Explicitly distinguish pending removal from
completed cleanup. Never promise erasure on a recipient's device, in
an independently retained backup or in finalized history.

## Diagnostics and evidence

Exclude request and response bodies, raw paths, query arguments,
subscriptions, authorization headers, names, invoice data, addresses,
transaction IDs, stable connection or device identifiers, local paths,
memory dumps and secrets from optional logs, traces and support exports.
Keep alerts local. A support copy can contain the build version, coarse
component and error category and selected aggregate measurements. Preview
and approve it separately before transmission. Never edit an original
signing journal or certified-divergence record for reporting.

Optional telemetry requires a separate grant. Withdrawal has no effect
on service eligibility, fees or access to core functions. For public reports allow
only reviewed aggregate counts and coarse performance buckets. Require
at least **10 independent participants** per reported group. Count each
participant once in the group regardless of sessions or keys. Suppress
groups if independence is unknown or overlapping totals or timing would
identify a smaller group. Never collect new customer or wallet identifiers
to meet this threshold. A group size alone cannot guarantee anonymity.

## Recovery without repeated actions

Optional retention never authorizes removal of the following records.

1. Preserve exact canonical evidence under the applicable
   [storage and recovery rules](adr-0014-bounded-storage-and-proof-of-archival.md).
   Keep original signing journals, [certified block alarms](../operations/certified-block-alarms.md)
   and required recovery artifacts under restricted access. Only their
   owning procedures may release them. Local pruning cannot establish
   absence, authorize a second payment or erase another replica.
2. Back up recovery keys and authenticated address inventory separately
   from customer data. Verify restoration of unused and issued addresses.
   Retain the non-reuse record for every issued or uncertain address for
   the lifetime of the inventory. Permanently retire uncertain ranges.
   A restore of funds alone does not prove order state.
3. Keep the minimal protected journal while an attempt, replacement,
   delivery, refund or dispute can still affect the outcome. Retain
   consumed identities and terminal outcomes for as long as the system
   accepts replay of those identities. Retire a namespace before removing
   its replay guards. Never treat a retired identity as a new order.
4. Verify the profile and genesis after a restore. Before signing a
   potentially conflicting debit, the payer reconciles prior attempts
   against authenticated history. Before resuming checkout or delivery,
   the merchant recovers unique matches, reserved refunds and delivery
   state from its authoritative record. Keep ambiguous results unresolved
   and reconcile uncertain external effects before retry. A disconnected
   or stale device cannot overwrite newer outcomes or silently reinstate
   a revoked grant.
5. Preserve [service assignments and earned fractions](cooperative-protection.md),
   [grant progress and reserve obligations](genesis-funding.md), operator
   liability and custody history. Changing a label, key or receiver does
   not change the owner of an existing obligation or erase a penalty.

Apply the [payment and privacy trials](../development/testing-strategy.md#payment-and-privacy-trials)
to synthetic records at each boundary. Check one second before, at and
after expiry, including an offline replica and interrupted cleanup.
Compare canonical bytes, signed journal contents, public roots and
outstanding obligations before and after local deletion. Any unapproved
network request, restored deleted detail, repeated delivery, altered
evidence or loss of a claim fails qualification.
