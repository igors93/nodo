# ADR 0022 — Privacy by default and public verification

**Status.** Product and engineering requirements for Nodo clients, services
and release evidence. These controls require implementation and testing.
They leave existing transactions, roots, signatures, proof obligations,
historical readers and retention rules intact.

The [1.20 reference policy](payment-privacy.md) specifies permitted
fields, service consent, retention limits and recovery decisions.
Use the [decision cases](payment-decisions.md) before client trials.

## Decision

Let people hold, earn, send and receive NODO without publishing a real-world
identity or itemized shopping history as a condition of an ordinary payment.
Separate the evidence needed to verify money from the details needed
to serve a customer. Give users control over local information, remote
providers and disclosure of individual receipts.

**Settlement is public and pseudonymous.** Observers can follow addresses,
amounts, input lots, change, fees, nonces and timing. The network must
still independently verify balances, double-spend prevention, monetary
conservation and finality. It offers no hidden balances, guaranteed
anonymity, unlinkability or erasure of finalized history. Transport
encryption protects a connection. Its endpoints can still observe data.

## Where information belongs

| Scope | Required treatment |
| --- | --- |
| Public ledger | Preserve canonical transfers, signatures, receipts, lots, state commitments, burns and every record needed for verification, including contract inputs, state and logs under the applicable profile. |
| Public accountability | Preserve genesis allocations and creator releases, required operator control disclosures, validator ownership, votes, evidence, governance, treasury approvals, protection assignments and payout proofs. Publish the reviewed findings and evidence required for accountability. |
| Customer and merchant | Keep order references, products, bills, delivery information, customer identity, contact details, disputes and refund instructions off chain. Share only what the parties need through their chosen private channel. |
| Wallet and register | Keep labels, contacts, address inventory, invoice matches, alerts, provider settings, receipts and recovery metadata in protected local storage. Keep spending secrets isolated from the register and work client. |
| Operator | Restrict network identifiers, exact connection times, quota counters and incident material to the local functions that require them. Preserve mandatory evidence separately from disposable diagnostics. |
| Provider or exchange | Disclose the provider and data it receives before use. A separate service may have its own identification, custody and retention requirements. Ordinary native transfer validation needs no provider account. |

The native wallet and SDK must never copy customer identity, invoice IDs,
merchant order numbers, URLs, encrypted customer records or predictable
hashes of them into transfers, proof fields, governance text, contract
arguments, events or other public metadata. A random request ID stays
between the parties. The receiving address is public. A permissionless
contract can publish what a user sends it. Show that risk before approval
and refuse opaque requests in the reference wallet.

## Wallet and merchant defaults

- Start with an empty local address book. No compulsory email, phone,
  social login, cloud backup, contact upload, advertising identifier or
  analytics service. Process payment links and QR codes offline. Disable
  automatic network previews and third-party asset lookups.
- Use separate receiving accounts by default when issuing requests.
  Reserve each address durably before display. Back up the necessary key
  material and recovery metadata independently of the merchant's customer
  database. Verify restoration of unused and previously issued addresses.
  A stale restore must reconcile outstanding requests before reuse of the
  terminal. Retire uncertain address ranges. Restrict each register to
  its own assignments. Keep the merchant's order record separate from any
  public wallet service or protocol-wide customer directory.
- Separate spending, payment-request signing, work, peer, validator and
  operational credentials. A register or observer can verify an order
  without access to funds. Do not give an application the full wallet,
  other accounts or spending permissions through a read-only connection.
  Require account-specific consent and support local disconnection.
- Explain that reuse, common funding, consolidation, reward collection and
  withdrawals can link addresses. Preview fees and links before combining
  lots or moving funds between accounts. Do not consolidate silently.
- Conceal amounts and parties in notifications by default. Offer a local
  screen privacy mode. An export starts with one selected receipt, previews
  every disclosed field and excludes contact data and unrelated history.
  A signed proof can itself identify the payment. A recipient can copy it.
- Protect backups and local metadata with authenticated encryption and
  explicit recovery checks. Make synchronization optional. Keep recovery
  secrets away from RPC, support tools and diagnostics. Support deletion
  of optional local records and explain the limits of deletion from other
  devices, backups and records already shared. Preserve minimum accounting,
  pending settlement and replay-prevention data while required. If recovery
  cannot establish a prior outcome, withhold automatic fulfillment.

See [ADR 0021](adr-0021-everyday-payments.md) for request validity and
settlement. Changing an address never resets a service obligation,
forfeiture, stake liability, grant restriction, treasury limit or penalty.

## Network and operational defaults

Prefer a local validating node or an independently verifying light client
with an explicitly selected source. Identify who receives queries. A remote
RPC can associate the caller's network address with balances, transactions
and timing. Fetch only the evidence needed. Keep account discovery local
where supported. Never upload an entire address book, wallet descriptor,
private order database or device inventory. Do not silently fall back to
another endpoint, explorer, archive or price provider.

Estimate fees locally when possible. Use a bounded public parameter query
where sufficient. Treat a signed transaction as ready for broadcast.
Keep it local until submission is authorized. A remote estimate must
never require disclosing one. If a reliable estimate is unavailable, state
that limitation. Do not silently guess a debit. Use authenticated encrypted
remote transport, verified endpoints and separate read, submission and
operator privileges. Keep signing outside public RPC. Preserve limits
on request cost, abuse and unauthenticated data.

| Surface | Default policy |
| --- | --- |
| RPC, REST, WebSocket and reverse proxy | Record route templates, coarse error codes, timings and counts. Exclude request and response bodies, URL arguments, subscriptions, authorization headers and raw paths containing identifiers. |
| P2P, relay and quota controls | Retain only bounded local state necessary for routing, rate limits, peer safety and incident response. Expire transient counters when their window ends. No public map of IPs to wallet activity. |
| Metrics and alerts | Local by default. Public exports contain aggregate measurements without stable user, peer, beneficiary or device labels. Use coarse hardware groups and suppress small identifying groups. |
| Support, crashes and traces | No automatic upload. Generate a reviewed, redacted copy on explicit request. Exclude secrets, memory dumps, invoices, addresses, transaction bodies, host paths, connection identifiers and unrelated history. |
| Safety evidence | Retain the original signing journal, certified-divergence evidence and required recovery artifacts with restricted access. Redact a copy for support. Never rewrite signed evidence to sanitize a report. |

Use an allowlist of fields even in debug modes. Set and test finite
retention, access and deletion rules for each optional store, including
proxies, replicas and backups, before enabling collection. Turn optional
telemetry off initially. Opt-in must identify the purpose, fields,
recipient and retention period. Withdrawal stops future collection
without affecting eligibility, fees or access to core functions.

Apply the [W3C privacy principles](https://www.w3.org/TR/privacy-principles/)
to collection decisions and the [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)
to diagnostic boundaries.

## Protocol boundaries

- Keep [protection eligibility](adr-0018-cooperative-protection.md),
  task evidence, session and beneficiary links auditable. Device model,
  CPU limits, battery state, local schedule, games, other processes and
  personal files remain local. A worker receives only assigned protocol
  inputs and never gains access to wallet data. Separate keys cannot
  create new work or establish independent operators.
- Keep [genesis and reserve accountability](adr-0020-genesis-and-monetary-policy.md)
  public. Publish the approved allocation, operator-control review and
  required attestations. Restrict underlying personal documents. Retain
  independent custody checks, slash evidence and the public treasury trail.
- Preserve availability, audit, retransmission, pruning and recovery rules.
  Deleting a local label or pruning a node cannot erase other replicas.
  No privacy setting waives an input, fee, work, validator or supply check.
- Confidential settlement would change the verification model. It is
  outside this decision and V1. Any future proposal requires separate
  versioning, proof and resource specifications, conservation and audit
  evidence, migration and independent review. No secret override, master
  viewing key or dormant transaction type is introduced here.

## Release evidence

Run the [payment and privacy trials](../development/testing-strategy.md#payment-and-privacy-trials)
with synthetic customer data. Publish reproducible measurements, test
inputs and findings under [roadmap](../roadmap.md) 8.12, 9C and 9D.
Keep real user data out of public fixtures. Document residual linkage,
review third-party defaults and require the Phase 10 privacy and compliance
review for the actual deployment. This decision makes no legal compliance
claim.
