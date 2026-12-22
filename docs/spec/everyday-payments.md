# Native checkout and settlement decisions

Roadmap 1.20 defines a client reference for an **isolated successor
with test assets**. Apply [ADR 0021](adr-0021-everyday-payments.md)
together with [data handling and recovery](payment-privacy.md) under
[ADR 0022](adr-0022-privacy.md). The [decision cases](payment-decisions.md)
use independently established facts. A request, a verified credit, an
order match, a delivery and a refund are five separate records.

A plain transfer needs only an independently checked native destination
and payer approval in addition to the usual transaction checks. It does
not create an order. Receiving into a new ordinary account needs no prior
balance, paid claim, registration as a merchant, stake or wallet service.
A recurring bill produces a reminder and a new request. Each debit in a
list requires separate consent and can succeed or fail independently.

## Select one history and one type of account

Before decoding, pin the intended profile, chain ID and original genesis
hash independently of the request and provider. Select the historical
rule hash, codec, set and parameters by authenticated inclusion height.
Use a typed account containing the full identifier, namespace and network
binding. Compare canonical bytes. Never infer a network from a checksum,
display name, ticker, length or endpoint. Reject mismatches without
trying a second decoder or switching networks.

| Context | Account and network | Transfer, identity and evidence |
| --- | --- | --- |
| [Development](adr-0016-runtime-binary-profile.md) | Binary version 0. The [development address](../crypto/cryptography.md#address-derivation) renders a 20-byte payload as `nodo1` plus 40 lowercase hex digits and eight checksum digits. The same key has the same text on different [networks](../operations/networks-and-data-directory.md#network-profiles). Labels and object IDs are distinct. | The runtime signs a chain ID and timestamp. Its ID hashes the signing payload. Neither a signed genesis hash nor an expiry height is present. Apply the actual historical input, fee and receipt rules. A record lookup alone cannot settle checkout. |
| [Fixed-function V1](protocol-v1.md#4-transactions-and-deterministic-rejection) | Binary version 1. Use the entire 32-byte native account derived under V1 and its signed chain ID and genesis hash. | Type 1 payload contains only the recipient. Its ID covers the complete signed transaction. Use next nonce, sorted explicit owned inputs, full offered fee burn and `inclusion <= expiry <= inclusion + 2*L`. For a valid transfer, [output 0](state-transitions-v1.md#user-sequence) credits the recipient. Optional output 1 is change. Only historical verification and noncommercial qualification apply. |
| Isolated successor native | Require the successor's full checksummed ordinary native address, with the exact profile, chain and genesis in the signed request and transfer context. | Require an ordinary direct native transfer with the approved fee, explicit inputs, next nonce and signed inclusive expiry. Derive the ID, receipt position and recipient output by the active native rules. If these rules or proofs are unavailable, disable checkout. |
| [Programmable V2](adr-0017-programmable-l1.md) | Keep native and execution namespaces, asset identifiers and signing contexts distinct. A fresh genesis has a new pin. A governed upgrade preserves the original genesis and authenticates activation. | Enable native checkout only under a qualified native profile. A VM address, token, event, deposit, withdrawal or reverted call cannot satisfy it. Never truncate or pad a native ID, translate a chain ID implicitly or infer an exchange rate. |

No new V1 signature domain, transaction, memo, field, message, receipt
or interpretation is authorized. Never embed the private request in a
public transfer. A restored directory or later profile cannot relabel an
old credit. Refuse signing across an unsupported activation. Reconcile
already signed attempts under their actual historical rules.

## Off-chain request and order

A merchant owns one authoritative private order record, including a
separate authenticated collection session. Only one request is current
per order. Authenticate the customer session independently of any public
proof. A till has only assigned public receiving accounts and approved
requests. The request signer and the spending signer remain separate
from each other and from tills, workers and RPC.

### Reference limits

| Field | Bound |
| --- | ---: |
| `request_bytes` | 2048 |
| `random_id_bytes` | 16 |
| `eligible_heights` | 120 |
| `requests_per_order` | 8 |
| `fresh_seconds` | 30 |
| `input_lots` | 128 |
| `attempts_per_debit` | 8 |

These are local conformance limits. Enforce any tighter active limits.
The 2,048-byte limit covers the entire signed, decoded request.
Bound the carrier before decoding too, at 4,096 bytes in this profile.
The QR, file or link must yield identical canonical bytes with no
redirect, executable content, network lookup, deep-link action, unknown
field, trailing data, alternate spelling or duplicate field. Opening a
request performs local parsing only. It never starts network discovery,
approves an allowance, signs or broadcasts.

Sign the following complete logical tuple once under a dedicated off-chain
request context, separate from receipts and every public signing purpose.

```text
version, purpose, profile, chain_id, genesis_hash, native_asset,
destination, amount_raw, request_id, opening_height, opening_block_id,
last_height, issuer_verification_key
```

Accept only reference version 1 **of the off-chain request**, purpose
native payment and native NODO. Require a fresh random 16-byte ID per
issuer, unrelated to customer or order information. Verify the issuer's
signature and independently authenticated key binding. First contact
or an unexpected key requires independent confirmation before payment.
A key supplied by the request cannot authenticate the merchant's identity
by itself. Pin rotation history. Stop new acceptance on revocation and
review outstanding requests. Never invalidate a previously proved
transfer merely because the issuer key changed.

Accept decimal entry only as ASCII `(0|[1-9][0-9]*)([.][0-9]{1,8})?`
matching the entire string. Limit entry to 20 characters. Convert by
right-padding the fraction to eight places, with checked arithmetic.
Require `1 <= amount_raw <= 9223372036854775807` and check the total
debit separately. The signed amount is an integer. Forbid floating point,
separators, signs, whitespace, exponents and rounding. A private currency
quote never changes a signed amount or enters consensus.

### Issue, replace and retire

1. Verify an authenticated finalized opening header. At issuance use
   the current verified tip. Require checked unsigned 64-bit heights
   `0 <= opening < last` and `last - opening <= 120`. The window is
   `(opening,last]`. A height is a real chain height, including after a
   checkpoint. Neither elapsed minutes nor memory positions select it.
2. Reserve a fresh recoverable address from authenticated inventory
   durably **before** signing or displaying anything. Commit the order,
   issuer and ID, signed bytes, assigned address, terminal scope, window
   and revision before publication. On a crash, retire any uncertain
   reservation. Never reuse a published, expired or abandoned address.
   With no inventory, durable record or signing authority stop issuance.
   An offline device may display only its assigned pre-signed requests.
3. Reopening identical bytes for the same issuer and ID returns the
   existing record. Changed bytes under that identity are a conflict
   in the request store. Freeze the order for review. Never create a
   second order from a retry. Keep earlier revisions and attempts.
4. Withdrawal, local cancellation, expiry and revocation prevent new
   approvals. They cannot cancel a transaction. Before reissuing, retire
   the old request and reconcile the entire old window and outstanding
   attempts. A new quote needs a new ID, address, authenticated opening,
   signature and payer consent under the **same** order. Require an
   unpaid order with no prior match, remaining possible original debit
   or unreconciled credit. A refunded order cannot be reissued. At eight
   revisions stop automatic reissue. A later discovery on a retired
   request enters review.

## Authorize one debit

Use a synchronized validating node or independently verifying light
client. For issuing or signing, require an authenticated, current
finalized view with no sync gap or known newer unresolved tip. In the
reference wallet require both the age since verification on a monotonic
clock and the absolute difference between a reliable local clock and
the tip BFT time to be at most 30 seconds. Unknown clock quality,
restart without fresh verification or disconnection permits display
only. These local safeguards never decide inclusion or finality.
Check the opening ID on that history and require
`opening <= verified_tip < last`. A tip below the opening needs sync.
At equality with last there is no future eligible height to sign for.

Use the [funding limits](genesis-funding.md) and the active transfer
rules. Select 1–128 distinct ordered AVAILABLE lots belonging to one
sender. Subtract outstanding reservations first. Exclude stake, bonds,
deposits, restricted exits, issuing reserves, creator lock, pending
supplements, fractional carry and unfinalized earnings. Settled spendable
[protection credits](cooperative-protection.md#eligibility-and-payment)
are ordinary lots. A combined wallet balance does not establish that
one account can pay. Consolidation needs separate approval, fee and
a public-linkage warning.

Estimate from the verified parent using the historical fee rules. On
the signer independently decode and display the network, full recipient,
asset, exact credit, fee, maximum debit, selected account, change and
expiry. Require `tip < tx_expiry <= last` and the active validity bounds.
Confirm the next nonce and every term again at approval. Reject a
shortfall, changed quote, missing price or unsupported rule. Burn the
entire charged native fee. No enrollment, checkout or refund grants a
fee exemption, extra emission or work credit.

### Attempts and recovery

| Event | Required durable decision |
| --- | --- |
| Before signing | Serialize access across devices. Reserve the debit, nonce, inputs and request revision. If the signer outcome is unknown, keep the reservation and reconcile. |
| Signed | Store the exact profile-derived ID, sender, nonce, network, request, expiry and encrypted retry bytes before authorized submission. A request signature never authorizes a debit. |
| Lost reply, timeout, dropped or pruned lookup | Keep every candidate and the reservation. Check verified history. Never infer rejection from a local miss. |
| Retry | Resubmit identical bytes only while valid and authorized. The same ID adds no attempt. |
| Fee replacement | Only where the profile and relay permit it. Recheck and approve the new fee, inputs and change. Keep the same sender, nonce, network, request, amount, destination and expiry. Reserve all potentially used inputs, without counting identical inputs twice. Track at most eight distinct signed IDs, including the original. |
| Final outcome | Verify the actual winner and exact effects. A different transaction consuming the nonce requires review. Reconcile every alternative before releasing reservations. Expiry alone cannot prove absence from the eligible past. |

Serialize one live debit group per request in the payer's protected
journal. If devices cannot agree on the journal, defer signing. A new
nonce for another attempt requires proof that no prior candidate settled
or can still settle, a current order and fresh consent. A changed fee
never authorizes a background signature. Other independent wallets may
still pay the same public address. The merchant must handle that case.

## Proving a credit

An RPC response is a source of candidate data. Verify the following
against one pinned history with a local validating node or a bounded
light-client proof. Retain the identities used at every step.

1. Establish trust through verified continuous history or an independently
   pinned recent checkpoint under the applicable weak-subjectivity bound.
   Verify the opening header, continuity, historical rule activations,
   set transitions and the inclusion header's final PRECOMMIT certificate
   with its frozen set and strict weighted quorum. A later snapshot alone
   cannot establish an omitted prefix. Require separately authenticated
   history for that prefix. Do not infer freshness from provider timestamps.
2. Verify the complete canonical signed native transfer and its ID,
   transaction position and inclusion path. Authenticate its matching
   successful **user** receipt and position against the receipt commitment
   of the **same finalized header**. Check historical index mapping,
   type, ID and execution result. Never pair independent tips or substitute
   a system receipt. For V1 replay, user receipts precede system receipts.
   V2 mixed ordering requires its qualified mapping.
3. Establish the specific recipient output, creation by this transfer,
   ordinary spendable status at creation, owner, asset and exact raw
   amount. Require authenticated effect data bound to that step or
   reproduce the transition from authenticated pre-state through the
   ordered prefix, comparing the committed receipt and resulting roots.
   A list of affected keys, inclusion of a ledger record, a terminal
   balance or an unrelated credit cannot establish those values.
   A later spend does not undo an earlier proven credit.
4. Verify the local request and inventory association. Accept automatic
   matching only for the requested native account, exact net credit
   and `opening < inclusion <= last`. A proof obtained later can still
   establish timely payment. The payer's identity and collection rights
   cannot be inferred from the public sender.

Bound all decoding and proof work by the authenticated profile, including
[1.17 limits](adr-0008-canonical-binary.md#size-limits) when verifying
historical V1 objects. Use bounded pages and verified continuation
cursors. Preserve a consistent view across reloading and pagination.
Truncation, resource exhaustion or an unavailable historical verifier
leaves the evidence incomplete. Never bypass proof checks to meet a
checkout deadline.

### Match decisions in priority order

Classify a **candidate** independently from the durable state of an
order. Rejecting a bad packet never erases a valid payment. Only a
verified contradiction between finalized histories triggers the first
row. A bare allegation without a payment proof leaves the candidate
unresolved. Ignore the allegation when evaluating an independently
verified payment. It cannot halt automatic settlement.
An unresolved order match does not erase a credit already proved to
the wallet. Display the verified movement and the outstanding order
check separately. An invalid packet or a private order conflict cannot
trigger a [certified block alarm](../operations/certified-block-alarms.md).

| Result | First applicable condition | Action |
| --- | --- | --- |
| `CONFLICT` | Two incompatible authenticated finalized histories | Suspend automatic settlement on the affected history, preserve the evidence and investigate. |
| `REJECTED` | A required proof or binding fails, including wrong network, asset, destination, receipt, output or failed execution | Reject this match. Keep any independently proven movements separate. |
| `UNRESOLVED` | Missing anchor, history, proof or authoritative order access, inconsistent observation height, stale trust, pruned data or a lookup failure | Recover and verify the missing facts. No fulfillment or second debit. |
| `PENDING` | Only submission, mempool, replacement, notification or screenshot is known | Await finality. |
| `RECORDED` | The exact same order, revision and credit were already matched | Return the existing outcome to authorized viewers only, including after issuer revocation. |
| `REVIEW` | New proven credit with wrong amount or timing, retired request, revocation, unresolved reconciliation or competing match | Preserve the actual credit separately. No automatic aggregation, refund or additional fulfillment. |
| `PAID` | All conditions hold and both identities are free | Atomically match once and persist one fulfillment instruction. |

An invalid proof cannot establish nonpayment. To close a request as
unpaid require an authenticated tip at least at `last` and complete
coverage of every height in `(opening,last]` on that history. Verify
all candidate native transfers and their effects or a qualified complete
range proof. A transaction index miss, subscription gap, `NOT_FOUND`,
`PRUNED` or `UNAVAILABLE` cannot prove absence. Keep a verified scan
cursor per revision. At most 960 eligible heights across eight revisions
need checking, with each height still subject to its own bounds.
Resolve every pending attempt and exception before closing the order.
Unexpected later transfers to a retired address remain reviewable.

## Order, receipt and delivery

The merchant serializes a unique match in both directions. Scope the
order by merchant and persistent order ID, including all revisions.
Scope the credit by chain ID, pinned genesis, canonical transaction ID
and recipient output identity. Preserve the historical profile for
verification. Re-encoding evidence or changing devices or versions
cannot create another identity. Commit the match, exact verified amount,
proof references and a single durable delivery instruction together.
On a uniqueness race re-read the committed result. Without an authoritative
read, defer. A webhook is a hint only.

A portable proof exports the minimum public network and history bindings,
header and certificate references, transfer and linked receipt, positions
and recipient-effect evidence sufficient for independent verification
from an agreed anchor. If verification requires replay, identify the
authenticated inputs still required. Show unresolved until obtained.
Separately, an optional merchant acknowledgement signs its purpose,
issuer, private request reference, verified credit identity, amount,
status and revision under a distinct off-chain context. Share it only
with the authorized party. Neither document is a bearer ticket, a
refund instruction or permission to spend. Corrections append a linked
record without changing the original evidence.

Only an authenticated order session can collect. Start with the instruction
`READY`. Persist `UNCERTAIN` **before** calling a delivery system using
the same stable instruction ID. A timeout or restart retains that state.
Require independent reconciliation of the external effect. Confirmed
delivery becomes `DONE`. Only a proven absence of delivery permits
return to `READY` with the same ID. Without reliable reconciliation,
keep the case open for manual review. Repeated notifications never
create instructions. This prevents a second automatic dispatch while
an external outcome is unknown.

## Refunds and applications

A refund is a separate native payment. Authenticate the original order
session and independently verify the destination and its network.
Never copy the original sender by default or accept an address from a
public receipt, till or unsolicited message. Tie a unique private
refund ID to the original verified credit. Under the same authoritative
order lock require a positive amount and both per-credit and per-order
limits.

```text
finalized_refunds + pending_refunds + proposed <= verified_received
```

Count every reserved, signed, replaced or uncertain refund once per
logical debit. Only explicitly reconciled receipts belong in the
verified total. Reserve the amount durably before a separate spending
approval. Check available lots and fees again. Fees paid by the merchant
are additional and never reduce the refund due. Use the same attempt
journal and finality test for the outgoing transfer. On finality move
pending to confirmed once. Release a failed reservation only after
proving that none of its signatures can settle or has settled. Partial
refunds leave the remainder available. Preserve the original payment,
delivery history, disputes and cumulative totals after a full refund.
Replays of an identical authorized refund ID return its recorded
status. Changed terms under that ID require review.

Serialize refunds and dispatch under the same order lock. Reconcile an
`UNCERTAIN` delivery before accepting a refund. Reserving a refund holds
an undelivered instruction against dispatch. A finalized full refund
retires that instruction permanently. After a partial refund or a
provably failed refund, require an explicit order review and release
before dispatch. A completed delivery stays recorded. Neither receipt
replay nor a restore can issue a replacement instruction.

Native finality settles only the NODO leg. For optional V2 exchange or
escrow require a separate reviewed application, explicit contracts,
asset identities, input, minimum output, recipient, deadline, permissions,
gas and dispute terms. Check backing and execution under that profile.
Show a revert and any charged gas or consumed nonce separately. Never
turn an application event or unverified external delivery into native
credit.

## Remaining gates

[Roadmap](../roadmap.md) 2.16 fixes the interoperable bytes, signing
contexts, carriers and standalone evidence in the
[payment document formats](payment-requests.md). Item 5.12 owns verification on real
histories, 6.15 covers spendability, and 8.10–8.12 cover client behavior
and privacy. Repeat the [checkout trials](../development/testing-strategy.md#payment-and-privacy-trials)
in 9C and 9D. A decision fixture cannot qualify a wallet or prove a live
credit.
