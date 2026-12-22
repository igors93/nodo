# ADR 0021 — Native payments, merchant settlement and exchange

**Status.** Product decision for the successor wallet, SDK and merchant
tools. Implementation and independent review are open. Use test assets
until [Phase 10](../roadmap.md#phase-10--commercial-mainnet-readiness).
[Everyday use](../overview/everyday-payments.md) describes the user
experience. [ADR 0022](adr-0022-privacy.md) governs data handling.
The [1.20 reference specification](everyday-payments.md) defines client
decisions for the isolated successor. The [worked cases](payment-decisions.md)
precede proof verification in 5.12. The [2.16 formats](payment-requests.md)
fix the request, its QR, link and file carriers, the acknowledgement and
standalone evidence, with [independent vectors](payment-request-vectors.md).

## Native settlement

Use a direct transfer between ordinary accounts for people, shops, online
orders and invoices. Receiving requires control of an ordinary destination
key and no prior balance, validator role, purchase, centralized account
or paid claim. A merchant can verify receipts with a read-only client.
Users control their spending keys. No operator can reverse a finalized
transfer or issue credit against an unconfirmed one.

Build requests, reminders, order matching, receipts and refunds in clients.
A payment must work without a contract, exchange, price service or central
merchant registry. [V1](adr-0011-fixed-function-v1.md) remains closed and
noncommercial. Its transfer payload contains only the recipient. Add no
memo, invoice commitment, new signing domain or special payment type to
V1. Keep development, V1 and successor encodings separate.

The [monetary policy](adr-0020-genesis-and-monetary-policy.md) remains
authoritative. Pay only from available lots, including settled protection
credits. Exclude provisional earnings, reserved inputs, deposits, bonds,
stake, restricted exits, creator locks and both service reserves. Preserve
all authorization, nonce, resource, fee, supply and lot checks. Payment
activity, referrals, trading volume and merchant enrollment confer no
emission, rebate from burned fees, voting power or work credit.

## Requests and consent

Allow a plain transfer when the payer knows the address. For checkout
use one signed, self-contained request per order, encoded identically
in a QR code, shareable payment link or local file. The wallet parses it
locally. Opening one never contacts a server, executes code, approves an
allowance or submits a transaction.

| Required signed input | Rule |
| --- | --- |
| Format version and purpose | Accept only a supported native payment request. Use a dedicated off-chain signature context disjoint from all transaction and consensus signatures. |
| Network | Match the chain ID and pinned genesis hash to the selected wallet network. A development address checksum alone cannot select a chain. |
| Asset and destination | Require native NODO and a checksummed ordinary address in the correct namespace. Never truncate a native ID into a VM address. |
| Amount | Positive integer raw units within the monetary bound. One NODO is 100,000,000 raw units. Fees are additional and paid by the sender. |
| Request ID | Fresh opaque identifier with at least 128 random bits, unique per issuer. Never derive it from customer data. |
| Validity | Commit a recent finalized opening height and block hash plus an inclusive last acceptable height strictly above the opening height. |
| Issuer | Dedicated request verification key. Verify the signature over all fields. Bind the key to a merchant through a separately authenticated channel. |

Use a bounded, versioned, canonical encoding. Reject duplicate or unknown
fields, trailing data, malformed text and ambiguous amounts. Parse decimal
entry exactly with up to eight fractional digits. No floating point,
silent rounding or implicit currency conversion. A merchant may quote
in local currency off chain. Freeze the NODO amount for the signed window.
Any new quote needs a fresh approval. Consensus never consults that price.

Bound the request lifetime and the work required to reconcile it. The
signing wallet must verify the opening anchor and have a fresh finalized
view with at least one eligible height remaining. If offline, show the
request for review and defer signing. Reject an expired request. A quote
cannot prove the merchant is still accepting orders or guarantee inclusion
before expiry.

Assign a fresh, recoverable receiving account to each request and persist
the assignment before publication. Never recycle it, even after expiration.
A till can serve pre-signed requests or obtain them from the merchant's
separate request signer. Only issue requests to addresses from the
merchant's authenticated receiving inventory. Stop when the inventory or
durable record is unavailable. A valid signature proves control of a key.
For first contact or an unexpected key change, require independent
verification before treating the merchant as known. Never trust a name
or a replacement key supplied by the same QR code. Record key rotations
without rewriting old requests. Stop new acceptance on a revoked key
and reconcile outstanding attempts before offering a replacement.

Before signing, independently decode the transaction on the signing device.
Show the exact destination, network, asset, amount, fee, total debit,
validity and any change. Recheck the request against the latest verified
height and the unsigned transfer. Require informed confirmation for each
debit, including fee replacements, scheduled bills and refunds. Review
multi-payment lists item by item and track partial success. A request
signature can never authorize spending. These requirements follow the
[OWASP guidance on transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

## Funding and submission

1. Pin a verified finalized view. Select the sender's available lots,
   account for pending reservations and check the next nonce. Respect the
   active version's input count and execution limits. A displayed sum may
   span accounts or lots that cannot fund a single transfer. Offer separately
   reviewed, fee-paying consolidation only after explaining public linkage.
2. Estimate costs locally against the committed parent. Show the amount
   that arrives, the entire fee to be burned and the maximum debit. Warn
   if fees are large relative to the amount. Reject insufficient available
   funds. Recheck changed terms before signing. Never increase a fee in
   the background. A transaction's validity follows its own historical
   rules. Cap its expiry at the request deadline where supported.
3. Record the signed transaction ID, network, sender, nonce and associated
   request in protected local storage before broadcast. Persist outstanding
   attempts across crashes. Store any bytes needed for retry encrypted
   under wallet control. A timeout leaves the outcome unknown. Recheck
   canonical history and outstanding replacements. Retry identical bytes
   only while valid. If replacement is supported, require the same sender,
   nonce, destination and amount with renewed fee approval. Track all IDs.
   Never start a second debit while the first could still settle.
4. A recurring bill produces reminders and new requests. It grants no
   continuing withdrawal authority. A request can expire or be withdrawn
   locally. Neither operation cancels a signed transaction on the network.

## When a merchant may mark an order paid

The merchant must independently establish **all** of the following using
a validating node or a verified light-client proof.

1. Derive trusted finality from the pinned network and genesis or a
   sufficiently recent authenticated checkpoint. Verify historical rules,
   validator-set transitions, the header and its final PRECOMMIT certificate.
   The request's opening anchor must be on this same history. A checkpoint
   alone cannot attest to a transaction in an omitted prefix.
2. Authenticate the canonical signed transfer and corresponding successful
   receipt against the transaction and receipt commitments of **one finalized
   block**. Verify their positions and linkage using the historical ordering
   rules. Check the exact transaction ID and the recipient credit under
   those rules. Require an authenticated effect proof or verified execution
   where the receipt alone cannot establish the credit. An end-of-block
   balance can include unrelated movements.
3. Require the intended native asset, destination and exact credited amount,
   with `opening_height < inclusion_height <= last_height`. Use inclusion
   height even when the proof arrives later. The issuer and request ID
   must identify a known order and its reserved receiving account.
4. Atomically bind the order to the unique credit identified by network,
   genesis, transaction ID and recipient output. Enforce uniqueness on both
   sides across all merchant devices. Keep one authoritative order record
   at the merchant. When a till cannot synchronize that record it must
   defer delivery. Persist a fulfillment instruction with the same identity.
   Retried delivery notifications must be safe to repeat. Reconcile an
   uncertain external delivery before retrying it. Only the authenticated
   order session can collect goods. A copied public proof grants no right
   to collect another customer's order.

| Observation | Required action |
| --- | --- |
| Broadcast, mempool admission, pending replacement or screenshot | Show pending. Withhold fulfillment. |
| Stale anchor, unavailable signer history, missing receipt, lookup error, local miss or pruned data | Show unresolved. Retrieve and verify evidence, including from an archive when necessary. |
| Wrong network, asset, destination, failed execution or invalid proof | Reject the match. Preserve any independently verified history. |
| Underpayment, overpayment, late transfer or second distinct payment | Record the actual credit separately for review. Never silently aggregate, reverse, refund or fulfill twice. |
| A valid match already recorded | Return the recorded outcome. Never create another order or payment. |
| Conflict between authenticated finalized histories | Stop automatic settlement and escalate under the incident procedure. |

A merchant may close an unpaid request only after reconciling the complete
eligible range from authenticated history. Missing proof is never proof of
absence. Bind all replacements to the original order. A credit to an old
request goes to reconciliation, never a second fulfillment.

Deliver a portable payment proof with
the minimum public facts and a separate optional signed merchant receipt.
A buyer can disclose one purchase without exporting a seed or address book.
A refund requires a separately verified destination, explicit new signature,
ordinary fees, its own finality and an order-linked cumulative refund limit
no greater than the verified amount received. Check pending refunds too.
Never infer a refund destination from a custodial sender or an untrusted
message.

## Trading and programmable uses

People can agree terms privately and settle the NODO leg directly.
A finalized transfer proves only that leg. Delivery, external assets,
exchange rates and dispute resolution remain separate. Nodo operates no
custodial trading desk and makes no promise of convertibility.

Under [programmable V2](adr-0017-programmable-l1.md), support optional
same-chain atomic swaps and conditional escrow through independently
reviewed applications. Keep them separate from native checkout. An
application must identify its network, contracts, asset identifiers,
precision, actual recipient, exact input, minimum output, deadline,
fees, permissions and refund or dispute terms before signature. Default
to a bounded, single-purpose approval. Disable blind signing. Verify
authorized backing when moving NODO into or out of the execution domain.
Never accept a ticker, event or unbacked token as native payment.

Test all-or-nothing swap settlement, expiry, escrow release and refund
paths under the qualified VM. A reverted call can still consume gas and
a nonce. Display that outcome separately. Native finality does not guarantee
an application's solvency, a counterparty's behavior or an external price.
Contracts cannot access restricted principal, bypass the full fee burn
or change consensus, governance or protection rules. These optional
applications confer no authority on V1 and are not required for native
payments.

## Qualification

[Roadmap](../roadmap.md) items 2.16, 5.12, 6.15 and 8.10–8.12
cover the remaining formats, evidence, costs and clients. Require interoperable
wallets, an independent verifier and [payment and privacy trials](../development/testing-strategy.md#payment-and-privacy-trials)
under the actual V2 rules before commercial qualification. The
[request profile and vectors](payment-request-vectors.md) exist for test
networks. Interoperable wallets still need the external review and
device trials before any claim of interoperable links or QR codes.
