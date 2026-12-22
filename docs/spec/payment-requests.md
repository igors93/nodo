# Payment request, acknowledgement and evidence formats

**Scope.** Roadmap 2.16 fixes the interoperable bytes of the
[1.20 checkout decisions](everyday-payments.md) under
[ADR 0021](adr-0021-everyday-payments.md): the signed off-chain payment
request, its QR, link and file carriers, the optional merchant
acknowledgement and a standalone payment evidence bundle. The
[vectors](payment-request-vectors.md) check every rule with two
independent decoders.

These are client documents. None is a transaction, consensus object,
peer message or receipt of any profile. No signature in them authorizes
a debit, a refund, a delivery or access to an order. [Fixed-function V1](protocol-v1.md),
the development runtime, the protection and funding formats keep their
bytes, kinds and signing registries and reject this prefix. Proof
verification on live histories belongs to 5.12, spendability to 6.15
and wallet behavior to 8.10–8.12.

## Framing and identities

A document is `4e4f444f || u16(0x5201) || u16(kind) || fields`. Fields
use the [2.14 primitives](protection-evidence.md#framing-and-primitives):
big-endian integers, `str` and `bytes` as a `u32` length and the bytes,
`list` as a `u32` count, `optional` as `00` or `01 || value`, 32-byte
`hash`, `account` and `key`, 64-byte `sig`, and `raw16` as 16 raw bytes.
`chain_id` is 1–64 bytes of `a–z`, `0–9`, `-` or `_`. Every `hash`,
`account`, `key` and `raw16` is nonzero. A decoder checks the cap first
and every length against the remaining input. It never repairs or
defaults a field, refuses trailing bytes and requires the document to
re-encode to the same bytes.

| Kind | NAME | Cap | Signer and domain |
| ---: | --- | ---: | --- |
| 1 | `REQUEST` | 2048 | Issuer key, `PAY/SIGN/REQUEST` |
| 2 | `ACKNOWLEDGEMENT` | 2048 | Issuer key, `PAY/SIGN/ACKNOWLEDGEMENT` |
| 3 | `EVIDENCE` | 4194304 | None |

The document ID is `H("PAY/ID/" + NAME, complete_document_bytes)`. A
signature is Ed25519 (RFC 8032, no context) over `H(domain, preimage)`,
where the preimage runs from the prefix to the last field before the
signature. The two `PAY/SIGN/` domains appear only here. They are absent
from the V1 registry (`SIGN/TX`, `SIGN/VOTE`, `SIGN/PROPOSAL`,
`SIGN/ENVELOPE`, `SIGN/HANDSHAKE`, `SIGN/PEER`), the development registry
and the `PROT/` and `FUND/` domains.

## Request

| Field | Type | Rule |
| --- | --- | --- |
| `version` | `u16` | 1, the reference request version |
| `purpose` | `u8` | 1, native payment |
| `profile` | `u8` | 1 fixed-function V1 or 2 isolated successor native. Development binaries and execution namespaces have no value |
| `chain_id` | `str` | The network |
| `genesis_hash` | `hash` | The original genesis of that network |
| `asset` | `u8` | 1, native NODO |
| `destination` | `account` | The full 32-byte native account in the profile's namespace |
| `amount` | `u64` | `1 <= amount <= 9223372036854775807` raw units |
| `request_id` | `raw16` | Fresh random identifier, unique per issuer |
| `opening_height` | `u64` | Finalized opening height |
| `opening_block_id` | `hash` | Block ID at that height |
| `last_height` | `u64` | `opening_height < last_height <= opening_height + 120` |
| `issuer_key` | `key` | The dedicated request key |
| `signature` | `sig` | Issuer key over `PAY/SIGN/REQUEST` |

The destination is neither the treasury account `H("TREASURY", "")`
nor `H("ACCOUNT", issuer_key)`: the request key never controls the
receiving account. A request has no sender, nonce, input, fee or expiry
of a transaction, and its domain is not `SIGN/TX`, so neither its bytes
nor its signature can be submitted or verified as a transfer. With a
64-byte chain ID a request takes 313 bytes.

## Carriers

A request travels in exactly one of three carriers. Each carrier is at
most 4,096 bytes and is checked before decoding.

| Carrier | Content |
| --- | --- |
| Link | `NODO-PAY:` followed by the request bytes in RFC 4648 base32 with the uppercase alphabet `A–Z`, `2–7` and no padding |
| QR | The same text as the payload of the symbol |
| File | The request bytes themselves |

The text is canonical: its length after the prefix is not 1, 3 or 6
modulo 8 and the unused bits of the last character are zero, so one
document has one text. Every character lies in the QR alphanumeric set,
so a single alphanumeric segment holds it. The longest request gives 510
characters. Decoders refuse anything else without trying a second
interpretation: lowercase, another prefix or scheme, `//`, `?`, `#`,
`%`, `=`, whitespace, line breaks, a byte order mark, other characters
and every trailing byte. Opening a carrier never resolves a host,
follows a redirect, runs code, starts a deep-link action, signs or
broadcasts. A link to `https:`, `javascript:`, `data:` or `intent:` is
unsafe and refused. All three carriers of one request yield identical
document bytes.

## Opening a request

The wallet pins the profile, chain ID and genesis hash, the issuer keys
it has independently confirmed for the intended merchant with their
status, its verified tip and the block IDs of its verified history.
It keeps a register of opened requests by issuer key and request ID.
Apply these checks in order and report the first failure.

| Code | Check |
| --- | --- |
| `CARRIER` | The carrier breaks the rules above |
| `MALFORMED` | Not a canonical request |
| `WRONG_NETWORK` | Profile, chain ID or genesis hash differs from the pins |
| `BAD_SIGNATURE` | The issuer signature fails |
| `UNKNOWN_ISSUER` | No key is confirmed for the merchant: first contact needs independent confirmation |
| `REVOKED_KEY` | The key is confirmed but revoked |
| `CHANGED_KEY` | Another key is confirmed for the merchant |
| `DUPLICATE` | The register holds identical bytes for this issuer and ID. Return the existing record |
| `CONFLICT` | The register holds different bytes for this issuer and ID. Freeze the order for review |
| `STALE_VIEW` | The opening height is above the verified tip: synchronize first |
| `ANCHOR_MISMATCH` | The verified block ID at the opening height differs |
| `EXPIRED` | The tip is at or above the last height, so no eligible height remains |
| `ACCEPTED` | Register the request. Payment still needs fresh consent for one exact debit |

Only `ACCEPTED` adds to the register. A key supplied by the request never
confirms itself, and a key change never invalidates an earlier proved
transfer.

## Decimal entry

A person types an amount as ASCII matching `(0|[1-9][0-9]*)([.][0-9]{1,8})?`
on the entire string, at most 20 characters. Pad the fraction to eight
digits and convert with checked arithmetic. The result must lie in
`[1, 9223372036854775807]`. Signs, spaces, separators, exponents, a
leading or trailing point, more than eight fractional digits and leading
zeros are refused, never rounded. The document carries only the integer.

## Acknowledgement

| Field | Type | Rule |
| --- | --- | --- |
| `version` | `u16` | 1 |
| `purpose` | `u8` | 1, payment acknowledgement |
| `profile`, `chain_id`, `genesis_hash` | | As in the request |
| `issuer_key` | `key` | The request's issuer key |
| `request` | `hash` | Document ID of the request, a private reference |
| `transaction_id` | `hash` | Canonical ID of the paying transfer |
| `output_id` | `hash` | Recipient output identity |
| `inclusion_height` | `u64` | Positive |
| `amount` | `u64` | Verified credited raw units, `1..9223372036854775807` |
| `status` | `u8` | 1 `PAID` or 2 `REVIEW` |
| `revision` | `u32` | At least 1 |
| `previous` | `optional<hash>` | Absent exactly for revision 1. Otherwise the ID of the acknowledgement it corrects |
| `signature` | `sig` | Issuer key over `PAY/SIGN/ACKNOWLEDGEMENT` |

A correction is a new document linked by `previous`. It never changes
the original. An acknowledgement is not a bearer ticket, a refund
instruction or permission to spend or collect. Share it only with the
authorized party.

Verify it against the request, verified evidence and any previous
acknowledgement in this order: `MALFORMED`, `BAD_SIGNATURE`,
`WRONG_ISSUER` when the key differs from the request's, `MISMATCH` when
the evidence is not accepted or the network, request ID, transaction,
output, height or amount differs from the request and evidence, `WRONG_STATUS` when the status differs
from the [match result](#matching-a-payment), and `BROKEN_CHAIN` when a
correction does not name the previous acknowledgement of the same
request at the preceding revision.

## Evidence

The evidence exports the minimum public facts for one credit, verified
from an agreed anchor, normally the request's opening. Only profile 1 has
qualified proof rules today. A successor bundle waits for its native
rules and is refused.

| Field | Type | Content |
| --- | --- | --- |
| `version` | `u16` | 1 |
| `profile` | `u8` | 1 |
| `chain_id`, `genesis_hash` | | The network |
| `anchor_height`, `anchor_block_id` | `u64`, `hash` | The agreed anchor |
| `headers` | `list<bytes>` | 1–120 V1 kind 3 headers for heights `anchor_height + 1` to the inclusion height |
| `certificate` | `bytes` | V1 kind 8 PRECOMMIT certificate of the last header |
| `validator_set` | `bytes` | V1 kind 10 frozen set of the inclusion height |
| `transaction` | `bytes` | V1 kind 2 signed transfer |
| `transaction_proof` | `proof` | Its position in `tx_root` |
| `receipt` | `bytes` | V1 kind 5 user receipt of that transfer |
| `receipt_proof` | `proof` | Its position in `receipt_root` |
| `output_leaf` | `bytes` | V1 state leaf of the recipient lot |
| `output_proof` | `proof` | Its position under the receipt's `post_state_root` |

`proof = index:u32, count:u32, siblings:list<hash>` with `index < count`
and at most 64 siblings, the [V1 inclusion proof](adr-0008-canonical-binary.md#merkle-construction-and-implementation-boundary)
listed from the leaf upwards. Each nested object must decode under the V1
codec within its own V1 cap. The verifier pins the network and the root
of the validator set it trusts for the inclusion height, from its own
verified history or a recent checkpoint. Apply these checks in order.

| Code | Check |
| --- | --- |
| `MALFORMED` | Not a canonical bundle of decodable V1 objects |
| `WRONG_NETWORK` | The bundle or any nested object names another profile, chain or genesis than the pins |
| `UNTRUSTED` | `H("VALSET", validator_set)` differs from the trusted root or from the last header's set root |
| `BAD_CONTINUITY` | Heights are not consecutive from the anchor, or a parent ID differs from the anchor or the previous header's block ID `H("BLOCK", header)` |
| `BAD_CERTIFICATE` | The certificate is not a PRECOMMIT for the last header's height, block ID and set root at or after its round, or its weights or signatures fail under the set |
| `BAD_INCLUSION` | A transaction or receipt proof fails, the positions differ, or the receipt does not name `H("TXID", transaction)` |
| `BAD_TRANSFER` | The transaction is not type 1 TRANSFER or its `SIGN/TX` signature fails |
| `BAD_EFFECT` | The leaf is not the coin lot `H("LOT", txid || u32(0))` created at the inclusion height, AVAILABLE, owned by the payload's recipient with the transaction's amount and origin, its effect ID is missing from the receipt, or its proof fails |
| `ACCEPTED` | The facts below hold |

An accepted bundle establishes the network, the anchor on the same
history as a finalized block, the inclusion height and block ID, the
transaction ID, the output ID, the recipient and the credited amount.
The finality certificate covers every header of the chain back to the
anchor. A later spend cannot undo the proved credit.

## Matching a payment

| Result | First applicable condition |
| --- | --- |
| `REJECTED` | The evidence is not accepted, or names another network, asset or destination than the request |
| `UNRESOLVED` | The evidence anchor is not the request's opening anchor, so the window is not established |
| `REVIEW` | The credited amount differs, or the inclusion height is outside `(opening_height, last_height]` |
| `PAID` | Everything matches |

Merchant state, competing histories and pending observations add the
other [1.20 results](everyday-payments.md#match-decisions-in-priority-order).
Neither a request, an acknowledgement nor an evidence bundle grants
collection rights.

## Implementation boundary

The [C++ codec](../../src/payment/PaymentDocumentCodec.cpp) and
[verifier](../../src/payment/PaymentVerifier.cpp) implement these formats
for tests. No node service, peer message, block producer or RPC reads
them. Successor evidence, live proof retrieval, wallet storage and
device trials remain in 5.12, 6.15, 8.10–8.12 and 9C–9D.
