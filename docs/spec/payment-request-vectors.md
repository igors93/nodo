# Payment request vectors

Use the [formats and decisions](payment-requests.md). The
[vector file](payment-request-vectors.json) holds synthetic requests and
acknowledgements signed with test keys, standalone evidence built from
the published [V1 node vectors](v1-node-vectors.json) and every expected
decision stated by hand. Three implementations must agree:

- The [writer](../../scripts/generate_payment_request_vectors.py) encodes
  and signs the documents and packs the evidence. It re-runs the V1 node
  vector generator to recover the state after each transfer, refuses to
  continue unless that run reproduces the published blocks byte for byte,
  and contains no verifier. Regenerating with `--check` must reproduce
  the committed file. It needs the Ed25519 package from the
  [vectors lock](../../tools/python/vectors.lock).
- The [independent checker](../../scripts/verify_payment_request_vectors.py)
  uses only the Python standard library. Its carrier, base32, document,
  decimal, register, evidence, match and acknowledgement code shares
  nothing with the writer or the node. V1 objects are decoded and their
  certificates verified with the [independent V1 checker](../../scripts/verify_v1_vectors.py).
- The [C++ tests](../../tests/payment/PaymentRequestVectorTests.cpp)
  replay every case through the node's [codec](../../src/payment/PaymentDocumentCodec.cpp),
  [verifier](../../src/payment/PaymentVerifier.cpp), V1 codec and V1 Merkle
  proofs.

```sh
python -B scripts/verify_payment_request_vectors.py
python scripts/generate_payment_request_vectors.py --check
python -B scripts/verify_payment_request_vectors.py --probe build/cmake/nodo_payment_probe
```

With `--probe` the checker sends every document and carrier, deterministic
mutations of each and signature-region mutations of every valid request
and acknowledgement, the latter also as link, QR and file, to the
[C++ probe](../../fuzz/PaymentProbe.cpp). Both decoders must return the
same carrier result, document bytes and document ID for all 2,344 cases,
296 of which decode.

The keys, networks and amounts are public test material. No vector
authorizes a debit, a refund, a delivery or access to an order.

## Contents

| Group | Count | Content |
| --- | ---: | --- |
| `library` | 14 | Named requests, acknowledgements and evidence bundles used by the cases below |
| `documents` | 61 | Eight valid documents with their IDs: V1 and successor requests, the longest request, a request whose window ends at the `u64` maximum, a paid acknowledgement and its correction, and evidence at heights 1 and 2. Then 53 refusals covering truncation, trailing bytes, versions, purposes, profiles, assets, amounts, zero identifiers, the treasury or the issuer's own account as destination, empty, long and overflowing windows, chain IDs, statuses, revisions, optional flags, header counts, nested V1 kinds, truncated nested objects, proof indices, sibling counts and other prefixes |
| `carriers` | 67 | Link, QR and file of one request and of the longest request, all yielding the same bytes, then 54 carrier refusals for both text carriers and seven malformed documents |
| `openings` | 3 | Wallet contexts with ordered carriers and expected decisions |
| `evidence` | 20 | Bundles with pinned network and trusted set root |
| `matches` | 8 | A request and a bundle with the expected match |
| `acknowledgements` | 18 | An acknowledgement, its request, bundle and any previous acknowledgement |
| `decimals` | 30 | Seven exact entries and 23 refusals |

## Carriers

Refused text, for both link and QR: a lowercase prefix or payload, mixed
case, no prefix, another scheme, `//`, a query, a fragment, percent
encoding, padding, inner and leading spaces, a trailing line feed, CRLF,
a byte order mark, the digit 1, a length of 1 modulo 8, nonzero unused
tail bits, an `https:` page, `javascript:`, `data:` and `intent:` links,
empty text, the prefix alone, 4,097 bytes and a fullwidth letter. A file
holding the text, a 4,097-byte file, a trailing byte and an
acknowledgement are refused, as are links to an acknowledgement, a V1
transfer, a protection record, a request with a trailing byte and an
evidence bundle longer than the carrier bound.

## Openings

| Wallet | Steps | Decisions exercised |
| --- | ---: | --- |
| `v1-wallet` | 19 | A link accepted, then the same request as QR and file returning the existing record, a changed amount under the same ID, another chain, genesis and profile, a flipped signature and one under the acknowledgement domain, an unconfirmed and a revoked key, an opening above the tip, another block at the opening height, a tip equal to the last height, a lowercase link, text in a file carrier, an acknowledgement offered as a request and two more acceptances |
| `first-contact` | 2 | A valid request with no confirmed key and a forged one |
| `successor-wallet` | 3 | A successor request, a V1 request refused for its profile and a duplicate |

## Evidence, matches and acknowledgements

The accepted bundles prove the V1 transfers of 500 raw units at heights
1 and 2 from the genesis anchor, the second through two linked headers.
Refusals cover pinned or bundled networks, an untrusted root and a set
from a later epoch, a skipped, reordered or unlinked header, a
certificate for another height and a forged vote, corrupt transaction
and receipt proofs, a system receipt in the user position, a validator
key rotation instead of a transfer, the sender's change output, an
account leaf, a corrupt state proof and a successor bundle.

The matches give `PAID` for both transfers, `REVIEW` for a request of 501
raw units and for a transfer after the last height, `REJECTED` for
another destination, another network and a forged certificate and
`UNRESOLVED` for a request opened at height 1 against a bundle anchored
at genesis. The acknowledgements accept a paid record, its correction and
a review record, and refuse a missing, wrong or skipped previous record,
a status that contradicts the match, another key, a flipped signature, a
signature under the request domain, a changed amount, transaction,
output, height, request or network, and a malformed correction.

Codes: openings 4 ACCEPTED, 4 WRONG_NETWORK, 3 BAD_SIGNATURE, 3
DUPLICATE, 2 MALFORMED and one each of CONFLICT, CHANGED_KEY,
REVOKED_KEY, UNKNOWN_ISSUER, STALE_VIEW, ANCHOR_MISMATCH, EXPIRED and
CARRIER. Evidence 2 ACCEPTED, 3 WRONG_NETWORK, 2 UNTRUSTED, 3
BAD_CONTINUITY, 2 BAD_CERTIFICATE, 3 BAD_INCLUSION, 1 BAD_TRANSFER, 3
BAD_EFFECT and 1 MALFORMED.

## Other checks and fuzzing

The C++ tests and the checker confirm that the V1, runtime, protection
and funding decoders refuse every library document, that no request or
acknowledgement signature verifies under any V1 domain or the other
payment domain, that no other registry knows a `PAY/SIGN/` domain, that
the payment signer refuses every other domain and that no request key
controls its destination. More than 5,000 deterministic mutations either
fail or re-encode to their own bytes, and every accepted text has exactly
one spelling.

The `payment_documents` [fuzz target](../../fuzz/PaymentDocumentFuzzer.cpp)
covers the text carrier, the document codec and evidence verification.
Its seeds are every link carrier, document and evidence case. The
[coverage contract](../../scripts/check_fuzz_coverage.py) requires each
seed to keep its decision.
