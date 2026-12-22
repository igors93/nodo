# Funding evidence vectors

Use the [codec and verification rules](funding-evidence.md). The
[vector file](funding-evidence-vectors.json) holds a synthetic genesis
with 24 operators, 36 genesis cases, 74 codec cases and three books with
97 decisions stated by hand, plus the largest encoding of each kind. Three implementations must agree on every
byte and decision:

- The [writer](../../scripts/generate_funding_evidence_vectors.py)
  encodes and signs the records with its own encoder and states each
  expected decision. It contains no verifier. Regenerating with
  `--check` must reproduce the committed file byte for byte. It needs
  the Ed25519 package from the [vectors lock](../../tools/python/vectors.lock).
- The [independent checker](../../scripts/verify_funding_evidence_vectors.py)
  uses only the Python standard library. Its decoder, encoder, Ed25519
  verifier, genesis verifier and books share no code with the writer or
  the node. It reads the committed expectations and never rewrites them.
- The [C++ tests](../../tests/funding/FundingEvidenceVectorTests.cpp)
  decode and re-encode every record, rebuild the terms, operators and
  manifest from their fields, verify every genesis case and replay every
  book through the node's [codec](../../src/funding/FundingEvidenceCodec.cpp)
  and [verifier](../../src/funding/FundingVerifier.cpp).

```sh
python -B scripts/verify_funding_evidence_vectors.py
python scripts/generate_funding_evidence_vectors.py --check
python -B scripts/verify_funding_evidence_vectors.py --probe build/cmake/nodo_funding_probe
```

With `--probe` the checker sends every codec record, three genesis
records and the first six steps of each book, with deterministic
mutations, to the [C++ probe](../../fuzz/FundingProbe.cpp). Both decoders
must agree on decoding and on the record ID for all 2,177 cases, 213 of
which decode. Lot IDs, authorizations and checked totals are derived, so
most blind mutations are refused.

The keys, chains and amounts are public test material. They grant no
authority on any network. No vector creates a genesis, a lot or a
payment.

## Contents

| Group | Count | Content |
| --- | ---: | --- |
| `pins` | 1 | Chain, genesis time, rule hash, approved manifest digest, creator key, the control review and four published test keys |
| `genesis` | 36 | The approved genesis and 35 refusals, each with any pins it overrides |
| `codec` | 74 | Ten valid records, one per kind, with their IDs, then 64 refusals: truncation and a trailing byte for each, other prefixes and kinds, zero hashes, chain IDs, shared keys, derived days, totals, flags, epochs, lots, windows, reservation granularity, authorizations, sources, checked sums and slash amounts, heights and evidence |
| `encoders` | 1 | The terms and the 24 operator records as fields, with the terms and manifest bytes they must encode to |
| `capacity` | 1 | The largest record of each kind, with a 64-byte chain ID and 100 sources, and the [per-block load](funding-evidence.md#encoded-lengths-and-capacity) beside 1.18 and 1.21 |
| `books` | 3 | Context, ordered records with expected decisions and the final transcript |

A book context holds the genesis and its pins, the time of height `h`
as `origin + spacing * h`, the frozen weight and set root of each listed
epoch and an optional checkpoint. A checkpoint gives a CLOCK of this
genesis, the two reserves and, per founding lot, the withdrawn
principal, slashes and last sequence.

## Genesis cases

| Decision | Cases |
| --- | --- |
| `ACCEPTED` | The approved genesis |
| `MALFORMED` | An extra, missing, moved, reordered or owned lot, a duplicate owner, a shorter schedule or lock, another cadence, 25 operators with an exact split, a compensating change between rows, a beneficiary not derived from the creator key and protocol version 2 |
| `WRONG_NETWORK` | Pins for another chain, genesis time or rule hash |
| `SUBSTITUTED` | Another creator key with a valid signature over its own consistent manifest |
| `UNPINNED` | A valid document changed after approval |
| `BAD_SIGNATURE` | A creator signature by another key, an owner signature and a proof of possession by the wrong key |
| `UNBOUND` | An operator that signed other terms |
| `UNAPPROVED` | A review missing an operator, a review with another control entity, a pinned review approving an outsider instead, and an operator whose control differs from its reviewed entity |
| `TEST_KEY` | A consensus key and a creator key from the published registry |
| `ALIASED` | The creator as an operator, a payout to the creator, one operator's payout as another's operating account, a shared control entity, an operator sharing the creator's control, a shared consensus key and one operator's owner key as another's consensus key |

## Books

| Book | Steps | Accepted | Decisions exercised |
| --- | ---: | ---: | --- |
| `from-genesis` | 14 | 2 | A clock after genesis, its duplicate, a clock at the same height, a wrong header time, a withdrawal on day zero, a release without a test, a coverage away from a day boundary, a second genesis, terms and an operator record after genesis, another genesis ID and rule hash and a truncated record |
| `vesting-and-withdrawals` | 51 | 15 | From a checkpoint at the end of the four-year lock: a skipped boundary, wrong installment, root and weight, a second test, substituted beneficiary and source, one raw unit too much, a skipped installment, a missing paid installment, a settled day, bootstrap withdrawals at the day-one limit of 683,561,643, a slashed lot capped at 100 raw units, a slash of the grant, of a lot with nothing restricted, beyond the remainder and with consumed evidence, sequence replays, a test failed by one raw unit of frozen weight, two consumed days, one later difference of 16,438,356,164 raw units, a replayed installment, a rebuilt genesis and another chain |
| `reservations-and-debits` | 32 | 13 | Protection minutes of 68,493,150 and 68,493,151 raw units, overlapping and containing intervals, the same offsets in year 2, two treasury transitions aggregating 2,283,105 and validator duties aggregating 9,132,420 in epoch 0 and 4,566,210 in epoch 1. A debit of 10 against a reserve of 7 mints 3. Unknown and wrong-category sources, a reservation named where an aggregate is required, an epoch without duties, stale reserves, exhausted sources, a replayed credit and over-consumption |

Codes per book step: 30 ACCEPTED, 26 INCONSISTENT, 11 UNKNOWN_REFERENCE,
8 CONFLICT, 6 PREMATURE, 5 REPLAYED, 4 DUPLICATE, 3 SUBSTITUTED, 3
WRONG_NETWORK and 1 MALFORMED. The SLASH kind and its cases were added by
[roadmap 3.22](funding-persistence.md), which persists these books.

## Other checks and fuzzing

The C++ tests also check that the V1, runtime and protection decoders
refuse every funding record and that this decoder refuses their
prefixes. They check that no other registry knows a `FUND/SIGN/` domain,
that no domain lets the creator sign after genesis and that no
post-genesis record names the creator key or control entity. A changed
creator signature changes the genesis ID but not the manifest, its
digest or any operator preimage. The largest encodings decode within
their caps and the per-block load fits the receipt and unit limits.
More than 13,000 deterministic mutations either fail or re-encode to
their own bytes, and a second run reproduces every transcript.

The `funding_evidence` [fuzz target](../../fuzz/FundingEvidenceFuzzer.cpp)
covers the codec, genesis verification under pins taken from the input
and admission after a verified genesis. Its seeds are every codec record,
three genesis cases and three book records. The
[coverage contract](../../scripts/check_fuzz_coverage.py) requires each
seed to keep its decision.
