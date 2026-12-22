# Genesis and funding evidence codecs

**Scope.** Roadmap 2.15 fixes the bytes, signing inputs and verification
of the [1.19 reference profile](genesis-funding.md) for the isolated
successor under [ADR 0020](adr-0020-genesis-and-monetary-policy.md). It
authenticates the genesis author, the independent operators and every
funding source and reuses the canonical primitives of the
[protection evidence codecs](protection-evidence.md). The
[vectors](funding-evidence-vectors.md) check every rule with independent
encoders and decoders.

Nothing here creates a genesis, lot, payment or authority on any network.
The creator receives no administrative key, validator slot, allowance or
recovery path: its key signs the approved manifest once and derives the
fixed beneficiary of the locked grant. [Fixed-function V1](protocol-v1.md),
the development runtime and the protection profiles keep their bytes and
registries and reject this prefix. [Roadmap 3.22](funding-persistence.md)
persists the books and adds the SLASH record. Settlement belongs to
6.12–6.14.

## Framing and identities

A record is `4e4f444f || u16(0x5101) || u16(kind) || fields`, with the
[primitives of 2.14](protection-evidence.md#framing-and-primitives). Each
record ID is `H("FUND/ID/" + NAME, complete_record_bytes)`. Every domain
below starts with `FUND/`. `str(s)` is the `u32` length and the bytes.
`chain_id` follows the 2.14 rule, times are positive `i64` seconds, keys
are nonzero and every `hash` is nonzero except a lot's owner and
validator ID, which are zero exactly where the [lot table](#lots-and-principal-types)
says. Amounts, payments and remaining principal are at most `2^63-1`,
and sums and products use checked 128-bit arithmetic. A decoder checks
the cap first and every length against the remaining input, and a
decoded record re-encodes to the same bytes.

| Kind | NAME | Cap | Signers and domains |
| ---: | --- | ---: | --- |
| 1 | `TERMS` | 512 | None |
| 2 | `OPERATOR` | 512 | Owner key `FUND/SIGN/OPERATOR/OWNER`, then consensus key `FUND/SIGN/OPERATOR/POSSESSION` over the same preimage |
| 3 | `MANIFEST` | 65536 | None, pinned by digest |
| 4 | `GENESIS` | 65536 | Creator key `FUND/SIGN/GENESIS/CREATOR` over the manifest bytes |
| 5 | `CLOCK` | 512 | None |
| 6 | `COVERAGE` | 512 | None |
| 7 | `RELEASE` | 512 | None |
| 8 | `RESERVATION` | 512 | None |
| 9 | `DEBIT` | 8192 | None |
| 10 | `SLASH` | 512 | None (3.22) |

Records before genesis carry `pre = chain_id:str, genesis_time:i64,
rule_hash:hash`. Records after genesis carry `post = chain_id:str,
genesis_hash:hash, rule_hash:hash`, where `genesis_hash` is the ID of
the GENESIS record. Accounts are `H("ACCOUNT", key)` and permanent
validator IDs `H("VALIDATOR", owner_key)`.

## Signing without circular hashes

1. The terms fix the network, rules, amounts, schedule, creator key,
   derived beneficiary and review root. They contain no operator record,
   signature, lot list, manifest digest or genesis hash.
2. Each operator signs its record. The record names `terms_digest =
   H("FUND/TERMS", terms_bytes)`, never the manifest or genesis.
3. The manifest holds the terms, the signed operator records and the
   derived lots. Reviewers publish `manifest_digest = H("FUND/MANIFEST",
   manifest_bytes)` independently.
4. The creator signs `H("FUND/SIGN/GENESIS/CREATOR", manifest_bytes)`.
   The GENESIS record adds that signature. Its ID exists only afterwards
   and appears only in later records.

Changing the creator signature changes the genesis ID and nothing that
any signer signed.

## Records before genesis

| Kind | Fields after `pre` | Intrinsic checks |
| --- | --- | --- |
| TERMS | `protocol_version:u16, cadence:u32, epoch_length:u64, minimum_stake:u64, operators:u16, stake_per_operator:u64, liquid_per_operator:u64, protection_reserve:u64, validator_reserve:u64, creator_grant:u64, lock_seconds:u64, installments:u16, day_seconds:u32, year_seconds:u32, treasury_cap:u64, creator_key:key, creator_beneficiary:hash, review_root:hash` | The exact [reference values](#reference-values). `creator_beneficiary = H("ACCOUNT", creator_key)` |
| OPERATOR | `terms_digest:hash, owner_key:key, consensus_key:key, operating_account:hash, payout_account:hash, control:hash, owner_signature:sig, possession_signature:sig` | Distinct owner and consensus keys |
| MANIFEST | `terms:bytes, operators:list<bytes>, lots:list<lot>` | The terms and each operator record decode with this `pre`. Exactly 24 operators strictly ascending by validator ID. The lots equal the [derived lots](#lots-and-principal-types) |
| GENESIS | `manifest:bytes, creator_signature:sig`, with no `pre` of its own | The manifest decodes and carries the context |

`lot = lot_id:hash, origin:u8, amount:u64, owner:hash, validator_id:hash,
restriction:u8`, a length-delimited element.

### Reference values

| Field | Value |
| --- | ---: |
| `protocol_version` | 1 |
| `cadence` | 5 |
| `epoch_length` | 17280 |
| `minimum_stake` | 1000000000000 |
| `operators` | 24 |
| `stake_per_operator` | 4990000000000 |
| `liquid_per_operator` | 10000000000 |
| `protection_reserve` | 1200000000000000 |
| `validator_reserve` | 960000000000000 |
| `creator_grant` | 120000000000000 |
| `lock_seconds` | 126144000 |
| `installments` | 7300 |
| `day_seconds` | 86400 |
| `year_seconds` | 31536000 |
| `treasury_cap` | 7200000000000 |

The rows sum to `G = 2400000000000000` in checked 128-bit arithmetic. A
different count, amount, cadence or schedule is malformed. Another
profile requires another record version.

### Lots and principal types

`lot_id = H("FUND/LOT", str(chain_id) || i64(genesis_time) || rule_hash
|| u8(origin) || owner || validator_id)`. The manifest lists exactly 51
lots in this order, each with its fixed restriction:

| Origin | Owner | Validator ID | Amount | Restriction |
| --- | --- | --- | ---: | --- |
| 1 protection reserve | zero | zero | 1200000000000000 | 1 service reserve |
| 2 validator reserve | zero | zero | 960000000000000 | 1 service reserve |
| 3 creator lock | creator beneficiary | zero | 120000000000000 | 2 creator schedule |
| 4 founding stake, per operator | owner account | operator's ID | 4990000000000 | 3 bootstrap schedule |
| 5 operating balance, per operator | operating account | zero | 10000000000 | 4 none |

Operators appear in validator ID order, each stake lot before its
operating lot. An extra, missing, moved or reordered lot, a reserve with
an owner and any compensating change between rows are malformed.

## Verifying a genesis

The verifier takes pins published independently of the author: chain ID,
genesis time, rule hash, approved manifest digest, creator key, the
control review and the registry of published test keys. The review lists
each approved owner key with its control entity and the creator's control
entity. `review_root = H("FUND/REVIEW", u32(n) || (owner_key || control)
sorted by owner key || creator_control)`.

Apply these checks in order and report the first failure.

| Code | Check |
| --- | --- |
| `MALFORMED` | Not a canonical GENESIS with a canonical manifest, terms, operators and lots |
| `WRONG_NETWORK` | Chain ID, genesis time or rule hash differs from the pins |
| `SUBSTITUTED` | The creator key differs from the pinned key, even with a valid signature |
| `UNPINNED` | `H("FUND/MANIFEST", manifest)` differs from the pinned digest |
| `BAD_SIGNATURE` | The creator signature, any owner signature or any proof of possession fails |
| `UNBOUND` | An operator signed other terms |
| `UNAPPROVED` | The review root differs from the pinned review, or an operator is missing from it with its control entity |
| `TEST_KEY` | Any creator, owner or consensus key is a published test key |
| `ALIASED` | Two roles share a key, two operators share an account or control entity, or an operator shares a key, account or control entity with the creator |

For `ALIASED` the creator, owner and consensus keys must all differ. Each
operator's accounts are its owner account, operating account and payout
account, which may coincide within that operator. No account may belong
to two operators or equal the creator beneficiary. The 24 control
entities and the creator's must all differ. Duplicate owners already
break the strict operator order and are malformed. A solo author can assemble the document, but cannot pass the
review or replace an operator. Rebuilding the file creates no second
entitlement: any GENESIS presented to the books is a `CONFLICT`.

## Records after genesis

| Kind | Fields after `post` | Intrinsic checks |
| --- | --- | --- |
| CLOCK | `height:u64, time:i64, progress:u64, last_day:u64, paid:u16, released:u64` | `progress = 5 * height`, `last_day = day(progress)`, `paid <= min(last_day, 7300)`, `released = limit(grant, paid)` |
| COVERAGE | `height:u64, day:u64, installment:u16, next_total:u64, previous_epoch:u64, previous_weight:u64, current_epoch:u64, current_weight:u64, previous_root:hash, current_root:hash, covered:u8` | Installment 1–7300, `current_epoch = previous_epoch + 1`, `covered = (4 * next_total <= min(previous_weight, current_weight))` |
| RELEASE | `release_kind:u8, height:u64, source_lot:hash, index:u64, amount:u64, beneficiary:hash, new_lot:hash, evidence:hash` | Kind 1 creator installment or 2 bootstrap withdrawal, positive index and amount, `new_lot = H("FUND/RELEASE-LOT", genesis_hash || source_lot || u8(kind) || u64(index))`. A creator index is at most 7300 |
| RESERVATION | `category:u8, height:u64, year:u32, first:u32, last:u32, amount:u64, authorization:hash` | Category 1 protection, 2 validator or 3 treasury, positive height, year at least 1, `first < last <= 31536000`, whole minutes for protection and at most 5 seconds otherwise, `amount = window(C, first, last)` and `authorization = H("FUND/AUTHORIZATION", str(chain_id) || genesis_hash || rule_hash || u8(category) || u32(year) || u32(first) || u32(last))` |
| DEBIT | `category:u8, credit:hash, height:u64, payment:u64, remaining:u64, reserve_debit:u64, mint:u64, sources:list<source>, lot:hash` | Payment and remaining at most `2^63-1`, `reserve_debit = min(payment, remaining)`, `mint = payment - reserve_debit`, zero remaining for treasury, 1–100 sources with unique authorizations and positive amounts summing to the payment, `lot = H("FUND/PAYMENT-LOT", genesis_hash || credit || u8(category) || u64(height))` |

| SLASH | `height:u64, lot:hash, amount:u64, evidence:hash` | Positive height and amount, amount at most `2^63-1`, nonzero lot and evidence |

`source = authorization:hash, amount:u64` is a length-delimited element.
A protection debit names reservation authorizations, at most 100 because
one raw unit can span 100 sources. A validator credit consumes the duties
of a whole epoch, up to 17,279 heights, and a treasury request the room
of many transitions, so their sources are aggregates:
`H("FUND/AGGREGATE", str(chain_id) || genesis_hash || rule_hash ||
u8(category) || u64(epoch) || u32(year))`. A validator duty at height
`h` falls in epoch `(h-1) // 17280`. Treasury uses epoch zero. An
aggregate holds the sum of its accepted reservations.
`day(v) = max(0, v - 126144000) // 86400`, `limit(p, n) = p * min(n,
7300) // 7300`, and `window(C, a, b) = C*b // Y - C*a // Y` uses the
[annual ceilings](genesis-funding.md#authorization-by-interval). The
cadence fixes `progress = 5 * height`, so a day boundary is the first
height `h` with `day(5h) > day(5(h-1))`.

## Verifying the books

The books start from the verified genesis or from an authenticated
checkpoint. The genesis start is a virtual CLOCK at height zero with
nothing paid, full reserves and no withdrawal. A checkpoint holds a CLOCK
of this genesis, the two remaining reserves and, per founding lot, the
withdrawn principal, the slashes and the last withdrawal sequence.
Headers give the time of each height and the frozen active weight and
set root of each epoch. Each record is checked in order and either
accepted or refused without effect.

1. `MALFORMED`, then `CONFLICT` for any record kind before genesis, a
   rebuilt GENESIS included, then `WRONG_NETWORK` for another chain,
   genesis ID or rule hash, then `DUPLICATE` for an accepted record.
2. **COVERAGE** at height `h`: `REPLAYED` unless `h` is above the last
   CLOCK, `PREMATURE` unless `h` is the next day boundary after it
   (`day(5h) = last_day + 1 = day(5(h-1)) + 1`) and fewer than 7300
   installments are paid, `CONFLICT` for a second test at `h`, and
   `INCONSISTENT` unless the installment is `k+1` for `k` paid so far,
   the day is `day(5h)`, `next_total = limit(grant, k+1)` and the epochs
   `(h-1) // 17280 - 1` and `(h-1) // 17280` and their weights and roots
   match the headers. A failed test is accepted and consumes its day.
3. **RELEASE** of an installment: `UNKNOWN_REFERENCE` unless the evidence
   is the coverage at the release height, `SUBSTITUTED` for another
   beneficiary or source lot than the creator lock, `PREMATURE` when the
   test failed, `REPLAYED` when the index is at most `k`, and
   `INCONSISTENT` unless the index is `k+1`, the tested installment and
   the amount `limit(grant, k+1) - limit(grant, k)`.
4. A **bootstrap** withdrawal: `UNKNOWN_REFERENCE` unless the source is a
   founding stake lot, `SUBSTITUTED` unless the beneficiary is its owner
   account, `UNKNOWN_REFERENCE` unless the evidence is the last CLOCK,
   `REPLAYED` when the index is at most the lot's sequence, `PREMATURE`
   on day zero, and `INCONSISTENT` unless the index is the next sequence
   number, the height is at least the CLOCK's and the cumulative
   withdrawal stays within `min(limit(p, last_day), p - slashes)`.
5. **CLOCK** with a later height and the header time, else
   `INCONSISTENT`. It is also `INCONSISTENT` when it crosses more than one
   day boundary, when a test lies above it, when its boundary lacks the
   test while fewer than 7300 installments were paid, when a passed test
   lacks its release, or when `paid` differs from the previous count
   plus the releases since. It closes the day.
6. **RESERVATION**: `CONFLICT` when it overlaps an accepted interval of
   the same category and year. Acceptance adds the amount to the
   reservation, or to its aggregate for validators and treasury.
7. **DEBIT**: `REPLAYED` for a debited credit, `UNKNOWN_REFERENCE` for a
   source that is not a protection reservation or an aggregate of the
   debit's category, `INCONSISTENT` unless `remaining` is the current
   reserve of the category, zero for treasury, and every source amount
   fits what its source has left, and unless the mint keeps live supply
   at most `2^63-1`. Acceptance lowers the reserve by `reserve_debit` and
   each source by its amount.
8. **SLASH** (3.22): `UNKNOWN_REFERENCE` unless the lot is a founding
   stake lot, `REPLAYED` when its evidence already slashed, and
   `INCONSISTENT` unless the amount fits the restricted remainder
   `p - s - w`. Acceptance adds the amount to `s` and burns it once. A
   slash never raises a withdrawal limit.

Records carried at a block height ([3.22](funding-persistence.md#height-binding-and-rule-schedule))
are checked against the rule hash in force at that height, and after
`DUPLICATE` a record whose own height differs from the carrying height
is `INCONSISTENT`.

An accepted record changes the books and nothing else. No record can
redirect the grant, change its schedule, release a reserve to an owner,
give the creator a vote, mint without a debit or burn without slashing
evidence. The decision transcript
starts at `H("FUND/TRANSCRIPT", "")` and folds `T = H("FUND/TRANSCRIPT",
T || u8(code) || id)` for every record, with the record ID, or
`H("FUND/REJECTED", bytes)` for a malformed one. The codes are numbered
from zero in the order `ACCEPTED`, `DUPLICATE`, `MALFORMED`,
`WRONG_NETWORK`, `SUBSTITUTED`, `UNPINNED`, `BAD_SIGNATURE`, `UNBOUND`,
`UNAPPROVED`, `TEST_KEY`, `ALIASED`, `UNKNOWN_REFERENCE`, `PREMATURE`,
`REPLAYED`, `CONFLICT` and `INCONSISTENT`.

Reservation timing against chain time, the treasury ceiling, advance
bookings and the settlement queues belong to 6.12–6.14. Here a
reservation is admitted only with its exact canonical amount and
authorization ID and without overlap, and a debit only against such a
reservation or aggregate.

## Encoded lengths and capacity

[1.19](genesis-funding.md#membership-and-amounts) asks for the actual
encoded lengths and the mandatory payouts beside the 1.18 work and
message reserves. Lengths depend only on the chain ID and the source
count, so a 64-byte chain ID and 100 sources give the maxima:

| Record | Largest encoding | Cap |
| --- | ---: | ---: |
| TERMS | 302 | 512 |
| OPERATOR | 436 | 512 |
| MANIFEST | 16,600 | 65,536 |
| GENESIS | 16,676 | 65,536 |
| CLOCK | 182 | 512 |
| COVERAGE | 263 | 512 |
| RELEASE | 293 | 512 |
| RESERVATION | 201 | 512 |
| DEBIT | 4,649 | 8,192 |
| SLASH | 220 | 512 |

A finalized block carries at most these mandatory funding records:

| Record | Count | Bytes |
| --- | ---: | ---: |
| CLOCK | 1 | 182 |
| COVERAGE | 1 | 263 |
| Creator installment | 1 | 293 |
| Protection debits, one per executed 1.18 entry | 64 | 297,536 |
| Validator debit, one queued credit per block | 1 | 4,649 |
| Treasury debit, the oldest accepted commitment | 1 | 4,649 |
| Reservations, two per category across a year end | 6 | 1,206 |
| **Total with a 4-byte frame per record** | **75** | **309,078** |

With the [1.21 reservation](hybrid-archival.md#capacity-storage-and-overhead)
the body plus framed receipts takes `1030098 + 309078 = 1339176` of
2,096,313 bytes. Counting 8,192 units per record, as 1.18 does per credit,
adds 614,400 units for 12,153,150 of 16,777,216. The body alone would need
`936482 + 309078 = 1245560` of 1,048,576 bytes, so funding records are
execution receipts or [separate authenticated pages](genesis-funding.md#membership-and-amounts),
never body items. Bootstrap withdrawals are user transactions within the
ordinary transaction reserve. A SLASH follows verified slashing evidence
and shares that evidence's own block limit; it is not a mandatory payout. Records signed before genesis appear only in
the genesis document. Activation must repeat this check against the
selected limits, and a larger record needs a new record version.

## Implementation boundary

The [C++ codec](../../src/funding/FundingEvidenceCodec.cpp) and
[verifier](../../src/funding/FundingVerifier.cpp) implement this profile
for tests only. No node service, peer message or block producer reads
them. The books are [committed tables](funding-persistence.md) since 3.22.
The opaque control review, real operator independence, settlement and
release tests remain in 6.12–6.14, 7.9, 8.9 and 9C–10.
