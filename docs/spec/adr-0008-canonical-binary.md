# ADR 0008: One versioned binary encoding for v1 consensus objects

**Status:** accepted Phase 1 decision. It includes the roadmap 2.13
proposal-signing update, the exact parent certificate in every proposal (1.9),
one block ID across rounds (1.16) and encodable membership and state pages
(1.17). The reference codec and independent vectors specify the V1 bytes.
The development runtime uses the separate profile in [ADR 0016](adr-0016-runtime-binary-profile.md).

## Decision

There is exactly one consensus representation: the bytes defined here and in
[protocol v1](protocol-v1.md). A top-level object is the eight-byte prefix
`4e4f444f 0001 KKKK`, where `KKKK` is the big-endian `u16` kind in the closed
1–15 registry. Every nested structured object is `u32(byte_length) ||
schema_bytes`, without another prefix. Fixed hashes, keys and signatures are
32, 32 and 64 raw bytes without a length. A `bytes` or `str` field has one
big-endian `u32` byte length. A list has one big-endian `u32` count, then
length-delimited structured elements or fixed-size primitives. An optional
has a single `00`/`01` flag followed by the value only for `01`. `i64` and
`i128` use fixed-width two's-complement big-endian. No alternative decimal,
text, JSON, protobuf,
field map, implicit default or extension encoding is accepted. The
signed proposal header has a required zero-filled portion.

For kinds 2, 6 and 14 the signed preimage runs from the top-level prefix
through the last field before the signature. Kind 7 uses the unsigned
kind 15 commitment described below. Handshake and peer-record signatures
use their separate encodings below. The signature is Ed25519
over the raw 32-byte
`H(sign_domain, unsigned_preimage)` digest. The domain registry is closed:
`SIGN/TX`, `SIGN/VOTE`, `SIGN/PROPOSAL`, `SIGN/ENVELOPE`,
`SIGN/HANDSHAKE` and `SIGN/PEER`. Object IDs and roots use the distinct domain strings in
protocol v1. A caller must never hash a text rendering, hexadecimal digest,
or object whose typed schema has not passed validation. `H` failures are
fatal. An already-signed object must re-encode byte-for-byte or be rejected.

[Size limits](#size-limits) gives the cap of every kind. A cap covers the
**complete top-level size including the prefix**. A nested object therefore
holds at most its kind's cap minus eight bytes, plus its own length. Every
list also has an absolute 1048576-element bound and may have a lower field
limit; count times minimum element size and length must fit the remaining
input before allocating. The state tree is not a wire list. Its leaf count
is bounded only by `u32`. A block must satisfy both the active `max_block_bytes` and the applicable
container limits. [ADR 0009](adr-0009-resource-fees.md#finality-and-transport)
limits the complete body plus nested receipts to 2096313 bytes before
finalization. A kind 12 contains at most 8192 receipts, one per user and
system record after execution. A block must fit both finalized gossip and
a single-artifact range response for every admissible certificate pair.

Decoding checks the prefix, exact version and kind, field and list caps,
two's-complement values, optional flags, UTF-8 NFC, enum ranges, sorted unique
sets, type-specific payload shape and full input consumption. A nested object
must consume **exactly** its declared length. Signature verification and
state-dependent validation follow byte-level checks, never repair or normalize
malformed input. DOUBLE_PROPOSAL evidence contains two fixed-size signed
headers. Neither header can contain a body, certificate or nested evidence.
The NFC check uses the real Unicode normalization algorithm; a character newer than the implementation's Unicode data counts as
an ordinary starter. The decoder does not accept unknown fields and never falls
back to any earlier parser. Bytes used as identifiers obey the ASCII
alphabet stated for that field. V1 requires a new genesis and explicit
activation. Neither historical text artifacts nor current development
binary objects can be reinterpreted as v1.

## Closed schema registry

Field order is fixed. The names below refer to the exact primitive and
structured encodings above; `list<T>` and `optional<T>` use the stated count
and flag. Every reference to another top-level kind uses its **nested**
schema bytes with a length. Evidence stores its two signed objects as
opaque byte fields with their own top-level prefixes. The full header, transaction,
vote and network message fields and transaction-specific payloads appear in
protocol v1 sections 4–6.

| Kind | Schema fields in order |
| --- | --- |
| 1 genesis | `chain_id:str, genesis_time:i64, rule_set_hash:hash, parameters:parameter_set, validators:validator_set, initial_accounts:list<key>, initial_lots:list<genesis_lot>, initial_stakes:list<genesis_stake>, issuance_ranges:list<issuance_range>` |
| 2 transaction | `chain_id:str, genesis_hash:hash, type:u8, sender_key:key, nonce:u64, expiry_height:u64, amount:u64, fee:u64, input_lots:list<hash>, payload:bytes, signature:sig` |
| 3 header | `chain_id:str, genesis_hash:hash, height:u64, protocol_version:u16, rule_set_hash:hash, next_protocol_version:u16, next_rule_set_hash:hash, round:u64, parent_id:hash, time:i64, proposer:validator, validator_set_root:hash, next_validator_set_root:hash, parameter_root:hash, base_fee_per_unit:u64, parent_qc_hash:hash, body_root:hash, tx_root:hash, receipt_root:hash, evidence_root:hash, state_root:hash, body_bytes:u32, resource_units:u64` |
| 4 body | `transactions:list<transaction>, evidence:list<evidence>, system_records:list<system_record>` |
| 5 receipt | `tx_or_record_id:hash, units:u64, fee:u64, effect_ids:list<hash>, post_state_root:hash` |
| 6 vote | `chain_id:str, genesis_hash:hash, height:u64, round:u64, step:u8, block_id:optional<hash>, validator_id:validator, vote_time:i64, signature:sig` |
| 7 proposal | `header:header, body:body, round:u64, proposer:validator, parent_qc:optional<qc>, valid_round:optional<u64>, valid_prevote_qc:optional<qc>, signature:sig` |
| 8 QC | `chain_id:str, genesis_hash:hash, height:u64, round:u64, step:u8, block_id:optional<hash>, set_root:hash, votes:list<qc_vote>, total_weight:u64, signed_weight:u64, required_weight:u64` |
| 9 evidence | `kind:u8, first_signed_object:bytes, second_signed_object:bytes` |
| 10 validator set | `entries:list<validator_entry>` |
| 11 parameter set | the 21 exact fields listed below |
| 12 finalized artifact | `header:header, body:body, receipts:list<receipt>, parent_qc:optional<qc>, final_qc:qc` |
| 13 state snapshot | `header:header, leaf_count:u32, first_index:u32, leaves:list<state_leaf>, range_proof:list<hash>` |
| 14 network envelope | `chain_id:str, genesis_hash:hash, type:u16, sender_id:hash, sequence:u64, created_at:i64, ttl_seconds:u32, payload:bytes, payload_hash:hash, signature:sig` |
| 15 signed proposal header | `header_bytes:bytes, zero_padding:raw, round:u64, proposer:validator, has_valid_round:u8, valid_round:u64, prevote_qc_hash:hash, signature:sig` |

### One value across rounds

Every kind 3 header, including a nested header, uses the active version of
its V1 container. Its current hash must be nonzero. An unchanged version
retains the hash. Only a positive height may announce version 2. Genesis
has zero parent and parent QC hashes. Decoding these fields does not prove
the successor commitment. Verify both rule pairs against the finalized
schedule under [ADR 0010](adr-0010-protocol-upgrades.md) before acceptance.

**The header is the value that validators certify.** Its `round` and
`proposer` record who created it and never change. The block ID
`H("BLOCK", header)` therefore names one value in every round of its height.
Kinds 7 and 15 add a separate `round` and `proposer` that authorize this
value now. Exactly one of two cases is canonical.

| Case | `valid_round` and certificate | Required relation |
| --- | --- | --- |
| New value | Both absent | `header.round = round` and `header.proposer = proposer` |
| Reproposal | Both present | `header.round <= valid_round < round` |

A reproposal copies the header, body and parent certificate unchanged. Its
PREVOTE QC must name this header's block ID, network, height and
`validator_set_root`, at exactly `valid_round`. A header with another round,
state or parent certificate is a different value. No certificate for the
first value justifies it. An earlier value without its PREVOTE QC cannot be
proposed, even by its creator.

Votes, locks, both certificate types, kind 12 and the child's `parent_id`
all use this block ID. `final_qc.round` and `valid_round` cannot be below
`header.round`, because no honest validator votes for a value before it
exists. The [round trace](vectors-v1.md#proposal-and-certificate-vectors)
follows one value through two proposers, two rounds, finality and its child.

### Proposal commitment and equivocation evidence

In kind 15, `header_bytes` holds the canonical kind 3 field bytes without
the top-level prefix. Its length and the exact number of zero bytes that
follow are determined by the header encoding. The bytes and zero padding
together occupy 564 bytes, excluding the length. The round-presence byte is
`00` or `01`. When absent, the valid round and hash are zero. When present,
`prevote_qc_hash` is the nonzero
`H("QC", complete_top_level_prevote_qc_bytes)`.

The proposer signs the first 657 bytes of the resulting 721-byte kind 15
object under `SIGN/PROPOSAL`. Kind 7 carries that same signature and supplies
the body, the parent certificate and the optional PREVOTE QC. Its validator
derives kind 15 from those fields. The signed header commits to the body
through `body_root` and to the parent certificate through `parent_qc_hash`,
so neither can be replaced without a new proposer signature.

Kind 9 evidence uses tag 1 for two complete signed votes (kind 6) and tag 2
for two complete signed proposal headers (kind 15). In either case the two
byte strings are strictly lexicographically ordered. Tag 2 always encodes to
1459 bytes, including the top-level prefix, tag and both length fields. Proof
validation compares network, genesis, height and the **authorizing** round
and proposer. It requires different block IDs and verifies both signatures
with the key of the historical set at that height. The creators inside the
two headers can differ. Authorizing one block ID in two rounds is not an
offense.

### Certificate entries

A certificate states its network, height, round, step and target once.
`qc_vote = validator_id:validator, vote_time:i64, signature:sig` holds the
104 bytes that differ per signer, sorted strictly by validator ID. To verify
an entry, rebuild the complete unsigned kind 6 vote from the certificate's
fields and the entry. The signature covers those kind 6 bytes under
`SIGN/VOTE`. A vote for another target cannot be represented, and an entry
plus its certificate still yields a complete kind 6 object for evidence.

The set root, totals and signed weight are claims. A verifier recomputes them
from the authenticated set of **the certificate's own height**, requires every
signer in that set and checks every signature.

### The exact parent certificate

Time and participation depend on the signers of one specific parent PRECOMMIT
QC ([ADR 0006](adr-0006-bft-time.md), [ADR 0013](adr-0013-liveness-accountability.md)).
Several valid ones can exist, with different signers and times. A digest
cannot supply them, so **the proposal carries the certificate itself**.

**Acquisition.** At height 1 `parent_qc` is absent and `parent_id` is
`genesis_hash`. At every greater height `parent_qc` is present. It is the only
source a validator may use before PREVOTE. The proposer embeds any one valid
certificate that it holds for the finalized parent and commits its
`H("QC", complete_top_level_bytes)` in `parent_qc_hash`. A validator never
substitutes the certificate it finalized with, a QC message or a request to a
peer, even if that certificate is also valid.

**Authentication.** Let `V` be the frozen set of height `h-1`. Take its root
from the finalized parent header's `validator_set_root`, never from the
proposal. At the first height of an epoch `V` is the old set, including
members that just left and consensus keys that just rotated. The new set has
no authority over the parent. All of these must hold:

1. The certificate's hash equals the header's `parent_qc_hash`.
2. Its network matches, its height is `h-1`, its step is PRECOMMIT and its
   target is the finalized parent's block ID.
3. Its round is not below the parent header's round.
4. Its set root, total weight, signed weight and strict quorum equal the
   values recomputed from `V`.
5. Every signature verifies with the signer's consensus key in `V`.
6. No vote time is earlier than the parent header's time.

**Availability deadline.** The complete kind 7 must arrive and pass admission
before the round's propose timeout on the local monotonic clock. Nothing
extends that deadline. A missing, mismatched or invalid certificate leads to
nil PREVOTE in that round. A validator never PREVOTEs the block first and
fetches the certificate later. A proposal that completes after the timeout
cannot change the PREVOTE. Once admitted it can still supply the value for a
PREVOTE QC of its round or for a later reproposal.

**Temporary storage.** Keep at most one complete proposal per round, from its
scheduled proposer and with a verified signature, for at most four rounds of
the current height. A second value from the same signer is kept only as its
kind 15, for evidence. Unauthenticated proposals share that byte budget.
Verified parent certificates may be cached for the current height under
`H("QC", ...)`, at most four, replacing the least recently used. The cache
only avoids repeated signature checks. Eviction never changes a decision.
Never cache an unverified certificate, or a failure caused by missing
history. Discard both stores when the height finalizes. The four-round limit
never applies to a locked or valid value, which stays in durable storage.

**Durability.** Before a non-nil PREVOTE leaves the node, store the complete
kind 7, including `parent_qc`, together with the vote. A restarted validator
can then validate, lock, repropose and finalize the same value. A reproposal
carries the same certificate, because the header commits to it. Keep the
locked and valid values until the height finalizes. Kind 12 keeps
the exact parent certificate with its block for as long as that block is
retained under [ADR 0014](adr-0014-bounded-storage-and-proof-of-archival.md).

A validator that lacks the finalized parent header, either frozen set, the
active parameters or the priority state cannot decide. It signs nothing at
that height and does not blame the peer.
[Protocol V1 §5](protocol-v1.md#5-blocks-consensus-and-finality) fixes the
order of checks and their codes.

### State pages

Spent lots accumulate, so a whole state cannot be one object. Kind 13 is one
**page**: consecutive leaves of the state that `header.state_root` commits to,
with their position and a proof.

`range_proof` lists the roots of the maximal subtrees outside the page, in
tree order from left to right. Starting at the root of `leaf_count` leaves,
take the next proof hash for a subtree disjoint from the page. Otherwise hash
its leaf, or split it as in the [Merkle construction](#merkle-construction-and-implementation-boundary)
and continue on the left and then the right. The result with `leaf_count`
must equal the header's `state_root` and consume every proof hash. At most 64
hashes are needed.

A snapshot is the canonical page sequence. Fill a page in key order and close
it when the next framed leaf would pass 262,144 bytes. A leaf that is larger
on its own forms a single-leaf page. Every server thus returns the same page
for an index. A receiver checks pages as a stream:

1. Authenticate the header with a CHECKPOINT or an unbroken path of them.
2. Accept only the page whose `first_index` follows the previous page, with
   the same header and leaf count, a first key above the last key read and a
   first leaf that did not fit the previous page.
3. Reject a consensus key that another validator holds or has queued, across
   all pages.
4. The state is complete when the last page ends at `leaf_count`.

A single valid page proves its own leaves. It does not prove a complete state.

A CHECKPOINT message carries a header, the frozen set of that height and a
PRECOMMIT QC. Its header commits to the set that certifies it and to the next
one. A path therefore needs one checkpoint per epoch boundary. Each step's
`validator_set_root` must equal the previous step's
`next_validator_set_root`. This also supplies the old set that the first
child of a boundary needs for its parent certificate.

Parameter-set fields in exact order and type are
`epoch_length_blocks:u64, target_block_seconds:u64,
min_validator_stake:u64, max_tx_bytes:u32, max_block_bytes:u32,
max_block_units:u64, max_tx_units:u64, fee_base:u64, fee_per_unit:u64,
min_proposal_deposit:u64, max_treasury_spend_per_epoch:u64,
treasury_timelock_epochs:u64, max_epoch_churn_basis_points:u16,
activation_delay_epochs:u64, unbonding_seconds:u64,
evidence_max_age_seconds:u64, weak_subjectivity_seconds:u64,
max_future_skew_seconds:u64, double_vote_slash_bps:u16,
double_proposal_slash_bps:u16, jail_seconds:u64`. These fields are present in
both genesis and committed parameter roots, including fields immutable in v1.
The exact limits and derived header fee are fixed by
[ADR 0009](adr-0009-resource-fees.md).

`genesis_lot = lot_id:hash, origin_id:hash, owner:account, amount:u64,
status:u8`; `genesis_stake = position_id:hash, owner:account,
validator_id:validator, lot_ids:list<hash>`; and `issuance_range =
first_epoch:u64, last_epoch:u64, units_per_epoch:u64`. A `validator_entry`
is `validator_id:validator, owner:account, consensus_key:key, weight:u64,
status:u8`. A `state_leaf` is `domain:u8, key:bytes, value:bytes`.
`system_record` is `tag:u8, affected_id:hash, previous_value_hash:hash,
new_value:bytes`; tags 1–10 are slash, stake maturity, validator-set change,
governance decision, treasury execution, epoch issuance, parameter change,
upgrade schedule, proposer schedule and liveness window respectively.
The [transition table](state-transitions-v1.md#commitments-and-order)
fixes the affected ID, primary bytes and phase order. Tags 1–7, 9 and 10
use a 32-byte next-value hash. Only tag 8 carries the raw 165-byte tag 11
value from [ADR 0010](adr-0010-protocol-upgrades.md).
In V1 the allowed sequence is tag 1, tag 4, then 5/7/8 interleaved in
execution order, then 6, 2, 3, 10 and 9. Omit inapplicable steps. Both
final records are mandatory. An encoder alone cannot establish completeness.

[Protocol V1 §3](protocol-v1.md#3-state-machine) fixes all thirteen leaf
schemas. Lot status 7 locks a deposit. The stake tail after eligibility
is `unlock_amount:u64, unlock_epoch:u64`, both zero or both positive.
Genesis positions link 1–128 lots. A stake leaf can link at most 256
lots across its two lists, with extra space reserved for boundary splits.
The validator tail after jail time is
`position_id:hash, pending_key:key, rotation_epoch:u64`. The pending key
is zero exactly when its epoch is zero. Consensus identity derives from
the registration key. A rotated key is authenticated by its historical
set entry under the same ID. Re-deriving an ID from a replacement key
would break evidence and electorate continuity. Tag 10 permits a zero
actual burn only after collateral exhaustion.
Proposer-schedule tag 9 carries the exact 32-byte next-value hash defined in
[ADR 0012](adr-0012-proposer-selection.md). The tag-12 state value's
wire order is `set_root:hash, last_finalized_height:u64,
total_weight:u64, entries:list<proposer_entry>`. Each
`proposer_entry` has a four-byte length of 48, followed by a 32-byte
validator ID and a 16-byte signed two's-complement big-endian priority.
Liveness-window tag 10 carries the exact 32-byte next-value hash defined in
[ADR 0013](adr-0013-liveness-accountability.md). The tag-13 state value is
`set_root:hash, last_finalized_height:u64, epoch:u64,
observed_heights:u64, total_weight:u64, entries:list<liveness_entry>`;
each `liveness_entry` has a four-byte length of 48 followed by validator ID,
`weight:u64` and `signed_heights:u64`.
Sorted lists use the ordering specified by protocol v1;
duplicate keys, voters, lot IDs or evidence objects are noncanonical.

The QC `block_id` is optional so nil PREVOTE or PRECOMMIT QCs have one
unambiguous encoding; a finality QC MUST have a non-nil ID. The envelope has **no second version
field**: the top-level prefix is the signed version. Envelope payload bytes
contain the kind-specific message schema from protocol v1 section 6, not a
second generic envelope. The signed peer record used by PEER_EXCHANGE is
`chain_id:str, genesis_hash:hash, peer_id:hash, endpoint:str,
public_key:key, expires_at:i64, signature:sig`. Its `SIGN/PEER` preimage is
the ASCII bytes `NODO/V1/PEER`, a zero byte, then the same fields through
`expires_at` in the stated order. The signer key must equal `public_key`, and
`peer_id = H("PEER", public_key)`. Endpoint UTF-8 is at most 256 bytes and is
validated before connection; expired or wrong-network records are rejected.

The `SIGN/HANDSHAKE` preimage is the ASCII bytes `NODO/V1/HANDSHAKE`, a zero
byte, then `chain_id:str, genesis_hash:hash, initiator_hello:bytes,
responder_challenge:bytes, session_keys_hash:hash, signer_role:u8` in that
order. `signer_role` is 1 for the initiator and 2 for the responder. The two
`bytes` fields contain complete, valid, signed kind-14 HELLO and CHALLENGE
envelopes, respectively, each at most 4096 bytes. Their sender IDs, payload
peer IDs and network identities must match the named roles and each other;
their nonces and ephemeral keys must be fresh and must produce the negotiated
directional keys. `session_keys_hash = H("HANDSHAKE-KEYS",
initiator_to_responder_key || responder_to_initiator_key)`, with exactly two
32-byte directional traffic keys from the selected authenticated transport
suite. The CHALLENGE `hello_hash` and AUTH `hello_hash`/`challenge_hash` are
`H("HANDSHAKE-MSG", complete_signed_envelope_bytes)` of the appropriate
messages. The AUTH transcript signature covers the preimage under
`SIGN/HANDSHAKE` and is also carried inside its signed kind-14 envelope.
Other handshake and key-schedule requirements remain Phase 5.2 gates.

## Size limits

The table gives each cap and a size that no valid object exceeds, both
complete and with the longest chain ID. The transport frame is at most
5,242,880 bytes. An envelope adds 262 bytes to its payload.

| Kind | Cap | Valid objects, at most |
| --- | ---: | ---: |
| 1 genesis | 1,048,576 | 1,048,576 |
| 2 transaction | 262,144 | 4,492 |
| 3 header | 4,096 | 572 |
| 4 body | 1,048,576 | 1,048,576 |
| 5 receipt | 65,536 | 8,284 |
| 6 vote | 1,024 | 262 |
| 7 proposal | 4,194,304 | 3,127,395 |
| 8 quorum certificate | 1,048,576 | 1,039,070 |
| 9 evidence | 262,144 | 1,459 |
| 10 validator set | 1,048,576 | 1,048,483 |
| 11 parameter set | 1,048,576 | 150 |
| 12 finalized artifact | 4,194,304 | 4,175,022 |
| 13 state snapshot | 524,288 | 502,973 |
| 14 network envelope | 4,194,304 | 4,194,304 |
| 15 signed proposal header | 721 | 721 |

**Membership.** A set entry takes 109 framed bytes, so 9,619 entries are the
most that fit kind 10. An entry of a certificate takes 108. With the 218
bytes around them, a certificate signed by **all** 9,619 members takes
1,039,070 bytes. Every quorum is a subset of the members, so a certificate
fits for every weight distribution and chain ID. State domains 12 and 13
reach 500,240 and 500,256 bytes with a full set. The state value cap is
500,256.

No rule selects validators to stay under this bound. Genesis MUST satisfy

```text
floor((sum(initial lots) + sum(scheduled issuance)) / min_validator_stake) <= 9619
```

with a sum that fits `u64`. Each active entry has at least
`min_validator_stake` units, backed one-to-one by distinct live stake lots
([ADR 0001](adr-0001-validator-weight.md)). Live supply never exceeds
allocation plus scheduled issuance, and neither value can change in V1. No
later set can therefore outgrow kind 10, and a boundary is never blocked
because its set cannot be encoded.

**Containers.** The longest header, a 1 MiB body and two full certificates
make the largest proposal. Kind 12 also carries receipts. Its body and nested
receipts together take at most 2,096,313 bytes, as
[ADR 0009](adr-0009-resource-fees.md#finality-and-transport) derives. The
largest artifact then fits a FINALIZED message and a one-block range
response. A responder returns the longest prefix of the requested items that
fits one envelope, and at least one item always does.

**Lists.** A QC and a validator set hold 1 to 9,619 entries, a body 4096
transactions, 32 evidence objects and 4096 system records, a receipt 256
effect IDs, a transaction 128 input lots, a stake position 256 lots and a
page at most 64 proof hashes.

The [limit vectors](vectors-v1.md#size-limit-vectors) rebuild the objects at
and above these bounds with two independent encoders.

## Merkle construction and implementation boundary

The v1 Merkle tree preserves order and has no duplicated odd leaf. Each leaf
is `H("MERKLE-LEAF/"+kind, u32(index)||element_bytes)`. For a nonempty
subtree of `n>1` leaves, split at the largest power of two less than `n` and
hash `H("MERKLE-NODE/"+kind, left||right)` recursively. Commit the total
count in `H("MERKLE-ROOT/"+kind, u32(n)||tree_hash)`. Empty roots use
`H("MERKLE-EMPTY/"+kind, empty)`. The allowed `kind` strings are `tx`,
`receipt`, `evidence` and `state`. This prevents a 3-leaf tree from being
confused with a 4-leaf tree formed by repeating its final leaf and supplies a
stable membership-proof tree shape.

[V1EncodingPrimitives](../../src/serialization/V1EncodingPrimitives.cpp)
provides framing, byte caps, domain hashing and Merkle operations.
[V1CanonicalCodec](../../src/serialization/V1CanonicalCodec.cpp)
has typed encoders and decoders for all 15 kinds, 13 transaction payloads,
five governance actions under [ADR 0011](adr-0011-fixed-function-v1.md),
13 state domains and 21 message payloads.

[V1SnapshotReader](../../src/serialization/V1SnapshotReader.cpp) produces and
verifies page sequences.

[V1ProposalAdmission](../../src/consensus/V1ProposalAdmission.cpp) is the
reference for the checks before PREVOTE at one height, up to execution. It
takes the finalized parent, both frozen sets, the parameters and the priority
state, and returns the first failing code or the block ID, time and parent
signers that [execution](state-transitions-v1.md#inputs-and-atomicity) needs.

`verifyObjectSignatures` checks canonical bytes and signatures only. Its
caller supplies the frozen sets. A positive result grants no authority to
vote, finalize, store, install a snapshot or update the chain.

The [node verifier](../protocol/v1-verification.md) derives the initial
state from pinned genesis and selects a validator from previously executed
history. It authenticates the creator, proposer, parent QC, final QC and
evidence with the appropriate sets before installing a new state. Full
proposals require the signed envelope and any attached valid-round proof.
A finalized artifact instead proves the immutable value with a PRECOMMIT
QC, potentially from a later round. Local execution must reproduce every
record, receipt and root in either path. A proven page is usable only when
its whole header matches a previously authenticated finalized header.
The development daemon uses [ADR 0016](adr-0016-runtime-binary-profile.md).
