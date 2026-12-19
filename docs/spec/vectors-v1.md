# Nodo v1 canonical encoding vectors

These vectors are normative for the primitive encoding and domain-separated
hash rules in [protocol v1](protocol-v1.md). Hex is lowercase; spaces in the
examples are visual separators and are **not** serialized. The transaction
example is an **encoding fixture only**: its synthetic key/signature and fee
do not make it a valid transaction. The separate
[15-kind object vectors](v1-object-vectors.json) contain full encoded bytes for
every top-level consensus kind, including verifiable Ed25519 signatures on a
transaction, vote, proposal and envelope. They are encoding and signature
fixtures, not a claim that their block executes against a valid chain state.
The same file also includes a role-bound handshake transcript, a signed peer
record and verifiable signatures for both. Its synthetic traffic keys test
the preimage only, not a key exchange implementation.
Run `python scripts/generate_v1_object_vectors.py --check` from the repository
root to independently regenerate and verify them (requires the
[locked Python vector tools](../development/python-dependencies.md)).

The [conformance vectors](v1-conformance-vectors.json) let an implementation
check each part on its own. They are generated without any node code by
`scripts/generate_v1_conformance_vectors.py`.

| Section | Content |
| --- | --- |
| `hashes` | `H(domain, input)` digests |
| `merkle_roots` | Roots of all four kinds, from empty to unbalanced trees |
| `identities` | Account, validator and peer IDs of four public keys |
| `object_ids` | Domain, and resulting ID, of each of the 15 top-level objects |
| `double_proposal_evidence` | Two fixed-size signed headers and the resulting evidence ID |
| `signatures` | For all six signing domains: preimage, digest, secret seed, public key and Ed25519 signature |
| `invalid_signatures` | High S, wrong or unknown domain, wrong key, other chain, unhashed preimage, changed R |
| `transactions` | A signed transaction and ID for all 13 types and all five governance actions |
| `state_leaves` | A leaf and value hash for all 13 state domains |
| `system_records` | A record and ID for all ten tags |
| `network_messages` | A signed envelope for all 21 message types |
| `state_pages` | Three range proofs over one seven-leaf state |
| `invalid` | Inputs a decoder MUST reject, each with the rule it breaks |

All secret seeds in these files are public test values. Never use them.

`python scripts/verify_v1_vectors.py` checks both files with a second
implementation that uses only the Python standard library: its own strict
decoder for every schema and its own RFC 8032 verifier. It shares no code with
the generators or the node, so it can serve as a reference for a new client.
Passing `--probe build/cmake/nodo_v1_probe` compares its decisions with the
C++ codec on mutated inputs.

| Input | Canonical bytes / SHA-256 digest |
| --- | --- |
| `u16(1)` | `0001` |
| `u32(4) || "test"` | `0000000474657374` |
| `u64(1)` | `0000000000000001` |
| `bool(false) || bool(true)` | `0001` |
| `H("TXID", empty)` | `b94f996f5d769d8723b6f8f256e08ff0b0f8249f2d153a0be5953dc6218488f4` |
| `H("BLOCK", empty)` | `74c2d93e10f9a8a0f70d4a32033aa2dce65cf47f392da7d8e6c1d97f763aac4b` |
| Empty Merkle root, kind `tx` | `cc9ac246c73fab960612cfc09e7d9a25f81890ddc55c5040459e1953ddd72de8` |
| Leaf 0, kind `tx`, element `00ff` | `5a0c82940057d0ee92a6938474251239e40f2d22f130e0e1073808cd5e420c8e` |
| Root, kind `tx`, one element `00ff` | `7cfa61cc1b253b6ae110f12dc45e451386374f8d68c755bcdc9f978dbb278efc` |
| Root, kind `tx`, elements `a,b,c` | `59e0753959cd18d73dc9bd76ab0536e14772c4e272a9a926fffa4a2e24513de6` |
| Root, kind `tx`, elements `a,b,c,c` | `7821b4c87bceb6815630fd7eb197eab0073ee8cb67c772bceee50c84514e820a` |
| `H("NET-PAYLOAD", 00ff)` | `ec5f3ba6c966269c84867fb47c3df1d96b59f5d557cd4e8dde5c923b40aa957f` |

The following fixture encodes transaction kind 2 with chain ID `test`, zero
genesis hash, TRANSFER type 1, sender key `11` repeated 32 times, nonce 1,
expiry height 2, amount 1, fee 100, one input lot `22` repeated 32 times,
recipient `33` repeated 32 times, and signature `44` repeated 64 times. The
payload length is 32 and the total serialized length is 249 bytes.

```text
4e4f444f000100020000000474657374
0000000000000000000000000000000000000000000000000000000000000000
01
1111111111111111111111111111111111111111111111111111111111111111
0000000000000001
0000000000000002
0000000000000001
0000000000000064
00000001
2222222222222222222222222222222222222222222222222222222222222222
00000020
3333333333333333333333333333333333333333333333333333333333333333
44444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444
```

`H("TXID", fixture_bytes)` is
`619f04e5ef2476b5071a2eaa135c7766b58deaef0cc8dddc5864cb6a407fd743`.

Decoders MUST reject the same fixture if its version becomes `0002`, the
chain-ID length becomes `00000005` without adding a byte, the input count
becomes 2 without a second input, the signature loses a byte, or any byte is
appended. A duplicate input ID is rejected by the transaction validity layer.

## Complete top-level object byte vectors

The linked JSON file supplies each complete `bytes_hex`, size, kind and raw
SHA-256 checksum. The checksum below is for transfer integrity; consensus IDs
still use the domain-separated `H` rule above. The full proposal and its
compact header share the same Ed25519 signature.
The proposal fixture proposes in round 1 a value that another validator
created in round 0, with its PREVOTE QC. At height 1 it has no parent QC.
With equal stakes and zero priorities, the first two raw IDs are derived
from seeds `04*32` (creator) and `02*32` (backup). Use
`proposal_signer_public_key_hex` for the proposal and the conflicting
signed headers. The transaction, vote and envelope use `signer_public_key_hex`.
Nested objects have the same
schema bytes with a `u32` length and without a second eight-byte prefix.

| Kind | Object | Bytes | Raw SHA-256 |
| ---: | --- | ---: | --- |
| 1 | genesis | 1907 | `f3a85a24c4adf46dc25c52f7cb3752defde18b7630dd6c5ea81851a0e4546d96` |
| 2 | transaction | 249 | `83cebde2e915140b0171a11a465a57126bfee3fa8bf5d60ce69db97bbe84871e` |
| 3 | header | 512 | `ff00224cfa38da315fa92c6140f51cd1405d6eda74ba62a129498becc5910c9a` |
| 4 | block body | 265 | `af8b065d5f6ec46e66e169b63e2b7a0ac22ed8f780aa6e7b32bb43303208a9dc` |
| 5 | receipt | 92 | `1e6fdd8115d12573028ac90a47e481351bd6f13a7d25a6f6ff417c674587915e` |
| 6 | vote | 202 | `84a27a81227ce4313bbe793ccea339c48c1b3840b643c40604b27975453c8083` |
| 7 | proposal | 1478 | `c3a977447287c27164b2617c9dd68c6f73bd7e38d9c4af43899947524c8a4564` |
| 8 | quorum certificate | 590 | `d7cec9562f6341ad1b1440943fee8077d9b3a3aa18f8e6683e3971bb419fe5bf` |
| 9 | evidence | 421 | `9c9077e8f49555990ddb94c18e6f4a191c7293bd8912f08c7b8060397d939526` |
| 10 | validator set | 448 | `32ff9166c940091bb17a58c7d203aed81b966b316e1aee3b47d20d12a46fa381` |
| 11 | parameter set | 150 | `1414a5633f1f08be6dd72080df277b1f4b606380c9216de38f715e85bbd56cee` |
| 12 | finalized artifact | 1456 | `df5f8f82d3df59e413002f0a653d9bbbb2698e345c71e3459bed5741d0b3b192` |
| 13 | state snapshot | 625 | `727707e0698d27bbd207d05002b3b97abc236ee6b85dc7ef5da962c0892ff508` |
| 14 | network envelope | 404 | `aa8a886605d599077f56f6646fe4dfea1eff49036f2b8108bf0e46a56338153f` |
| 15 | signed proposal header | 721 | `9a87c41cd2b7eabb8768734e95fe9550e5b1c70f5667350eb2bafefd5a99ceb6` |

## Proposal and certificate vectors

[Proposal vectors](v1-proposal-vectors.json) are normative for
[admission before PREVOTE](protocol-v1.md#admission-before-prevote). The
generator and two independent implementations are separate:

```sh
python scripts/generate_v1_proposal_vectors.py --check
python scripts/verify_v1_proposal_vectors.py
```

[The verifier](../../scripts/verify_v1_proposal_vectors.py) uses only the
standard library. [The C++ tests](../../tests/consensus/V1ProposalAdmissionTests.cpp)
decide the same cases with the node's reference.

1. Take a context from `contexts`. It is finalized history before one height:
   network, active rule hash, genesis time, complete parent header (kind 3)
   and its set (kind 10), the active set, the parameters (kind 11) and the
   domain 12 value after the parent. An empty parent header means height 1.
   `usable` is 0 if the history is missing or contradicts the parent header.
   Every proposal there has the outcome `CONTEXT`: sign nothing.
2. Decide each entry of `proposals` from its `bytes_hex` and that context
   alone. `outcome` is the first failing code, or `ADMITTED` with the block
   ID, its BFT time and the sorted signers of the parent certificate.
   `decodes` is 1 if the object alone satisfies every rule that needs no
   history. A strict decoder may therefore reject sooner than admission.
3. Check `certificates` the same way. They are six valid PRECOMMIT
   certificates for one parent with different signers, times and rounds.

The 53 proposal cases use seven history contexts. Derive the interior
priority vector by advancing the four equal weights twice from genesis.
Continue through the old set's last block at height 1440, then remove one
member, add another and retain the rotated validator's ID and credit.
Rounds 0, 1, 6 and `u64::MAX` of height 1441 cover all four signers of the
new set with one unchanged block ID. Reject a correctly signed proposal
from the wrong backup or with an unscheduled creator.

| Group | What it fixes |
| --- | --- |
| Alternative certificates | Six valid parents give six block IDs, with their own time and participants. Swapping one for another under the same signed digest fails. |
| Missing data | No parent certificate, a reproposal without it, a truncated object, and four unusable contexts |
| Incompatible certificates | PREVOTE, nil, other block, height, network, set root or weight, an unknown signer, an invalid signature and a vote before the parent |
| Epoch transition | The old set certifies the last block although one member left, one entered and one rotated its key. The new set, its root or the rotated key fails. |
| Nested objects | Two certificates in one proposal, each against its own height's set, and a nested entry with a wrong length |
| Order of checks | An unscheduled proposer without a certificate is `B_PROPOSER` |

`B_SIZE` has no published case, because its smallest body exceeds 64 KiB. The
C++ tests build one.

### Signed PREVOTE attachments and detached evidence

The 18 entries in `prevote_attachments` use `epoch_start`. At height
1,441 the validator scheduled for round 4 retains its validator ID and
uses its new consensus key. Every entry contains a complete proposal in
`bytes_hex`. The signature covers the hash of the exact attached QC,
including in the rejection cases. The parent PRECOMMIT still uses the
set at height 1,440.

1. Decode the fields and verify the kind 15 commitment first. Verify
   `active_quorum` independently with the height 1,441 set. A genuine
   quorum can certify a different network, height, round or value.
   `other_header_hex` supplies the alternative target when present.
   Two targets differ from the proposed header only in `parent_id` or
   `parent_qc_hash`, respectively.
2. Compare admission with `outcome`. Only the creation round and the
   immediately previous round are accepted in these examples. Other
   examples include a nil target, PRECOMMIT in place of PREVOTE,
   incorrect set and weight claims, a retired signing key and an
   invalid vote signature.
3. Verify `evidence_hex` and its `evidence_id_hex` at the offense height.
   Every 1,459-byte proof contains two conflicting 721-byte signed
   headers, one from the proposal above. A rejected proposal can still
   prove equivocation. No body or QC is needed to verify the proof.

The [C++ conformance tests](../../tests/serialization/V1ConformanceVectorTests.cpp)
and [Python verifier](../../scripts/verify_v1_proposal_vectors.py) check
the commitments and decisions separately. The C++ tests also construct
two proposals with 1 MiB bodies to check the constant evidence size.

`round_trace` follows one value. Round 0 creates it and PREVOTEs certify it.
Round 1's proposer signs the same header with that proof. PRECOMMITs of round
1 finalize it, and the child cites it. The negative steps present another
value under the same proof, and rewrite the header's round. Two authorized
values in round 1 are evidence against their signer. One value in two rounds
is not.

## Size limit vectors

Objects at the size limits are too large to publish, so `limits` gives a
recipe result: name, count, complete size, SHA-256 and whether it is valid.
The Python generator and the [C++ tests](../../tests/serialization/V1SizeLimitTests.cpp)
build the bytes independently.

- Key `n` has the seed `H("TEST-LIMIT-KEY", u32(n))` for `n` from 0 to 9,619.
  Sort the registration IDs. Entry `i` of that order has weight
  `floor((2^64-1)/9620) - 1 - i`, the owner's account ID from the same key and
  status 2. A set of `count` takes the first entries.
- The chain ID is 64 times `a`, the genesis hash `70*32`. Signer `i` votes at
  `1700000000 + (i mod 7)`.

| Limit | Accepted | Rejected |
| --- | --- | --- |
| Validator set entries | 1,024, 1,025 and 9,619 | 9,620 |
| Certificate signers | 1,024, 1,025, 6,413 (smallest quorum of 9,619) and 9,619 | 9,620 |
| Receipt effects | 256 | 257 |
| Artifact effects with a 1 MiB body and two full certificates | 32,392 | 32,393 |

The largest proposal and artifact also appear inside their envelopes, and the
artifact as a one-block range response.

`snapshot` describes a state of 30,000 spent lots and both schedules of a full
set. It takes 5,020,586 framed bytes in 18 pages, and the last two leaves each
exceed a page on their own. Lot `n` has the key `H("TEST-LIMIT-LOT", u32(n))`,
origin `42*32`, the owner of seed `01*32`, amount `n+1`, height 1 and status 5.
Member `i` has priority `(i mod 5) - 2` and no counted heights.
`snapshot_pages` gives the first index, leaf count, size and SHA-256 of each
page. A reader must also refuse a skipped or repeated page, a valid but short
page followed by its remainder, and a consensus key used on two pages.

## Protocol upgrade vectors

The object fixture's genesis `rule_set_hash` is
`cf4744102a1a854a942adfce97ca5a05c65d56c97c4fd73f3ca54d6d2d722e8a`:
`H("RULESET", u16(1) || 91*32 || 92*32 || 00*32)`. The bundle and
conformance digests here are synthetic encoding fixtures, not published rule
artifacts. For a version-2 action using `11*32` bundle digest, `22*32`
vector digest and no migration, `rule_set_hash` is
`6deaf29d503086905c6e1739276667cc20b29a0b9802bbb2ff935fbb81f3c851`.

With genesis `L=10`, an upgrade executed at height 12 is in epoch 1 and
cannot activate before height 61 (epoch 6). Heights 21–60 are the four
complete intervening epochs. Header 59 commits current/next version 1,
header 60 commits current version 1 and next version 2 with the exact new
rule hash and header 61 uses version 2. Activation at 60 or 51, a skipped
version or a second pending action is invalid. Height 59 (`A-2`) is the
last possible cancellation in this arithmetic fixture. If canceled then,
header 60 commits version 1 for both current and next and 61 remains on
version 1. Cancellation at 60 (`A-1`) or later fails even during execution
of the boundary block. These are consensus arithmetic fixtures independent
of governance signatures and the synthetic object bytes above.

The [conformance corpus](v1-conformance-vectors.json) includes negative
header fixtures for an active V2 inside V1, a zero current rules hash,
same-version substitution, skipped versions and genesis with a parent,
parent QC or upgrade. A structurally valid V1 announcement of version 2
still requires the exact hash and activation boundary from finalized history.

## Weighted proposer vectors

The [v1 proposer decision](adr-0012-proposer-selection.md) uses a frozen,
ID-sorted set with IDs `01*32`, `02*32`, `03*32`, `04*32`, weights
`[1,3,1,1]`, total weight 6 and all initial priorities zero. The round-zero
primaries at heights 1–6 are `[02,01,02,03,04,02]`; the assigned counts are
exactly `[1,3,1,1]`. At height 1, the sorted round fallback is
`[02,01,03,04]`; round 4 returns `02`, and round `u64::MAX` returns `04`.
Finalizing height 1 in round 2 with signer `03` produces the same next
priorities as round 0 with signer `02`: `[1,-3,1,1]`. A wrong signer is
invalid. The next state's canonical domain-12 value has 260 bytes with
set root `aa*32`, last finalized height 1, total weight 6, count 4,
each entry length 48, sorted
IDs and signed 16-byte priorities. Its
`H("STATE-VALUE", exact_value_bytes)` is
`a178e9d58e90af1ced3dda5bd114d00b1cc836570fa0032792bb36a8b319768a`.

With epoch length 2, replace ID `04` by new ID `05` at the end of height 2.
The old primary advances first; carried IDs retain their priorities; ID
`05` begins below the minimum, and the centered next vector is
`[-1,3,5,-7]`. The next primary is `02`. A set change at height 1 is
invalid. Over seven stable heights, a weight-4 ID receives four primary
slots; splitting its stake into two weight-2 IDs still gives the pair four
slots. These are schedule and byte vectors, not complete executable blocks.

The [machine-readable schedules](v1-proposer-vectors.json) link each
case to the exact kind-10 objects by set root. For each case restore
`pre_schedule_hex` from domain 12, check `order` and `proposer_at_round`,
then derive `post_schedule_hex` and the final tag-9 `record_hex`.
The 14 cases include a full weighted cycle, equal scores across different
stakes, rotation, shrinkage, both residual signs, primary exit, entry,
complete replacement and the maximum `u64` total. These projections test
arithmetic independently of the epoch churn policy.

Run the following from the repository root with the locked vector tools
and the built `nodo_v1_probe`.

```sh
python scripts/check_v1_proposers.py --check --probe "$BUILD/nodo_v1_probe"
```

The [cross-check](../../scripts/check_v1_proposers.py) also reads every
accepted [transition vector](v1-transition-vectors.json). Two Python
engines replay identical execution inputs with different finalizing
rounds. The C++ schedule checks every fallback through two cycles and
`u64::MAX` against the bounded C++ model for sets within its bound.
It derives the same post-state bytes on every branch. The native probe
substitutes those bytes into the executed leaves and recomputes the full
state root for comparison with the last receipt. The separately executable
[TLA+ traces](adr-0015-consensus-formal-model.md#what-the-tests-establish)
test timeout and membership histories and load the
[13 small projections](NodoProposerVectorsV1.tla). Omitting `--check`
regenerates the JSON and TLA+ inputs. The full-width integer projection
is checked in the C++ and Python implementations.

## Fixed-function payload vectors

These check only the closed v1 payload and amount shapes of
[ADR 0011](adr-0011-fixed-function-v1.md). The bytes shown are the contents
of a transaction's `payload:bytes`, after its outer `u32` length. State,
signatures and fees still require independent validation.

| Type | Amount | Payload contents | Shape result |
| ---: | ---: | --- | --- |
| 1 TRANSFER | 1 | 32 zero bytes | Valid shape |
| 1 TRANSFER | 1 | 33 zero bytes | Reject extra byte |
| 2 BURN | 1 | Empty | Valid shape |
| 2 BURN | 0 | Empty | Reject amount |
| 7 VALIDATOR_REGISTER | 0 | 64 zero bytes | Valid shape |
| 11 GOVERNANCE_PROPOSE | 1 | `03 || 00*32 || 00000000 || 00*8` (45 bytes) | Valid TEXT shape; no execution |
| 11 GOVERNANCE_PROPOSE | 1 | `03 || 00*32 || 00000004 || 0061736d || 00*8` | Reject nonempty TEXT action, including WASM magic |
| 11 GOVERNANCE_PROPOSE | 1 | `04 || 00*32 || 0000006a || 00*106 || 00*8` (151 bytes) | Valid upgrade-action shape only; schedule and digest checks still apply |
| 11 GOVERNANCE_PROPOSE | 1 | Same as above with action length `00000069` | Reject length mismatch |
| 12 GOVERNANCE_VOTE | 0 | `00*32 || 04 || 00*32` | Reject unknown choice |
| 14 | 0 | `0061736d` | Reject unknown transaction type |

The only action content lengths are 17 bytes for parameter change, 40 for
treasury spend, 0 for text, 106 for protocol upgrade and 40 for cancellation.
Parameter tag 8 and governance kind 6 are invalid. These are shape vectors;
zero-valued IDs or hashes in them do not claim semantic validity.

## Resource and fee vectors

The [v1 fee decision](adr-0009-resource-fees.md) uses complete top-level
transaction and receipt lengths. These are arithmetic fixtures, independent
of the encoding-only transaction above. Reference parameters are
`max_tx_bytes=262144`, `max_block_bytes=1048576`, `max_tx_units=524288`,
`max_block_units=5000000`, `fee_base=1`, `fee_per_unit=1`.

| Input | Required result |
| --- | ---: |
| TRANSFER, `tx_bytes=249`, `receipt_bytes=92`, `I=1`, `O=1`, `E=0` | `tx_units=2005` |
| Same transaction at `base_fee_per_unit=1` | `min_fee=2006` |
| Evidence with `complete_bytes=421` | `evidence_units=2981` |
| Tag 8 with `nested_bytes=238`, `receipt_bytes=124`, `E=1` | `system_units=1450` |
| System record with `nested_bytes=100`, `receipt_bytes=156`, `E=2` | Reject |
| Mandatory proposer record with `nested_bytes=105`, `receipt_bytes=124`, `E=1` | `system_units=1317` |
| Mandatory liveness record with the same byte sizes and 4 active validators | `liveness_units=1829` |
| Same liveness record with 9619 active validators | `liveness_units=1232549` |
| Arithmetic sum of the transfer, evidence and one slash record | `resource_units=6303` |
| Same work plus both mandatory per-height records with 4 validators | `resource_units=9449` |
| Parent `base_fee=100`, `M=5000000`, `U=2500000`, child floor 1 | Next base fee `100` |
| Same parent with `U=5000000` | Next base fee `112` |
| Same parent with `U=0` | Next base fee `88` |
| Parent `base_fee=1`, `U=2500001` | Next base fee `2` |
| Parent `base_fee=100`, `U=0`, child floor `200` | Next base fee `200` |

The user transaction budget is `3750000` units for this parameter set. A sum
of `3750001` user units is invalid even when the whole block is below
`5000000`; adding evidence or system work must also keep the full sum at or
below `5000000`. All multiplication and overflow checks precede comparison
with an offered u64 fee.

### Joint capacity cases

The [wire tests](../../tests/serialization/V1BlockCapacityTests.cpp) and
[independent transition tests](../../scripts/test_v1_transition_invariants.py)
use separate fixtures for sizing and execution. The four negative vectors
`parameters_body_one_byte_short`, `parameters_tx_one_unit_short`,
`genesis_body_one_byte_short` and `scheduled_tx_one_unit_short` in the
[conformance corpus](v1-conformance-vectors.json) exercise the same rule.

| Input | Required result |
| --- | --- |
| `X=428`, `B=64462`, `U=44552`, `M=5000000` | Accept. Decreasing any field by one fails. |
| `X=262144`, `B=326178`, `U=306268`, `M=5000000` | Accept. Decreasing B or U by one fails. |
| 452-byte execution, 32 maximal proofs, 165 records including upgrade, issuance, 128 releases and changed set | 64486 body bytes, 166 receipts, 351998 units with five accounted validators |
| 4373-byte execution, same maximum record counts | 68407 body bytes, including framing |
| Same wire fixture plus 277-byte burn | 68680 body bytes. Reject with `X=4645`, `B=68679` even though each transaction individually fits. |
| 267 users, two mandatory records, aggregate body and nested receipts | 2096313 fits. 2096314 fails even with small actual certificates. |
| 9619-entry metering bound, maximal proof and record counts, 3422722 user units | Exactly 5000000 units. One more fails. |

To exercise these dimensions together, build `nodo_v1_probe` and use the
Python environment from `tools/python/vectors.lock`. From the repository
root, with `BUILD` pointing to the build directory, run

```sh
python scripts/check_v1_capacity.py --probe "$BUILD/nodo_v1_probe"
```

The [fixture](../../scripts/test_v1_maximum_settlement.py) constructs a
funded genesis and a synthetic historical checkpoint. It executes height
115200, without replaying intervening history. Both engines verify 32
signed 1459-byte conflicts at height 105581. A 128-input execution with
one change lot, upgrade, 128 releases, issuance, penalties and both
standing records fill the 68407-byte body exactly. Expect 165 records,
166 receipts, 36337 user units plus 1577278 mandatory units and 9618
validators for the next height. The parent and final certificates each
carry 9619 signatures in 1039070 bytes. The C++ check verifies admission,
metering and finality encoding and rejects an altered parent certificate.
Linux Clang Release runs the same command.

## Liveness accountability vectors

For a synthetic four-validator set sorted by 32-byte ID suffixes `01` to
`04`, weights `[4,3,2,1]`, a set root with suffix `63`, epoch 0 and zero
counters, the exact tag-13 state value is 276 bytes. Its
`H("STATE-VALUE", value_bytes)` is
`6a87da18306fbcb88a69a4c705acadc873460eb4cbe5eb591a138dfbfa0196b0`.
Each entry has a four-byte `00000030` length followed by ID, `weight:u64`
and zero `signed_heights:u64`.

With `L=288`, height 1 has no parent QC. Heights 2 through 288 count
certified parent QCs 1 through 287. If every QC has only signers `01` and
`02`, their weight is exactly the required `Q=7` of `W=10`, and the
boundary assessments are signed heights `[287,287,0,0]`. The last two IDs
are inactivity candidates because `4*0 < 3*287`; the first two pass. The
boundary QC at height 288 is ignored by height 289's new window. A duplicate
signer, weight 6, wrong set root or wrong parent height is invalid and does
not change state. This vector establishes the candidate calculation, not an
automatic slash or unbounded jail.

For `L=289`, the window has 288 QCs: 215 included signatures fail the
75% threshold, while exactly 216 pass.

## Strict weighted quorum vectors

For every positive total weight `W`, the required weight is
`Q = floor(2W/3)+1 = W-(W-1)/3`. The only encoded fraction is `(2,3)`.
`W=0` and every other fraction are invalid. The examples below are consensus
arithmetic fixtures, independent of validator identity or signature encoding.

| Total weight `W` | Required `Q` | Signed weight just below `Q` |
| ---: | ---: | ---: |
| 1 | 1 | 0 |
| 2 | 2 | 1 |
| 3 | 3 | 2 |
| 4 | 3 | 2 |
| 5 | 4 | 3 |
| 6 | 5 | 4 |
| 10 | 7 | 6 |
| 18446744073709551615 | 12297829382473034411 | 12297829382473034410 |

The third column MUST NOT certify. In particular, 2 of 3 and 4 of 6 exact
weight units are insufficient despite being exactly two thirds of the total.

## State-transition vectors

[Published execution cases](v1-transition-vectors.json) are normative for the
[state function](state-transitions-v1.md). Unlike the individual encoding
examples above, accepted blocks include their actual execution results.
All signing seeds in [the case generator](../../scripts/v1_transition_cases.py)
are disposable test material. Use the [locked vector dependencies](../development/python-dependencies.md).

```sh
python scripts/generate_v1_transition_vectors.py --check
python scripts/test_v1_transition_inputs.py
python scripts/test_v1_transition_invariants.py
python scripts/verify_v1_vectors.py
```

With no flag the first command writes the file only after agreement.
`--check` compares against the checked-in JSON and fails on any change.
[The table-based implementation](../../scripts/v1_transition.py) uses the
existing primitive encoder. [The independent replay implementation](../../scripts/v1_replay/__init__.py)
parses typed records with its own binary encoding, tree, execution, vote
accounting and fee meter. They share only the test inputs, the specified
algorithms and standard cryptographic primitives. Neither consumes expected
leaves or the other engine's output. The driver also reverses all dictionary
insertion orders and repeats the comparison. The independent decoder and
C++ probe check the resulting wire objects separately.

The [native differential test](../../tests/consensus/V1ExecutionTransitionTests.cpp)
compares all 58 accepted transitions and 55 invalid inputs at codec, state
or execution boundaries. Evidence age needs authenticated block times.
The [CLI suite](../../scripts/test_v1_node.py) supplies that history and
tests inclusion at the limit and one second beyond it.

The [node vectors](v1-node-vectors.json) sample a continuous 2881-height
history generated by both references. The [epoch replay](../../tools/V1EpochReplay.cpp)
consumes all intermediate heights, checks old and rotated keys, a delayed
decision, evidence, ledger recovery and authenticated snapshot pages.
See [reproduction](../protocol/v1-verification.md#reproduction) for the
generator, executable and expected inputs.

### Replaying a case

1. Resolve `case.context` in the top-level `contexts` map. For deduplication
   the lookup key is ordinary SHA-256 of sorted-key compact UTF-8 JSON
   for the context with comma and colon separators. It has no consensus
   meaning. Decode lowercase hexadecimal as raw bytes, integers exactly
   (including signed i128), and object keys naming epochs/heights as
   decimal integers. Use `genesis_bytes` and `genesis` for the complete
   kind 1 bytes and digest. `rules` pins the version 1 rule hash.
2. Use `state` as the initial tables. Rows use the exact column order in
   [§3](protocol-v1.md#3-state-machine). Tables in tag order are
   `accounts, lots, stakes, validators, proposals, votes, spends, supply,
   parameters, evidence, upgrades, priority, live`. Supply is a single row.
   Votes concatenate the two 32-byte keys. Each parameter array is in
   ADR 0008 order. Each `active` entry maps the permanent ID to owner, key
   and weight, implying ACTIVE. Reconstruct tags 12 and 13 with height h−1,
   the active set, total, derived epoch and observed count, and the two
   maps of priority and signed counts. Compare the ordered hex leaves and
   pre-root to `pre_leaves` and `pre_root`. Some negative checkpoints
   deliberately violate accounting or backing.
3. Add `case.block` to the context as `block`. It supplies height, BFT time,
   base price, parent QC signers, complete signed kind 2 inputs and kind 9
   proofs with their execution projections. `history` supplies authenticated
   sets by epoch, in the same format as `active`. `issuance` is the genesis
   range list. Assume historical headers, QC authentication, proposer
   assignment and price derivation have passed consensus checks. Later
   checkpoints isolate transitions and do not supply a chain of finality
   proofs. These are execution vectors. They cannot establish transport,
   historical data availability, finality or snapshot trust.
4. Run each implementation's `run(context)` from that input alone. A failure
   returns only the first `error` and leaves the pre-state intact. On
   success compare every field of `result`, including the complete kind 4
   body, ordered system record schemas without their list framing,
   complete kind 5 receipts with intermediate roots, ordered final leaves,
   total units, all four Merkle roots, body hash, next set and parameter
   roots, next version and rule hash. No result field is an instruction
   to either executor.

The cases exercise all 13 transaction tags in both directions, the five
governance actions, ten system tags and all twenty actionable diagnostics.
`INTERNAL_UNDEFINED` describes an implementation failure. It is never an
acceptable answer for a test input. Examples include partial churn and
burns, a key rotation during voting, exact threshold failure, a slash before
issuance, an invalid second transaction, duplicate evidence, cancellation
and the last supported old-rule height. The invariant suite additionally
executes a 7,201-height trace from genesis, comparing both engines and
checking every parent root through five boundaries. It follows a proposal
from escrow through voting, key rotation, a historical-key slash, issuance,
approval, refund and eventual execution.
