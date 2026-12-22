# Protection evidence codecs and admission

**Scope.** Roadmap 2.14 fixes the bytes, signing domains and admission
checks for [cooperative protection](cooperative-protection.md) evidence
on the isolated successor. It applies the [1.18 rules](cooperative-protection.md),
the [service catalogue](protection-services.md), [ADR 0018](adr-0018-cooperative-protection.md)
and [ADR 0019](adr-0019-protection-work.md). Profile 2 encodes the
[ADR 0023](adr-0023-hybrid-archival.md) records under the limits frozen
by the 1.21 [qualification profile](hybrid-archival.md). Any later change
receives a new profile number and never alters profile 1 or 2 bytes.

Nothing here activates work, payment, custody or pruning. A valid credit
record is evidence of an entitlement under a pinned policy. No profile,
flag or configuration lets the admission gate transfer principal, mint,
count supply or settle a credit. Settlement remains disabled pending
roadmap 6.4–6.5, 6.9 and 6.11–6.14. Persistence of the pending state
belongs to 3.21 and delivery to ordinary devices to 5.11.

[Fixed-function V1](protocol-v1.md) keeps its closed registries. The
V1 decoder rejects every prefix below, no successor domain enters the
V1 or development signing registries, and V1 messages, memos, proposals
and receipts never carry these records. The [vectors](protection-evidence-vectors.md)
check all three boundaries.

## Framing and primitives

A top-level record is `4e4f444f || u16(profile) || u16(kind) || fields`.

| Profile | Value | Rules |
| --- | --- | --- |
| 1 | `0x5001` | 1.18 profile. Round zero, no pause, no verifier fallback. Kinds 1–13. |
| 2 | `0x5002` | ADR 0023 under the [1.21 profile](hybrid-archival.md). Rounds, pinned verifier and checker, optional fallback, pause batches. Kinds 1–18. |

The V1 prefix uses version 1 and the development runtime version 0. A
decoder for one profile rejects every other version, every kind outside
its registry and every byte after the last field. A profile-2 record of
a kind shared with profile 1 differs at least in its prefix, so neither
its ID nor its signature preimage can match a profile-1 record.

Primitives follow [ADR 0008](adr-0008-canonical-binary.md#decision).
Integers are unsigned big-endian, `i64` is two's complement, `hash`,
`key` and `sig` are 32, 32 and 64 raw bytes, `str` is a `u32` length and
bytes, `list<T>` is a `u32` count followed by fixed primitives or by
`u32(length) || bytes` structured elements, `optional<T>` is `00` or
`01 || T`, and a nested structure is `u32(length) || bytes` consuming
exactly its length. A decoder checks the kind's byte cap before reading,
then every length and count against the remaining input before
allocating. It never repairs, normalizes or defaults a field. A decoded
record must re-encode to the original bytes.

`chain_id` is 1–64 bytes of `a–z`, `0–9`, `-` or `_`, as in V1. Fields
named `*_hash`, `*_id`, `program`, `generator` and every other `hash`
below are nonzero unless stated. Keys are nonzero. Times are positive
`i64` authenticated BFT seconds. Heights, slots and counters are `u64`
with checked arithmetic, products use 128-bit intermediates, and any
deadline that cannot be represented is a rejection.

`H(domain, x) = SHA-256("NODO/V1/" || domain || 00 || x)`, the shared
hash rule. Every successor domain starts with `PROT/` and appears only
here. `str(s)` below means the `u32` length followed by the bytes.

## Kind registry and domains

Each record is bound by `ctx = chain_id:str, genesis_hash:hash,
rule_hash:hash`, except a content-addressed package manifest. The
record ID is `H("PROT/ID/" + NAME, complete_record_bytes)`. A signed
record signs `H(sign_domain, preimage)` with Ed25519 (RFC 8032, no
context), where the preimage runs from the prefix through the last field
before the first signature. Each role has its own domain. System
records are proposed by the block producer and checked by every
validator. Their `PROT/SIGN/` names are reserved: the signing and
verification functions refuse them. A block commits a system record
through the leaf `H("PROT/LEAF/" + NAME, complete_record_bytes)` under
the records root defined [below](#record-commitments).

| Kind | NAME | Cap | Signers and domains |
| ---: | --- | ---: | --- |
| 1 | `ENROLLMENT` | 512 | Beneficiary `PROT/SIGN/ENROLLMENT/BENEFICIARY`, then work key `PROT/SIGN/ENROLLMENT/WORKER` over the same preimage |
| 2 | `SESSION-REQUEST` | 512 | Work key `PROT/SIGN/SESSION-REQUEST` |
| 3 | `SESSION-START` | 512 | System |
| 4 | `SESSION-STOP` | 512 | Beneficiary `PROT/SIGN/SESSION-STOP/BENEFICIARY` or work key `PROT/SIGN/SESSION-STOP/WORKER` |
| 5 | `ASSIGNMENT` | 16384 | System |
| 6 | `CHALLENGE` | 512 | System |
| 7 | `SEAL` | 512 | Work key `PROT/SIGN/SEAL` |
| 8 | `DELIVERY` | 32768 | Work key `PROT/SIGN/DELIVERY` |
| 9 | `COVERAGE` | 512 | Independent checker `PROT/SIGN/COVERAGE` |
| 10 | `DISPUTE` | 1024 | Disputant `PROT/SIGN/DISPUTE` |
| 11 | `OUTCOME` | 512 | System |
| 12 | `SUMMARY` | 512 | System |
| 13 | `CREDIT` | 256 | System |
| 14 | `PAUSE` | 16384 | Each approving validator `PROT/SIGN/PAUSE` (profile 2) |
| 15 | `PACKAGE` | 1048576 | None, content addressed (profile 2) |
| 16 | `BINDING` | 512 | System (profile 2) |
| 17 | `HANDOVER` | 1024 | Outgoing custodian `PROT/SIGN/HANDOVER/FROM`, then destination `PROT/SIGN/HANDOVER/TO` (profile 2) |
| 18 | `RECOVERY` | 512 | Independent checker `PROT/SIGN/RECOVERY` (profile 2) |

The caps include the prefix and match the [joint capacity check](cooperative-protection.md#joint-capacity-check):
512 bytes per enrollment, renewal, stop and seal, 32 KiB per delivery,
1 KiB per dispute and 256 bytes per credit. Assignments and summaries
share the 16 KiB scheduling allowance. A pause batch uses the separate
16 KiB [1.21 reservation](hybrid-archival.md#capacity-storage-and-overhead).

The beneficiary ID is the native account `H("ACCOUNT", beneficiary_key)`,
so a first settled credit could create the funded account. A session ID
is the record ID of the admitted initial session request.

## Record schemas

Fields are listed in wire order after `ctx`. `anchor` means
`anchor_height:u64, anchor_id:hash`, the participant's binding to a
recent finalized block of this chain.

| Kind | Fields after `ctx` | Intrinsic checks |
| --- | --- | --- |
| ENROLLMENT | `anchor, beneficiary_key:key, work_key:key, sequence:u64, expiry_time:i64, beneficiary_signature:sig, work_signature:sig` | Distinct keys, `sequence >= 1` |
| SESSION-REQUEST | `anchor, enrollment_id:hash, beneficiary_id:hash, work_key:key, sequence:u64, request_kind:u8, session_id:hash, cycle:u64, service_mask:u8, size_class:u8, max_jobs:u8, signature:sig` | `sequence >= 1`. NEW (1) has a zero session and cycle 0. RENEWAL (2) has a nonzero session and cycle at least 1. The mask is nonzero within bits 0–4 (CUSTODY, REPAIR, AUDIT, EXECUTION, SAMPLE). Size class 1–4 allows 1, 2, 4 or 8 MiB of streamed input. `max_jobs` is 1 or 2 |
| SESSION-START | `request_id:hash, session_id:hash, beneficiary_id:hash, work_key:key, cycle:u64, cycle_start:i64, first_slot:u64` | None beyond primitives |
| SESSION-STOP | `anchor, session_id:hash, beneficiary_id:hash, signer_role:u8, signer_key:key, signature:sig` | Role 1 BENEFICIARY or 2 WORKER |
| ASSIGNMENT (1) | `need, service:u8, program:hash, public_inputs, attempt:u8, beneficiary_id:hash, work_key:key, session_id:hash, cycle:u64, slot:u64, trigger_slot:u64, weight:u32, lane:u8, max_input_bytes:u32, max_verify_units:u32` | See [needs and public inputs](#needs-and-public-inputs). Attempt 1–3, lane 0–7, `weight >= 1`, input 1–8388608 bytes, verification 1–65536 units, `trigger_slot + 1 <= slot <= trigger_slot + 120` |
| ASSIGNMENT (2) | `need, service:u8, program:hash, public_inputs, round:u32, attempt:u8, beneficiary_id:hash, work_key:key, session_id:hash, cycle:u64, slot:u64, trigger_slot:u64, original_trigger_slot:u64, weight:u32, lane:u8, max_input_bytes:u32, max_verify_units:u32, verifier:binding, fallback:optional<binding>, checker_key:key` | As profile 1. Round 0 has equal triggers, a later round a strictly later round trigger. A fallback uses a different verifier program. The checker differs from the work key |
| CHALLENGE | `assignment_id:hash, opening_height:u64, opening_id:hash, opening_time:i64, generator:hash` | None beyond primitives |
| SEAL | `assignment_id:hash, challenge_id:hash, beneficiary_id:hash, work_key:key, session_id:hash, cycle:u64, slot:u64, answer_commitment:hash, output_commitment:hash, signature:sig` | None beyond primitives |
| DELIVERY | `assignment_id:hash, seal_id:hash, beneficiary_id:hash, work_key:key, session_id:hash, cycle:u64, slot:u64, evidence, signature:sig` | Evidence below |
| COVERAGE (1) | `assignment_id:hash, delivery_id:hash, slot:u64, checker_key:key, verifier:hash, result:u8, checked_output:hash, signature:sig` | Result 1 CONFIRMED or 2 UNVERIFIABLE |
| COVERAGE (2) | `assignment_id:hash, delivery_id:hash, slot:u64, checker_key:key, path:u8, verifier:binding, result:u8, checked_output:hash, signature:sig` | Path 1 PRIMARY or 2 FALLBACK, result as profile 1 |
| DISPUTE | `assignment_id:hash, delivery_id:hash, disputant_key:key, contradiction:u8, counterevidence:bytes, signature:sig` | Contradiction 1 INPUT, 2 PROOF, 3 RETRIEVAL or 4 CONSUMPTION. Nonempty counterevidence |
| OUTCOME | `assignment_id:hash, slot:u64, disposition:u8, cause:u8, weight:u32, refutation:optional<hash>` | See [dispositions](#dispositions) |
| SUMMARY | `slot:u64, budget:u64, target:u64, accepted_weight:u64, released:u64, qualified_weight:optional<u64>, outcome_root:hash` | `target >= 1`, `released = floor(budget * min(W, target) / target)`, present `S <= W` |
| CREDIT | `slot:u64, beneficiary_id:hash, session_id:hash, cycle:u64, phase:u8, readiness_height:u64, base:u64, extra:u64` | Phase 1 BASE has `base > 0, extra = 0`. Phase 2 SUPPLEMENT has `base = 0, extra > 0`. Phase 3 COMBINED has a positive checked sum |
| PAUSE | `service:u8, verifier:binding, evidence_commitment:hash, reason:u8, parent_height:u64, parent_id:hash, registry_sequence:u64, effective_height:u64, approvals:list<approval>` | Service 1–5, reason 1–5, `2 <= effective_height - parent_height <= 128`, 1–128 approvals strictly ascending by validator ID. `approval = validator_id:hash, signature:sig` |
| PACKAGE | `format:u16, package_kind:u8, total_bytes:u64, chunk_count:u32, chunk_root:hash, files:list<file>, dependencies:list<hash>` | See [protocol packages](#protocol-packages) |
| BINDING | `protocol_version:u16, event:u8, event_height:u64, event_id:hash, package_id:hash, decision_evidence:hash` | Event 1 GENESIS (height 0), 2 APPROVAL, 3 ACTIVATION or 4 CANCELLATION. `protocol_version >= 1` |
| HANDOVER | `anchor, object_class:u8, object_id:hash, position:u32, from_operator:hash, from_key:key, to_operator:hash, to_key:key, to_bond:hash, recovery_id:hash, from_signature:sig, to_signature:sig` | Class 1 SEGMENT, 2 CHECKPOINT or 3 PACKAGE. Distinct operators and keys |
| RECOVERY | `anchor, object_class:u8, object_id:hash, position:u32, provider_operator:hash, checker_operator:hash, checker_key:key, challenge:hash, fetched_bytes:u64, fetched_root:hash, result:u8, build_identity:optional<hash>, signature:sig` | Distinct operators. `challenge = H("PROT/RECOVERY-CHALLENGE", anchor_id || object_id || u32(position) || provider_operator)`. Result 1 RECOVERED requires positive bytes and `fetched_root = object_id`. A 2 FAILED record may carry zero bytes and a zero root. A build identity only for a package |

`binding = program:hash, version:u32, dependencies_root:hash` with
`version >= 1`. A list of approvals or files uses length-delimited
elements. The CREDIT record omits its authorization ID because it is
derived. Profile 2 adds disposition 8 SUSPENDED.

### Needs and public inputs

A need is the single-consumption key of [the service catalogue](protection-services.md#from-finalized-facts-to-demand).
It never includes the round, attempt, worker, policy or packaging.

| Class | Encoding after `class:u8` | Services |
| ---: | --- | --- |
| 1 custody | `object:hash, position:u32, generation:u64` | CUSTODY |
| 2 repair | `object:hash, position:u32, deficit_height:u64` (positive) | REPAIR |
| 3 transition | `height:u64` (positive), `generation:u64` | AUDIT, or EXECUTION with generation 0 |
| 4 publication | `object:hash` | SAMPLE |

`need_id = H("PROT/NEED", str(chain_id) || genesis_hash || need_bytes)`.

Public inputs are `version:u16 = 1, kind:u8, fields`. Every assignment
pins them before opening and commits them as
`inputs_digest = H("PROT/PUBLIC-INPUTS", public_input_bytes)`.

| Kind | Service | Fields after the kind | Checks |
| ---: | --- | --- | --- |
| 1 replay range | AUDIT | `first_exclusive:u64, last_inclusive:u64, opening_header:hash, opening_state_root:hash, rules:hash, inputs_root:hash` | Span 1–4096 heights |
| 2 execution | EXECUTION | `proof_program:hash, first_exclusive:u64, last_inclusive:u64, opening_state_root:hash, closing_state_root:hash, inputs_root:hash, components:list<component>` | Span 1–4096. 1–64 components, each `first_exclusive:u64, last_inclusive:u64, opening_state_root:hash, closing_state_root:hash, work_id:hash` with a positive span. They are adjacent in order from the first to the last height with continuous state roots and unique work IDs |
| 3 fragment recovery | REPAIR | `encoding, destination:hash, position:u32, source_indices:list<u16>` | Exactly `k` strictly increasing indices below `n` |
| 4 sampling | SAMPLE | `encoding, sample_count:u8` | `sample_count = 8` and `n >= 8` |
| 5 custody challenge | CUSTODY | `object_bytes:u64, piece_bytes:u32, piece_count:u8, bond:hash, last_recovery_slot:u64` | Positive bytes, pieces of 1–1048576 bytes, 1–16 challenged pieces not above `ceil(object_bytes / piece_bytes) <= 2^32 - 1` |

`encoding = scheme:u8 = 1, data_shards:u16, total_shards:u16,
shard_bytes:u32, original_length:u64, object_commitment:hash,
shard_root:hash`. Require `1 <= k < n <= 256`, shards of 1–1048576
bytes and `(k-1) * shard_bytes < original_length <= k * shard_bytes`.
The padding `k * shard_bytes - original_length` is therefore derived,
shorter than one shard and never encoded twice.

An assignment's need, service and inputs must agree. An AUDIT or
EXECUTION assignment covers exactly `(height-1, height]`. Its EXECUTION
inputs carry one component whose work ID is the need ID, so an aggregate
can never hide or repeat an underlying height. A REPAIR or SAMPLE
encoding commits the need's object and a REPAIR position matches the
need. A CUSTODY job requires an independent full recovery finalized in
slots `[max(0, slot-1440), slot)`. The general aggregation fields are
versioned now for 6.4.4. No aggregation service is payable.

### Evidence, challenge and selection

`evidence = version:u16 = 1, inputs_digest:hash, program:hash,
output_commitment:hash, selection:list<u32>, proof:bytes`. The selection
holds at most 16 strictly increasing positions and the proof is
nonempty. The seal commits `answer_commitment = H("PROT/ANSWER",
evidence_bytes)`. A delivery must repeat the assignment's inputs digest
and program, the seal's output and the positions derived from the
challenge. Verifying the opaque proof against its service predicate is
the 6.4 verifier's task. A matching output digest never substitutes for
the task, program, inputs or challenge binding.

`seed = H("PROT/CHALLENGE-SEED", generator || opening_id || assignment_id)`
after the opening block finalizes. To select `count` distinct positions
from `population`, take `x_i` as the first eight bytes of
`H("PROT/SELECT", seed || u32(i))` for `i = 0, 1, ...` as a big-endian
`u64`. Skip `x_i >= floor(2^64 / population) * population`, then take
`x_i mod population` unless already chosen, and sort the result. Fail
after 65536 draws. SAMPLE draws 8 of `n` shard positions and CUSTODY
`piece_count` of `ceil(object_bytes / piece_bytes)` pieces. AUDIT,
EXECUTION and REPAIR carry no selection.

### Dispositions

| Disposition | Cause | Weight | Refutation |
| --- | --- | --- | --- |
| 1 ACCEPTED | 0 NONE | Assignment weight | Absent |
| 2 NO_OPEN | 1 NETWORK_SHORTFALL | 0 | Absent |
| 3 NO_SEAL, 4 NO_DELIVERY, 5 NO_CHECK | 3 NO_EVIDENCE | 0 | Absent |
| 6 REFUTED | 3 NO_EVIDENCE | 0 | The retained dispute ID |
| 7 CANCELED | 1 NETWORK_SHORTFALL or 2 STOP | 0 | Absent |
| 8 SUSPENDED (profile 2) | 1 NETWORK_SHORTFALL | 0 | Absent |

### Protocol packages

A package manifest follows the [protocol archive](protocol-archive.md#identity-and-publication-order).
It carries no chain ID, genesis hash, rule hash, approval or block
commitment, so a release inventory never depends on the chain that
adopts it. `format = 1`. Kinds are 1 RULES, 2 VERIFIER, 3 REPRODUCTION,
4 VECTORS and 5 MIGRATION. `file = path:str, length:u64, digest:hash`.

- 1–4096 files strictly ascending by path bytes. A path has 1–192 bytes
  from `A–Z a–z 0–9 . _ - /`, no empty, `.` or `..` segment, no leading
  or trailing slash and is never the directory of another file.
- The checked sum of lengths equals `total_bytes >= 1`. RULES, VECTORS
  and MIGRATION are limited to 16777216 bytes.
- `chunk_count = ceil(total_bytes / 1048576)` and at most 65536.
- At most 256 strictly ascending dependencies, each an earlier manifest.

The package ID is its record ID. A content address cannot name itself, so
dependency cycles cannot be encoded. A BINDING record attaches a package
to a chain, version and event. It never authorizes a version or acts as
its own trust anchor.

## Admission gate

Every validator applies the gate to each candidate record in canonical
order before voting. The gate decides `ACCEPTED`, `DUPLICATE` or one
rejection. A duplicate is a byte-identical record already accepted and
has no effect. A rejection changes nothing and leaves the record eligible
for later evaluation. Only accepted records feed the later accounting
step. The gate recomputes the arithmetic of summaries and credits to
reject inconsistent records, but never debits, mints, transfers or counts
supply.

### Context

The gate uses only finalized facts.

- Network: `chain_id`, genesis hash and genesis time `O`.
- Rules: each `rule_hash` with its profile and activation height. The
  current rule at height `h` has the greatest activation `<= h`. The
  policy of a rule fixes the target `M`, `D = 100` and, per service,
  whether it is enabled, its base weight, task program, challenge
  generator and, in profile 2, its verifier binding and optional
  fallback. The [1.18 parameters](cooperative-protection.md#parameters)
  apply to both profiles.
- The frozen validator set of each height for pause approvals, with
  identifiers, keys, weights and operators.
- Finalized headers by height with block ID and time. A record is
  evaluated at its inclusion height `h` and time `t`. Heights never
  decrease from one record to the next.

`slot(t) = floor((t - O) / 60)`, `s(j) = O + 60j` and `e(j) = s(j) + 60`.
Time arithmetic uses at least 128 bits so no record value can overflow
a window.

### Common checks

Apply these steps in order and report the first failure.

1. `MALFORMED`: not a canonical record of a known profile and kind.
2. `WRONG_NETWORK`: chain ID or genesis hash differs.
3. `UNKNOWN_RULES` for an unknown rule hash, `WRONG_PROFILE` when the
   prefix differs from the rule's profile and `INACTIVE` before its
   activation. Enrollments, requests, starts, stops, pauses, bindings,
   handovers and recovery records name the current rule. An assignment
   names the rule pinned by the first assignment of its slot, or the
   current rule for an unpinned slot. Challenges, seals, deliveries,
   coverage, disputes and outcomes name their assignment's rule. Summaries
   and credits name the slot's rule. Any other rule is `INACTIVE`.
4. `DUPLICATE` for a byte-identical accepted record.
5. The per-kind checks below, in the order listed.

A participant anchor is valid only for a finalized header of this chain
below `h` with the same ID and a time of at least `t - 600`. Otherwise
the record is `STALE`. Per height accept at most 16 enrollments, requests
and stops together, 8 new sessions, 24 disputes and one pause batch. Retain at
most 64 waiting requests and one per beneficiary. Eight lanes already
bound seals to 8 and deliveries to 16 per height, because a seal window
spans one slot and a delivery window two. The settlement queue of 6.11
bounds credits per height.

### Per-kind checks

| Kind | Checks in order after the common steps |
| --- | --- |
| ENROLLMENT | `BAD_SIGNATURE` for either signature. `STALE` for the anchor or unless `t < expiry_time <= anchor_time + 2592000`. `REPLAYED` unless the sequence exceeds the beneficiary's last enrollment. `CONFLICT` when the work key has a live enrollment for another beneficiary. `LIMIT`, also at 65,536 retained enrollments ([3.21](protection-persistence.md#resource-bounds)). |
| SESSION-REQUEST | `UNKNOWN_REFERENCE` for the enrollment or a renewed session. `BINDING_MISMATCH` unless the enrollment belongs to this beneficiary and work key and a renewed session to this beneficiary. `BAD_SIGNATURE`. `STALE` for the anchor, an expired enrollment or a stopped session. `OUTSIDE_WINDOW` for a renewal outside `[end-60, end)` of the current cycle. `REPLAYED` unless the sequence exceeds the beneficiary's last request. `CONFLICT` for a waiting request of the beneficiary, or a NEW request while one of its sessions runs past `t`. `LIMIT`. `INCONSISTENT` unless a renewal names the next cycle. A NEW request waits 60 seconds and a renewal until its boundary. |
| SESSION-START | `UNKNOWN_REFERENCE` for the request. `BINDING_MISMATCH` unless beneficiary, key and cycle match and the session is the request ID for NEW or the renewed session. `STALE` for an expired request or a stopped session. `CONFLICT` for a request already started or canceled. `LIMIT`, also at 1,024 retained sessions for a NEW start or 256 retained cycles. `INCONSISTENT` unless a NEW start uses `first_slot = ceil((t-O)/60)` and `O + 60 * first_slot` after every earlier session of the beneficiary has ended or stopped, and a renewal starts at `previous_start + 3600` no earlier than `t`. |
| SESSION-STOP | `UNKNOWN_REFERENCE`. `BINDING_MISMATCH` unless the session belongs to the beneficiary and the signer is its beneficiary key or a live enrolled work key. `BAD_SIGNATURE`. `STALE` for the anchor or a stopped or ended session. `LIMIT`. The stop time is `t` and it cancels a waiting renewal. |
| ASSIGNMENT | `UNKNOWN_REFERENCE` for the session or cycle. `BINDING_MISMATCH` unless the beneficiary owns the session, the slot is among the cycle's 60, the work key is enrolled for the beneficiary, the cycle's request offers the service, the policy enables it with this program and, in profile 2, the verifier and fallback equal the policy and the checker is neither the beneficiary nor one of its work keys. `STALE` for a stopped session or no live enrollment of the work key. `OUTSIDE_WINDOW` when `t >= s(slot)` or the slot is more than 129,600 slices after the original trigger, so a [retired](protection-persistence.md#retention) need cannot reopen. `CONFLICT` for a live lane or an unresolved attempt of this or the previous round. `CONSUMED`. `LIMIT` for input above the size class, a fourth attempt in the round or more than `max_jobs` uncanceled jobs of the beneficiary in the slot. `PAUSED` for a paused verifier. `PREMATURE` for a new round while the previous one has fewer than three attempts and `slot(t) < trigger + 121`. `INCONSISTENT` for a trigger after `slot(t)`, a weight other than the policy weight doubled when `slot(t) - trigger >= 60`, an attempt other than the next, a changed original trigger, a round below the current one or skipping one, a changed round trigger or a new round trigger before its earliest review. |
| CHALLENGE | `UNKNOWN_REFERENCE`. `BINDING_MISMATCH` unless the generator is the policy's. `STALE` unless the opening header matches, or after a stop before `e` or an outcome. `OUTSIDE_WINDOW` unless the opening is the first header with time in `[s, s+20)`, below `h`, and `t < e`. `CONFLICT`. |
| SEAL | `UNKNOWN_REFERENCE` for the assignment or its challenge. `BINDING_MISMATCH` unless challenge, beneficiary, work key, session, cycle and slot match. `BAD_SIGNATURE`. `STALE` after a stop before `e` or an outcome. `OUTSIDE_WINDOW` unless the challenge is at an earlier height and `t` is in `[s+40, e)`. `CONFLICT`. |
| DELIVERY | `UNKNOWN_REFERENCE` for the assignment or its seal. `BINDING_MISMATCH` unless seal and job fields match, the evidence hashes to the sealed answer and repeats the assignment's inputs digest, program and the sealed output. `BAD_SIGNATURE`. `STALE`. `OUTSIDE_WINDOW` unless the seal is at an earlier height and `t <= e+60`. `CONFLICT`. `INCONSISTENT` unless the selection equals the derived positions. |
| COVERAGE | `UNKNOWN_REFERENCE` for the assignment or its delivery. `BINDING_MISMATCH` unless delivery and slot match, the checker is neither the work key, the beneficiary key nor a work key enrolled for the beneficiary, and the verifier is the assignment program in profile 1 or the reserved checker uses the pinned primary or fallback binding in profile 2. `BAD_SIGNATURE`. `STALE`. `OUTSIDE_WINDOW` unless the delivery is at an earlier height and `t <= e+120`. `CONFLICT` for a second result of a checker on one path. `PAUSED` for a paused binding. `INCONSISTENT` unless the checked output is the delivered output. |
| DISPUTE | `UNKNOWN_REFERENCE` for the assignment or its delivery. `BINDING_MISMATCH` unless the delivery matches and the disputant is not the work key. `BAD_SIGNATURE`. `STALE`. `OUTSIDE_WINDOW` as for coverage. `CONFLICT` for a second dispute by one disputant. `LIMIT` for a fifth dispute or the per-height bound. Only the 6.4 predicate can establish the contradiction. |
| OUTCOME | `UNKNOWN_REFERENCE`. `BINDING_MISMATCH` for another slot. `CONFLICT`. After a stop before `e` only CANCELED with STOP is valid, else `INCONSISTENT`. When every pinned path is paused only SUSPENDED is valid, else `PAUSED`. CANCELED with NETWORK_SHORTFALL requires no challenge and `t < s+20`, else `INCONSISTENT`. Other dispositions are `PREMATURE` before `e+120`. ACCEPTED with confirmations only through paused paths is `PAUSED`. The disposition must match the recorded stage: NO_OPEN without a challenge, NO_SEAL without a seal, NO_DELIVERY without a delivery, ACCEPTED with a usable confirmation, NO_CHECK without one and REFUTED with a retained dispute. The weight and refutation must match, else `INCONSISTENT`. Acceptance consumes the need. Cancellation frees the lane. |
| SUMMARY | `UNKNOWN_REFERENCE` for a slot without assignments. `CONFLICT` for a provisional summary after any summary or a second final one. `PREMATURE` before `s+180`, while an assignment lacks an outcome, or for a final summary while a contributing cycle is unresolved. `INCONSISTENT` unless budget, target, `W`, the outcome root over outcome IDs ordered by assignment ID and `S` match. |
| CREDIT | `UNKNOWN_REFERENCE` for the summary, session or cycle. `BINDING_MISMATCH` for another beneficiary. `CONSUMED`. `PREMATURE` for an unresolved cycle, `INCONSISTENT` for a failed one. `PREMATURE` for a supplement or combined credit without the final summary, before readiness or for a supplement before a positive base. `INCONSISTENT` for zero contributed weight, a phase other than the canonical one, a wrong readiness height or amounts. |

A cycle qualifies when each of its 60 slots holds an ACCEPTED outcome of
the session and cycle and no stop precedes its end. It fails at a stop
before its end or when a slot reaches `s+180` with every job closed and
none accepted. Otherwise it is unresolved.

BASE is ready at the first height with time at least the cycle end plus
120 and pays `floor(P*D*w_i/W)`. If the final summary was included by
then the only canonical form is COMBINED with `floor(P*D*w_i/S) - base`
as its supplement. Otherwise SUPPLEMENT follows at the later of the base
readiness and the final summary, after a credited or zero base. The
authorization ID of slot `j` is `H("PROT/SOURCE", str(chain_id) ||
genesis_hash || rule_hash || 01 || u32(year) || u64(j))` with the
one-based [funding year](genesis-funding.md#authorization-by-interval).
A phase identity is `H("PROT/CREDIT", str(chain_id) || genesis_hash ||
rule_hash || u64(slot) || authorization_id || beneficiary_id ||
session_id || u64(cycle) || u8(phase))` for phases 1 and 2. A COMBINED
credit consumes both identities. No identity is ever released.

### Rounds, pauses and custody records

These rules apply to profile 2 only.

- **Rounds.** Round 0 uses the original trigger. A round `r >= 1` may
  start only after round `r-1` closed with three resolved attempts, or
  with no unresolved attempt once `slot(t) >= trigger + 121`. Its close
  slot is the later of the admission closure, which is the slot of the
  third reservation or `trigger + 121`, and the last attempt's final
  disposition. The new trigger is at least the close slot plus 120,
  reproducing the [ADR 0023 examples](adr-0023-hybrid-archival.md#decision-examples-for-qualification).
  The need key and its consumption marker never change.
- **Pause.** A record is one batch of approvals for the decision named
  by `H("PROT/PAUSE-DECISION", preimage)`. `UNKNOWN_REFERENCE` for a
  verifier not registered for an enabled service or an unknown validator.
  `BAD_SIGNATURE` for any approval. `STALE` unless the parent is a
  finalized header below `h`, for a binding already paused, an approved
  decision or a registry sequence not above the current one.
  `OUTSIDE_WINDOW` at or after the effective height. `CONFLICT` for a
  validator already counted or a second undecided decision for the
  binding. `LIMIT` for a second accepted batch at one height.
  `INCONSISTENT` for a sequence above the current one plus one. The
  decision is approved when its counted weight times three exceeds twice
  the total and at least two operators approved. Approval advances the
  registry sequence and the pause takes effect at the signed effective
  height. An unapproved decision lapses there. From the effective height
  a new assignment or confirmation through that binding is `PAUSED`, a
  provisional job without a usable confirmation closes SUSPENDED and a
  result closed earlier stands.
- **Packages.** `UNKNOWN_REFERENCE` for a dependency that is not a
  recorded manifest. A binding names a recorded manifest
  (`UNKNOWN_REFERENCE`), each event, ID and package triple once
  (`CONFLICT`) and an event at or below `h` (`PREMATURE`). ACTIVATION or
  CANCELLATION requires an earlier APPROVAL of the same package and
  version and excludes the other (`INCONSISTENT`).
- **Recovery and handover.** A recovery record names a recorded manifest
  for a package object (`UNKNOWN_REFERENCE`), carries a valid signature
  and anchor and occurs once per object, position, provider and anchor
  (`CONFLICT`). A handover cites a recorded recovery (`UNKNOWN_REFERENCE`)
  of the same object, position and class from the destination operator
  (`BINDING_MISMATCH`), both signatures, a fresh anchor and the current
  holder once one is known (`STALE`), a recovery at an earlier height
  (`PREMATURE`) and a RECOVERED result (`INCONSISTENT`). The destination
  becomes the holder.

## Record commitments

Inner lists use a Merkle tree with `H("PROT/MERKLE-LEAF", u32(i) ||
element)`, `H("PROT/MERKLE-NODE", left || right)`, the largest power of
two below `n` as the split, `H("PROT/MERKLE-ROOT", u32(n) || tree)` and
`H("PROT/MERKLE-EMPTY", "")`. A summary's outcome root uses outcome IDs
as elements. A block's records root uses the typed `PROT/LEAF/` digests
of its system records in canonical order. The successor header in 4.8
must commit that root before any light client relies on it.

## Transcript and persistence

For deterministic comparison a gate run starts from
`T = H("PROT/GATE-TRANSCRIPT", "")` and after each record sets
`T = H("PROT/GATE-TRANSCRIPT", T || u64(h) || u8(code) || id)`, where
`id` is the record ID or `H("PROT/REJECTED", bytes)` for malformed input.

| Code | Decision | Code | Decision |
| ---: | --- | ---: | --- |
| 0 | ACCEPTED | 10 | OUTSIDE_WINDOW |
| 1 | DUPLICATE | 11 | REPLAYED |
| 2 | MALFORMED | 12 | CONFLICT |
| 3 | WRONG_NETWORK | 13 | CONSUMED |
| 4 | UNKNOWN_RULES | 14 | LIMIT |
| 5 | WRONG_PROFILE | 15 | PAUSED |
| 6 | INACTIVE | 16 | PREMATURE |
| 7 | UNKNOWN_REFERENCE | 17 | INCONSISTENT |
| 8 | BINDING_MISMATCH | 18 | BAD_SIGNATURE |
| 9 | STALE | | |

The gate state is a deterministic function of the accepted records,
their heights and the finalized headers. The reference gate persists it
as `"NODO" || u16(0x50FF) || u16(1) || context_digest || transcript ||
u8(has_height) || u64(last_height) || u32(count) || entries || checksum`.
Each entry is `u64(height) || u32(length) || record`. The checksum is
`H("PROT/GATE-SNAPSHOT", preceding_bytes)` and the context digest is
`H("PROT/GATE-CONTEXT", ...)` over the chain, genesis, origin, rules
with their policies and validators in sorted order. Restoring checks the
checksum, prefix, context, nondecreasing heights not above the last one,
replays every entry, requires each to be accepted again and requires the
snapshot to re-encode to its own bytes. A restart at any record therefore
reproduces the uninterrupted transcript and snapshot, and replaying an
accepted record yields no new acceptance. This is a local qualification
format. The committed successor state, its retention, checkpoints and
recovery are the [3.21 store](protection-persistence.md). Once a row is
retired, a replayed record is refused by its own window, anchor or
missing reference instead of as `DUPLICATE`.

## Implementation boundary

The [C++ codec](../../src/protection/ProtectionEvidenceCodec.cpp) and
[gate](../../src/protection/ProtectionEvidenceGate.cpp) implement both
profiles for tests only. No node service, peer message, RPC method or
block producer reads them. The [vectors](protection-evidence-vectors.md)
and an [independent standard-library implementation](../../scripts/verify_protection_evidence_vectors.py)
check every rule above, and a [probe](../../fuzz/ProtectionProbe.cpp)
compares both decoders on mutated inputs. The opaque service proof,
operator independence beyond key identity, real verifiers, header
commitments and settlement remain in 4.8, 5.11, 6.4, 6.9 and 6.11.
