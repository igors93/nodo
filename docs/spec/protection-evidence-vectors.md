# Protection evidence vectors

Use the [codec and admission rules](protection-evidence.md). The
[vector file](protection-evidence-vectors.json) holds synthetic records,
public inputs and nine scenarios with 1,156 admission decisions stated
by hand. Three implementations must agree on every byte and decision:

- The [writer](../../scripts/generate_protection_evidence_vectors.py)
  encodes and signs the records with its own encoder and states each
  expected decision. It contains no admission gate. Regenerating with
  `--check` must reproduce the committed file byte for byte. It needs
  the Ed25519 package from the [vectors lock](../../tools/python/vectors.lock).
- The [independent checker](../../scripts/verify_protection_evidence_vectors.py)
  uses only the Python standard library. Its decoder, Ed25519 verifier
  and gate share no code with the writer or the node. It reads the
  committed expectations and never rewrites them.
- The [C++ tests](../../tests/protection/ProtectionEvidenceVectorTests.cpp)
  decode, re-encode and verify every record and replay every scenario
  through the node's codec and gate.

```sh
python -B scripts/verify_protection_evidence_vectors.py -v
python scripts/generate_protection_evidence_vectors.py --check
python -B scripts/verify_protection_evidence_vectors.py --probe build/cmake/nodo_protection_probe
```

With `--probe` the checker also sends every published record and public
input, with 64 deterministic mutations of each record and 16 of each input,
to the [C++ probe](../../fuzz/ProtectionProbe.cpp). Both decoders must
return the same decoding and signature result for all 2,820 cases.

The keys, chains and payloads are public test material. They grant no
authority on any network. No vector authorizes a payment.

## Contents

| Group | Count | Content |
| --- | ---: | --- |
| `codec` | 190 | 31 valid records, one for each profile and kind, with their IDs, then 159 refusals: truncation and a trailing byte for each valid record, wrong prefixes, unknown kinds, kinds outside profile 1, caps, identifiers, optional flags, intrinsic need, input, disposition, credit, pause batch, recovery and package rules |
| `inputs` | 38 | Six valid public inputs and 32 refusals covering ranges, aggregation gaps, overlaps, order, repeated work IDs, discontinuous roots, encodings, padding, fragment indices, sampling and custody pieces |
| `selection` | 5 | Positions derived from a seed for populations from 1 to 4,000,000,000 |
| `budgets` | 8 | Slot ceilings at year starts, ends and the year 11 rate |
| `scenarios` | 9 | Context, ordered steps with inclusion heights and expected decisions, and the final transcript |

Each scenario context names the chain, genesis hash, genesis time,
rules with their profile, activation height and service policies, and
validators. Finalized headers are synthetic. Height `h` has time
`origin + 5h`, shifted by any listed jump, and block ID
`H("PROT/TEST-BLOCK", genesis_hash || u64(h))`. Steps never decrease in
height. The transcript of the [specification](protection-evidence.md#transcript-and-persistence)
must match after the last step.

## Scenarios

| Scenario | Steps | Accepted | Decisions exercised |
| --- | ---: | ---: | --- |
| `cpu-hour` | 665 | 640 | The [1.18 CPU hour](protection-services.md#cpu-only-replay) at actual scale: sixty AUDIT jobs for heights 1–60 admitted at height 62 qualify slots 6–65. A second worker shares slots 56–65 and stops at slot 76. Combined credits for slots 6–55, base credits at the hour's readiness and supplements after the second cycle fails. Wrong `W`, budget, target, root or `S`, premature summaries and credits, a failed cycle, consumed identities, a consumed need and lane conflicts |
| `admission` | 41 | 8 | Network, rules and profile binding, both enrollment signatures, stale, forked and expired anchors, the 30-day lifetime, replayed sequences, a work key shared by two beneficiaries, waiting and live conflicts, request expiry, start alignment, renewal windows and cycles, stops by the wrong key, duplicates |
| `renewal-gap` | 14 | 7 | A renewal admitted after its boundary, a stop after the session ended, a fresh start, a service not offered, a disabled service, an unknown session, an unenrolled key and a reservation at the slot start |
| `capacity` | 195 | 190 | Sixteen admission records per height, 64 waiting requests, eight new sessions per height, 24 disputes per height and four per assignment |
| `slot-evidence` | 110 | 55 | Opening, seal, delivery, coverage, dispute and closure windows with their equality cases, forked openings, bindings of slot, session, cycle and key, a wrong task whose output digest matches, self-checks and sibling devices, conflicts, derived SAMPLE and CUSTODY selections, every disposition, attempts, lanes, per-worker limits, cancellation and a stop |
| `profiles` | 42 | 29 | Profile 2 activating at height 400, a profile 1 job completing afterwards, a pinned slot keeping its rule, cross-profile evidence, renewals under the new rule, three REPAIR attempts, an open round, the review cooldown, a skipped round and a consumed need |
| `pause` | 55 | 37 | Approval batches accumulating to a quorum, one operator staying pending, counted validators, competing decisions, signatures, parent, sequence, window, verifier registration and the per-height limit. A primary path paused with and without a pinned fallback, SUSPENDED and accepted outcomes, a closed result standing, an EXECUTION job refused for a transition already consumed by AUDIT and a profile 2 summary, credit and stop |
| `pause-threshold` | 6 | 3 | Exactly two thirds staying pending, a lapsed decision freeing its binding and a later approval in two batches |
| `archive` | 28 | 9 | Manifests with dependencies, binding events and their order, recovery challenges and duplicates, package recovery, handover bindings, a failed or later recovery and a stale holder |

Codes per scenario step: 978 ACCEPTED, 30 INCONSISTENT, 29
BINDING_MISMATCH, 20 STALE, 19 CONFLICT, 12 OUTSIDE_WINDOW, 11
UNKNOWN_REFERENCE, 10 DUPLICATE, 10 PREMATURE, 9 LIMIT, 6 BAD_SIGNATURE,
4 CONSUMED, 4 INACTIVE, 4 MALFORMED, 3 PAUSED, 2 REPLAYED, 2
WRONG_NETWORK, 2 WRONG_PROFILE and 1 UNKNOWN_RULES.

The CPU hour reproduces the 1.18 example. Each A-only slot releases
`floor(B*5/100) = 3424657` raw units for both year-one ceilings, which
the gate checks through the summary and the combined credit of
342,465,700 subdivisions. A shared slot with `W = 10` and `S = 5`
yields a base of half the released pool and a supplement for the rest.

## Persistence and fuzzing

The [persistence tests](../../tests/protection/ProtectionEvidencePersistenceTests.cpp)
restart every scenario from a durable snapshot after each record, or
every 25th record for the CPU hour, and compare all decisions, the
transcript and the final snapshot with an uninterrupted run. They replay
accepted records after a restart, reject damaged, truncated, foreign,
reordered and shortened snapshots, interrupt the atomic write at each
step and check that accepted mutations of every record re-encode to
their own bytes.

The `protection_evidence` [fuzz target](../../fuzz/ProtectionEvidenceFuzzer.cpp)
covers the record and public-input codecs, snapshot restoration and
admission after a started session. Its seeds are every record and input
above plus fixture snapshots and records. The
[coverage contract](../../scripts/check_fuzz_coverage.py) requires each
record to keep its decision in the corpus.
