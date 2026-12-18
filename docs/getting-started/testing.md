# Testing

Nodo has a broad C++ test suite and Python diagnostic scenarios. By default,
the C++ tests share one runner binary per module while retaining individual
CTest names. Set `-DNODO_TESTS_GROUPED=OFF` for a dedicated binary per test
when isolating sanitizer or coverage runs.

## Run all C++ tests

Unix-like systems:

```bash
./scripts/cmake_test_all.sh
```

Windows:

```powershell
.\scripts\cmake_test_all.bat
```

## Direct CTest

```bash
ctest --test-dir build/cmake --output-on-failure
```

## Filtered test runs

```bash
ctest --test-dir build/cmake -R consensus --output-on-failure
ctest --test-dir build/cmake -R storage --output-on-failure
ctest --test-dir build/cmake -R governance --output-on-failure
```

## Diagnostic scenarios

Python diagnostic tooling lives under `diagnostics/python`.

Typical use:

```bash
python diagnostics/python/run_scenarios.py
```

## Fuzzing

Every decoder that reads untrusted input has a libFuzzer target in `fuzz/`:

| Target | Decoders |
| --- | --- |
| `transaction` | v1 and development transactions, signature bundles, mempool gossip, transaction payloads |
| `block` | v1 headers, bodies, receipts, proposals and finalized artifacts; development blocks, ledger records and their economic payloads, signed proposals, block lists and finalized artifact files |
| `vote` | v1 votes and evidence; development votes, double-vote and equivocation evidence, slashing gossip |
| `quorum_certificate` | v1 and BLS aggregate certificates, finalized block records |
| `network_message` | v1 envelopes, frames, payloads, peer records, handshake transcripts and system records; development envelopes, TCP frames, sync messages, peer exchange, UDP discovery, peer handshake |
| `encrypted_frame` | encrypted peer frames, including tampered and replayed frames |
| `genesis` | genesis documents, v1 genesis, the key-value file format |
| `snapshot` | fast-sync and full state snapshots, v1 snapshots and state leaves, protocol domains, checkpoints, manifests |
| `history` | archive segments, challenges, proofs, providers, history sync messages |
| `json_rpc` | JSON-RPC requests and dispatch, HTTP requests, WebSocket frames |

The targets check more than memory safety. Malformed input must be refused
with an exception and never with an allocation sized by the attacker, accepted
input must re-encode to the same bytes, and accepted v1 objects must satisfy
the protocol rules restated in `fuzz/V1Checks.hpp`.

CTest runs the seeds and every input in `fuzz/regressions` on all platforms,
without libFuzzer:

```bash
ctest --test-dir build/cmake -R '^fuzz_' --output-on-failure
```

To fuzz, build with Clang and sanitizers, then run all targets. The arguments
are the build directory, the seconds per target and the number of parallel
targets:

```bash
FLAGS="-O1 -g -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all"
cmake -S . -B build/cmake-fuzz -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DNODO_BUILD_FUZZERS=ON -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS"
cmake --build build/cmake-fuzz --target nodo_fuzzers --parallel
bash scripts/run_fuzzers.sh build/cmake-fuzz 60 4
```

One input may use at most 10 seconds, 2 GiB of memory and 256 MiB per
allocation. Failing inputs are written to `build/cmake-fuzz/fuzz-artifacts`.
After fixing a finding, copy its input to `fuzz/regressions/<target>/` with a
descriptive name. The first byte selects the decoder in the target's `switch`.

## V1 conformance vectors

[V1 vectors](../spec/vectors-v1.md) are checked by the C++ tests and by a
separate standard-library Python implementation:

```bash
python scripts/verify_v1_vectors.py
python scripts/verify_v1_vectors.py --probe build/cmake/nodo_v1_probe
```

The second form also compares accept and reject decisions of both
implementations on thousands of deterministic mutations.

## Testing rules

Tests should prove protocol safety, not only implementation convenience. Important test categories include:

- deterministic serialization;
- state-transition rejection paths;
- block finalization and quorum certificates;
- storage/reload failure cases;
- governance lifecycle audit;
- treasury policy and execution evidence;
- validator penalties and slashing evidence;
- networking and sync hardening;
- key safety gates;
- readiness diagnostics.
