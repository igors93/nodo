# Decoder boundaries

The unit of coverage is the function that interprets untrusted bytes. A file
reader, a packet handler and a replay service can all delegate to that same
function. The table below traces those delegations. A reference such as
`block/4` identifies a target and its first selector byte. The
[replay runner](../../fuzz/ReplayMain.cpp) records the selectors and decoder
checks actually reached on each input. A parser accepting a message says
nothing by itself about authorization, execution or finality.

## Indirect paths and separate checks

| Input path | Where bytes are interpreted |
| --- | --- |
| V1 objects and payloads | [Top-level dispatch](../../src/serialization/V1CanonicalCodec.cpp) selects all 15 kinds. `block/0` accepts any kind. The typed routes include `transaction/0`, `genesis/1`, `vote/0–1`, `quorum_certificate/0`, `snapshot/2` and `network_message/0`. Header, body, set, parameters and QC payloads run inside their typed decoders. Transaction payloads and state values reach governance actions through `transaction/0` and `snapshot/3`. |
| V1 admission and replay | [Node target](../../fuzz/V1NodeFuzzer.cpp) runs the contextual paths. `v1_node/1` exercises proposal field decoding through production and voting. Routes 2–6 cover sync, framed import, a snapshot page checked against a finalized header, evidence and transactions. Routes 7–10 exercise captured traffic, authenticated admission, certified commit and disk reload. |
| Runtime consensus | [Proposal checks](../../fuzz/BlockFuzzer.cpp) compare `SignedBlockProposalMessage::decodeHeader` and full decoding on the same `block/4` input. `block/9` takes the bare signed header. `vote/4` decodes the pair used as evidence. `quorum_certificate/1` and `/3` require PRECOMMIT and PREVOTE respectively. |
| Runtime block import and reload | Announcements and parallel sync use `Block::decode` (`block/1`). `block/7` and `local/10` enter the [artifact reader](../../src/node/FinalizedBlockArtifactCodec.cpp), including `BlockParent::fromText`, the monetary delta and embedded treasury document. `local/11–14` also decode standalone treasury, governance lifecycle and report files. |
| Snapshots and history | `snapshot/0–1` reach `ProtocolDomainCodec::decodeState`. `ProtocolExecutionStateParser::parse` delegates to it. `snapshot/6` takes each domain separately. Routes 9 and 10 isolate the epoch continuation and archive frontier, including truncated inputs. `record/0–10` isolate individual records, registries and ledgers. `snapshot/4` decodes the epoch snapshot manifest read by the data directory. `local/25–26` exercise the fast snapshot digest wrapper and latest-height file separately. |
| P2P | `network_message/6` delegates to `NetworkEnvelope::decode`. `network_message/14` is the block batch and `record/13` the nested item. Persisted peer exchange uses the same `network_message/16` decoder as gossip. Reconnection receives serialized endpoints reconstructed from those entries. `record/11–12` isolate challenge and hello bytes from the manager checks at `network_message/18`. |
| RPC and CLI | `json_rpc/0–4` exercise request parsing, dispatch with deterministic callbacks, parameter extraction, HTTP framing and WebSocket frames. `local/29` calls the [submit handler's parser](../../src/node/NodeRpcServerHandlers.cpp), including the hex-encoded transaction. `local/15` parses at most 256 newline-separated arguments without executing commands. `local/28` reads a test stream without touching a terminal or the environment. |
| Successor protection evidence | The [protection target](../../fuzz/ProtectionEvidenceFuzzer.cpp) decodes every record kind of both profiles at `protection_evidence/0` and checks its own signatures. `/1` takes version 1 public inputs alone. `/2` restores a gate snapshot against a fixed context and replays its journal. `/3` admits one record after a fixture session and requires a refusal to leave the journal unchanged. No node path reads these records. |
| Successor genesis and funding evidence | The [funding target](../../fuzz/FundingEvidenceFuzzer.cpp) decodes every record kind at `funding_evidence/0`, including the nested manifest, terms and operator records of a genesis. `/1` verifies a genesis under pins taken from the input, so mutations reach the signature, binding, review and alias checks. `/2` admits one record to books opened at a verified genesis and requires that an accepted record is never accepted twice. No node path reads these records. |
| Off-chain payment documents | The [payment target](../../fuzz/PaymentDocumentFuzzer.cpp) opens a link or QR text at `payment_documents/0` and requires each accepted request to have exactly that one text. `/1` decodes requests, acknowledgements and evidence bundles with their nested V1 objects. `/2` verifies a bundle under pins taken from it, so mutations reach the certificate, Merkle and recipient-effect checks. No node path reads these documents. |
| Storage and keys | `genesis/2` covers the common key-value grammar. `local/19` runs `KeyStore::loadKey` in metadata mode, including `parseView` and envelope checks. `local/27` tests both envelope versions directly, using dummy ciphertext. `local/24` loads a one-file mempool, including the transaction, acceptance timestamp and signature check. `journal/0–2` parse commit, pruning and signer records without deleting files or signing. |

Historical validation uses `genesis/3` with a pinned schema 4 fixture,
`record/14` for staking, `record/15` for governance and `transaction/8` for
proposals. The current counterparts are `genesis/0`, `record/4`, `record/5`
and `transaction/6`. CI checks every reachable outcome from the independent
[governance vectors](../spec/governance-profile-vectors.json) through both
state and action readers, including malformed current states. The signer
metadata route covers both generations of [watermarks](../crypto/cryptography.md).

[Local file fixtures](../../fuzz/LocalFixtures.hpp) create a private temporary
directory. Input controls file contents only. File names, network configuration
and the height expected by the fast snapshot reader come from test fixtures.
The key corpus contains public metadata. It never carries private key material
or passwords. A plaintext-format mutation can reach the key store's hex reader.
The encrypted route checks syntax and parameter bounds without running a KDF.

The [runtime kind registry](../../include/serialization/ObjectCodec.hpp) also
includes encodings with no standalone input reader. Network parameters,
bootstrap validators and runtime genesis are built from the genesis document
(`genesis/0`). Coin-lot registry, proposal-signature and proposal-entry
commitments, artifact digests and peer message IDs are built from typed data.
`PROTOCOL_EVENT` has no reader. The signature, public-key, address, hash, enum
and count readers run inside their enclosing object codecs. Address and hash
text also have direct selectors `local/16–17`.

## Interpreting byte limits

[CMake](../../CMakeLists.txt) defines whole-input budgets for replay and
[libFuzzer](../../scripts/run_fuzzers.sh), including selector and framing
bytes. A budget can exceed a wire limit to exercise rejection. A smaller
budget samples a large file format. Adding a limit to the harness does not
change production acceptance.

* [V1 object bounds](../../src/serialization/V1EncodingPrimitives.cpp) include
  the eight-byte prefix. Signed headers occupy 721 bytes. Proposals, finalized
  artifacts and network envelopes each allow 4 MiB. A V1 stream adds a
  four-byte length per frame. A captured network frame can itself contain
  another four-byte length.
* The [runtime profile](../../include/core/ProtocolLimits.hpp) allows a 1 MiB
  serialized block, a 4 MiB network payload and a 5 MiB transport frame.
  `TransportFrameCodec` allows 128 extra outer bytes. Runtime proposal
  observation needs the eight-byte prefix and a 469-byte signed header.
  The [archived header regression](../../fuzz/regressions/block/proposal-historical-header-only)
  checks that a standalone 445-byte historical header remains readable while
  a live proposal ending at that boundary is rejected. Equivocation evidence
  occupies 954 bytes for current headers or 906 for historical headers.
* [History messages](../../include/node/history/HistorySyncMessages.hpp) allow
  4 MiB, with at most 256 KiB per chunk and 4 MiB minus 1,024 bytes per
  archival proof. The full-snapshot harness uses a 4 MiB decoding limit.
  The [history configuration](../../include/config/HistoryParameters.hpp)
  permits up to 4 GiB, and the nested [fast snapshot](../../include/node/FastSyncSnapshot.hpp)
  parser has a 256 MiB cap. Corpus replay establishes no maximum-file capacity
  result for these larger formats.
* [HTTP](../../include/node/HttpRequestParser.hpp) limits the complete request
  to 65,536 bytes and headers to 16,384 bytes. The
  [server](../../src/node/NodeRpcServer.cpp) bounds inbound WebSocket buffering
  at 8,192 bytes. Standalone parser targets can receive larger inputs.
  [Key envelopes](../../include/crypto/KeyEncryptionService.hpp) accept at
  most 16,384 bytes.

See the [test instructions](../getting-started/testing.md#fuzzing) for replay
and sanitizer runs. These checks exercise specific seeds and mutations on a
given revision. Continuous fuzzing remains in [roadmap item 9.5](../roadmap.md).
