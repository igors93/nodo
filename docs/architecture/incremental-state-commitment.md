# Incremental development state commitment

The development runtime uses a compact binary sparse Merkle tree for account
and validator stake roots. Its 256-bit keys are `crypto::Hash256` values, read
most significant bit first. Account and validator addresses are hashed to keys.
An embedded NUL is invalid because it could alias another text address.

The tree is a persistent binary Patricia tree. A live key has one leaf, and
each divergence has one branch. Skipped levels are reconstructed with the same
default hashes as the former full-depth tree. A tree with `n > 0` leaves has
exactly `2n - 1` reachable nodes. Nodes are immutable and shared between
copies. `update` and `erase` create only nodes along the affected path and
publish the new root after all hashing succeeds. The compact tree preserves
the 256-step sparse proof structure.
Hash domains and encoded leaves follow the current [runtime binary profile](../spec/adr-0016-runtime-binary-profile.md).
Do not reuse pre-migration roots or proof bytes. The all-zero
and canonical empty-leaf hashes cannot be stored as real leaf values.

`AccountStateView` stages the tree update before changing its account map.
`ValidatorRegistry` does the same for registration, stake change, restoration
and key rotation. A rotation removes the old key and inserts the new key in a
staged tree. Status-only changes do not alter the validator stake leaf, whose
payload commits only the address and consensus weight. A calculated root is
read from the current view or registry in constant time. Account and validator
proofs traverse the retained tree. Sparse proof verification checks the exact
binary key, claimed leaf value, 256 path directions and root.

These trees live in memory. A cached root still leaves substantial work for
a full protocol commitment. `ProtocolDomainCodec::encodeState` serializes
domain values including the burn history, and `StateRootCalculator` combines
them with the account root. An account proof against that root alone lacks
the domain path to the certified header. See [roadmap items 3.19 and 5.10](../roadmap.md).

This is the development sparse commitment. The normative V1 state commitment
uses its own ordered, binary state-leaf Merkle rules in `V1MerkleTree`.
