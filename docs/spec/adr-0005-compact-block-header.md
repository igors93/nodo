# ADR 0005: Compact, body-independent block header

**Status.** Accepted v1 design decision. The development network split
header and body at `nodo/0.6`. Its current binary header differs from
the v1 contract. Authenticated header-only sync remains a Phase 5 gate.

## Decision

A block ID MUST identify a bounded-size, canonical header, independently of
the size of its body. The v1 header is the ordered binary schema in
[protocol v1, section 5](protocol-v1.md#5-blocks-consensus-and-finality).
It commits to chain ID and genesis hash, height, active and next rule version
and rule-set hash under [ADR 0010](adr-0010-protocol-upgrades.md), consensus
round and parent ID, BFT time and proposer, the active and next validator-set
roots, the parameter root and derived base fee per unit, the parent PRECOMMIT
QC hash, the complete body root and length, transaction, receipt and evidence
roots, the resulting state
root, and resource units. The block ID is `H("BLOCK", canonical_header_bytes)`,
where those bytes include the complete eight-byte v1 top-level header prefix.
No body record, signature or QC bytes are embedded in the header.
The derived fee is recomputed from the parent's authenticated resource usage
and historical limit under [ADR 0009](adr-0009-resource-fees.md).

`body_root = H("BODY", canonical_body_bytes)` binds every byte of the complete
top-level body, including its eight-byte v1 prefix and ordered
system-transition records. Indexed Merkle leaves bind every
transaction, receipt and evidence item to its position. Evidence is sorted
and unique before commitment; transaction order is execution order. The
validator-set and parameter roots use the canonical binary snapshots selected
for that height, not mutable current-node objects. A boundary block commits
the next set before validators vote on the block. The next header MUST use the
set committed for its height. At an upgrade boundary the old-rule finality
QC authenticates the next version and rule-set hash before the new codec
takes effect. These rules prevent a valid QC from being
reinterpreted under another set, chain or parameter schedule.
The resulting state root also commits the next-height proposer-priority
vector under [ADR 0012](adr-0012-proposer-selection.md). The header's
proposer ID is checked against the prior finalized state's vector and its
round, rather than trusted as a free choice.

At height 0, parent ID and parent QC hash are all zero and genesis validation
uses the genesis-specific body and state rules. Height 1 has the genesis ID
as parent, zero parent QC hash and the genesis validator-set trust anchor.
The genesis ID is `genesis_hash`.
At every later height, `parent_id` equals the previously finalized block ID
and `parent_qc_hash` equals the domain hash of its verified canonical
PRECOMMIT QC. The proposal carries that exact QC beside the header, and
verifiers MUST authenticate it against the parent height's set before PREVOTE
([ADR 0008](adr-0008-canonical-binary.md#the-exact-parent-certificate)).
The child's own QC is likewise separate and certifies its header ID.

`round` and `proposer` record the creation of the block and belong to its ID.
A later round [proposes the same header again](adr-0008-canonical-binary.md#one-value-across-rounds)
under a separate signature, so the ID is stable for the whole height.

Verification is fail-closed. Decoders enforce exact version, field order,
lengths, size limits, unique elements and full input consumption before
allocation or hashing. A full node recomputes body length/root, list roots,
receipts, evidence validity, active/next set roots, parameters, resource use
and post-state root before voting or committing. A light client starts from
an authenticated recent checkpoint, verifies the header and QC sequence
against committed historical sets, and accepts inclusion proofs only against
the corresponding committed root. A header hash alone does not establish
finality or data availability.

## Development migration and boundaries

The historical `nodo/0.6` split removed records from the header. The
current [BlockHeader](../../src/core/BlockHeader.cpp) uses [runtime binary
profile](adr-0016-runtime-binary-profile.md) kind 3. It encodes height,
parent hash, timestamp, record count, ordered record Merkle root, optional
state root and optional receipt root. The runtime block ID is
`H("BLOCK", header.encode())`. Full block decoding checks the reconstructed
header. Indexed record leaves bind order.

The development header lacks the v1 chain, proposer, validator-set,
parameter, parent-QC and separate evidence commitments. The signed
proposal adds context outside that block header. Runtime finality uses
BLS certificates. The separate v1 codec alone cannot enforce the new
fields in live validation. Phases 4 and 5 still require integration,
authenticated transitions and bounded checkpoint-based proofs.
Treat `light_getHeaders` as a [diagnostic endpoint](../development/json-rpc-public-api.md).
