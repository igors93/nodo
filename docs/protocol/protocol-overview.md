# Protocol Overview

## Which version runs

| Identifier | Source and purpose |
| --- | --- |
| Software release | [VERSION](../../VERSION) supplies the CMake project version. |
| Network protocol | [config::kProtocolVersion](../../include/config/ProtocolVersion.hpp) identifies the development wire protocol. |
| Runtime binary objects | [ObjectCodec](../../include/serialization/ObjectCodec.hpp) uses the `NODO` prefix, profile version 0 and a kind tag. [ADR 0016](../spec/adr-0016-runtime-binary-profile.md) includes the signed proposal header and PREVOTE certificate extensions. |
| Stored data | [StorageSchemaVersion](../../src/storage/StorageSchemaVersion.cpp) defines directory compatibility. Individual artifacts and [key files](../security/key-management.md) also have format identifiers. |
| Target protocol | [Protocol V1](../spec/protocol-v1.md) and [ADR 0008](../spec/adr-0008-canonical-binary.md) use binary version 1. The V1 codec, reference models and vectors are separate from the running node. |

A software release number does not establish wire or disk compatibility.
An object version alone cannot identify a compatible network. Use the
configured protocol, chain and genesis together. The development runtime
uses BLS validator signatures. V1 specifies Ed25519 consensus signatures.

## Protocol objectives

The node processes [network messages](networking-and-sync.md), admits
[transactions](transactions-and-state.md), executes block candidates and
uses [weighted consensus](consensus.md) to finalize them. Replay and
verification also run during reload and import. Some acceptance checks
differ across these paths. The [roadmap](../roadmap.md) records these gaps.

## Finalized artifact model

The [block and finalization path](blocks-and-finalization.md) produces a
local artifact with the block, post-state root, finality evidence and
derived audit sections. Transactions are ledger records inside the block.
The block header commits to a receipt root. A receiver recomputes effects
during execution. A network finalization announcement alone cannot restore
the block body or the full runtime.

See [storage and reload](../architecture/storage-and-reload.md) before
opening a directory from another build.
