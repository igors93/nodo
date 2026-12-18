# Architecture Overview

The development node runs a file-backed blockchain. The [module map](module-map.md)
identifies the source responsible for each part. The [V1 design contract](../spec/protocol-v1.md)
describes a future incompatible network. The [programmable Layer 1 review](programmable-l1.md)
maps the boundaries below to V1 qualification and future V2 work.

## High-level flow

1. The CLI selects a network and resolves its genesis. [Network profiles](../operations/networks-and-data-directory.md)
   distinguish built-in local genesis configurations from the operator-created
   testnet-candidate document. The mainnet profile is blocked.
2. For `node run` the CLI loads a required Ed25519 peer identity and tries to
   load a local consensus key. A node without a signer can observe the chain.
   Proposing or voting additionally requires the applicable validator role
   in the set selected for the height. See [key management](../security/key-management.md).
3. `NodeDaemon::start` starts `NodeOrchestrator`. The orchestrator has paths
   for first initialization from genesis and for reload through
   `RuntimeStateLoader`. It restores pending evidence, starts network services
   and wires the consensus loop to the runtime and recovery store.
   RPC startup is nonfatal. Check the HTTP endpoint independently.
4. The CLI calls `NodeDaemon::tick` and sleeps between iterations.
   `NodeOrchestrator::tick` processes network input, persistent sync and
   `ConsensusEventLoop::tick` synchronously. The daemon also maintains peers,
   handles pending transactions and finalized-record gossip, and checks
   whether to propose. An outgoing proposal enters the local inbox too.
5. The [consensus loop](../protocol/consensus.md) collects votes.
   `BlockFinalizationPhase` assembles a PRECOMMIT certificate and calls
   `RuntimeBlockPipeline::commitCertifiedBlock`. The pipeline stages a
   runtime copy, applies the block and, when configured with a directory as
   in the daemon, persists it before publishing that copy.

The development CLI's local block-production path builds a PRECOMMIT with
one local signer and still requires the quorum threshold. It does not exercise
the distributed proposal and voting loop.

## Runtime boundaries

- RPC uses Asio workers. RPC handlers and the daemon share the runtime mutex.
  Blocking transport or long reads can delay consensus.
- The [state transition](../protocol/transactions-and-state.md) uses the
  account view and protocol domains. The current node retains the chain
  in memory and rebuilds state from genesis during reload.
- [Storage and reload](storage-and-reload.md) describes the manifest,
  finalized artifacts, recovery records and limits of file-level atomicity.
  A checkpoint or account snapshot alone cannot replace verified replay.
- The [security model](../security/security-model.md) and [roadmap](../roadmap.md)
  distinguish checks present in the runtime from outstanding safety,
  liveness, custody and scalability requirements.
