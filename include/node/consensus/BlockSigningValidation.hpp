#ifndef NODO_NODE_CONSENSUS_BLOCK_SIGNING_VALIDATION_HPP
#define NODO_NODE_CONSENSUS_BLOCK_SIGNING_VALIDATION_HPP

namespace nodo::core { class Block; }
namespace nodo::node { class NodeRuntime; }

namespace nodo::consensus {

// Validate an independently supplied target before relaying, reserving a
// durable signing slot or invoking either a local or an external signer.
void requireSignableBlock(const node::NodeRuntime &runtime, const core::Block &block);

} // namespace nodo::consensus

#endif
