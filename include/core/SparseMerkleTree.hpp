#ifndef NODO_CORE_SPARSE_MERKLE_TREE_HPP
#define NODO_CORE_SPARSE_MERKLE_TREE_HPP

#include "core/MerkleTree.hpp"
#include "crypto/Hash256.hpp"

#include <array>
#include <cstddef>
#include <memory>
#include <optional>

namespace nodo::core {

// Persistent binary Patricia SMT. One leaf per 32-byte key and one branch per
// divergence; omitted levels are reconstructed with the protocol's default
// hashes. Copies share immutable nodes, while mutations replace only the
// affected path. The root and 256-step proof format match the former full trie.
// Nodes and roots are independent of storage; Phase 3 can persist their hashes
// without changing the authenticated update and proof API.
class SparseMerkleTree {
public:
    static constexpr int DEPTH = 256;

    SparseMerkleTree();
    SparseMerkleTree(const SparseMerkleTree&) = default;
    SparseMerkleTree& operator=(const SparseMerkleTree&) = default;
    SparseMerkleTree(SparseMerkleTree&&) noexcept = default;
    SparseMerkleTree& operator=(SparseMerkleTree&&) noexcept = default;

    void update(const crypto::Hash256& key, const crypto::Hash256& valueHash);
    bool erase(const crypto::Hash256& key);
    std::optional<crypto::Hash256> get(const crypto::Hash256& key) const;
    crypto::Hash256 root() const { return m_rootHash; }
    MerkleProof generateProof(const crypto::Hash256& key) const;

    // Checks the path against a specific binary key and its claimed value.
    // An absent value is proved with the canonical empty-leaf hash.
    static bool verifyProof(const crypto::Hash256& key,
                            std::optional<crypto::Hash256> valueHash,
                            const crypto::Hash256& expectedRoot,
                            const MerkleProof& proof);

    // H("SMT-NODE", left[32] || right[32]). An absent leaf is H("SMT-EMPTY", "").
    static crypto::Hash256 hashNode(const crypto::Hash256& left,
                                    const crypto::Hash256& right);
    const crypto::Hash256& defaultHash(int level) const;
    std::size_t size() const { return m_size; }
    std::size_t nodeCount() const;
    std::size_t lastMutationHashCount() const { return m_lastHashCount; }

private:
    struct Node;
    using NodePtr = std::shared_ptr<const Node>;
    NodePtr m_root;
    crypto::Hash256 m_rootHash;
    std::size_t m_size = 0;
    std::size_t m_lastHashCount = 0;

    static const std::array<crypto::Hash256, DEPTH + 1>& defaults();
    static bool keyBit(const crypto::Hash256& key, int position);
    static int firstDifferentBit(const crypto::Hash256& a,
                                 const crypto::Hash256& b, int begin, int end);
    static crypto::Hash256 hashAtDepth(const NodePtr& node, int depth,
                                      std::size_t* hashCount = nullptr);
    static NodePtr leafNode(const crypto::Hash256& key,
                            const crypto::Hash256& value);
    static NodePtr branchNode(int splitBit, NodePtr left, NodePtr right,
                              std::size_t* hashCount,
                              std::optional<crypto::Hash256> cachedLeft = {},
                              std::optional<crypto::Hash256> cachedRight = {});
    static NodePtr put(NodePtr node, const crypto::Hash256& key,
                        const crypto::Hash256& value, int depth,
                        std::size_t* hashCount, bool* inserted);
    static NodePtr remove(NodePtr node, const crypto::Hash256& key,
                           int depth, std::size_t* hashCount, bool* erased);
    static std::size_t countNodes(const NodePtr& node);
};

} // namespace nodo::core

#endif
