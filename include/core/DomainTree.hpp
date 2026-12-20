#pragma once

#include "crypto/Hash256.hpp"
#include "serialization/CodecLimits.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core {

// The development profile uses a compressed binary radix tree over hashed
// row keys. Copies, readers and proofs can retain an immutable previous root.
// Each change replaces only the branches along one 256-bit path.
class DomainTree {
public:
  static constexpr std::size_t kMaxKeyBytes = 65535;
  static constexpr std::size_t kMaxValueBytes = serialization::kMaxObjectBytes;
  // One tag and two u32 lengths. The framing cannot reduce the value limit.
  static constexpr std::size_t kMaxPageBytes = 9 + kMaxKeyBytes + kMaxValueBytes;
  static constexpr std::uint16_t kDepth = 256;

  void set(std::string key, std::string value);
  void erase(const std::string &key);
  const std::string *get(std::string_view key) const;
  void forEach(const std::function<void(const std::string &, const std::string &)> &visit) const;
  std::size_t size() const;
  std::uint64_t payloadBytes() const;
  crypto::Hash256 root() const;
  std::string summary(std::string_view domain) const;
  std::size_t lastHashCount() const { return m_hashes; }

  struct Subtree {
    crypto::Hash256 hash;
    crypto::Hash256 first; // Smallest route in this subtree.
    std::uint64_t count = 0;
    std::uint64_t bytes = 0;
    std::uint16_t split = kDepth;
    friend bool operator==(const Subtree &, const Subtree &) = default;
  };
  struct Step {
    std::uint16_t split;
    Subtree sibling;
  };
  struct Terminal {
    crypto::Hash256 route;
    crypto::Hash256 valueHash;
    std::uint64_t bytes;
  };
  struct Proof {
    // The terminal route and hash also prove absence without disclosing
    // another account's row. Only an empty tree has no terminal.
    std::optional<Terminal> terminal;
    std::vector<Step> steps; // From the root towards the leaf.
  };
  Proof prove(std::string_view key) const;
  static bool verify(std::string_view key, std::optional<std::string_view> value,
                     const crypto::Hash256 &expectedRoot, const Proof &proof);
  static bool verifySummary(std::string_view domain, std::string_view key,
                            std::optional<std::string_view> value,
                            std::string_view expectedSummary, const Proof &proof);

  // Physical references are local to a single immutable append generation.
  // The store must replace its token when a tail is truncated or discarded.
  // Offsets and page hashes never enter the consensus root.
  struct Page {
    std::uint64_t offset = 0;
    std::uint32_t size = 0;
    crypto::Hash256 digest;
    friend bool operator==(const Page &, const Page &) = default;
  };
  using Appender = std::function<Page(std::string_view)>;
  using Loader = std::function<std::string(const Page &)>;
  Page persist(const std::shared_ptr<const void> &store, const Appender &append) const;
  static DomainTree restore(const std::shared_ptr<const void> &store, const Page &page,
                            const Loader &load);

private:
  struct Node;
  std::shared_ptr<const Node> m_root;
  std::size_t m_hashes = 0;
};

} // namespace nodo::core
