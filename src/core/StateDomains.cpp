#include "core/StateDomains.hpp"

#include "core/MerkleTree.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::core {

crypto::Hash256 StateDomains::leafHash(const std::string &name,
                                       const std::string &bytes,
                                       std::size_t leafIndex) {
  if (bytes.size() > std::numeric_limits<std::uint32_t>::max()) {
    throw std::length_error("State domain is too large.");
  }
  // name || value, both with a length prefix.
  serialization::CanonicalWriter prefix;
  prefix.writeString(name);
  prefix.writeUInt32(static_cast<std::uint32_t>(bytes.size()));
  return MerkleTree::hashLeaf(MerkleKind::STATE_DOMAIN, leafIndex,
                              prefix.byteString(), bytes);
}

StateDomains::StateDomains(const std::map<std::string, std::string> &values) {
  for (const auto &[name, bytes] : values) {
    set(name, bytes);
  }
}

void StateDomains::set(const std::string &name, std::string bytes) {
  const auto next = m_domains.lower_bound(name);
  // Leaf zero is the account root. Inserting a name shifts the entire suffix.
  const auto index = next == m_domains.end() ? size() + 1 : next->second.leafIndex;
  const auto hash = leafHash(name, bytes, index);
  Domain entry{std::make_shared<const std::string>(std::move(bytes)), index, hash};
  if (next == m_domains.end() || next->first == name) {
    m_domains.insert_or_assign(next, name, std::move(entry));
    return;
  }

  // Publish the reindexed version only once all hashes have been computed.
  auto updated = m_domains;
  auto it = updated.emplace(name, std::move(entry)).first;
  while (++it != updated.end()) {
    auto &domain = it->second;
    if (!domain.bytes) {
      throw std::logic_error("Missing state domain bytes.");
    }
    domain.leafHash = leafHash(it->first, *domain.bytes, ++domain.leafIndex);
  }
  m_domains.swap(updated);
}

bool StateDomains::isComplete() const {
  for (const auto &[name, domain] : m_domains) {
    if (name.empty() || name == "accounts" || !domain.bytes ||
        domain.bytes->empty()) {
      return false;
    }
  }
  return true;
}

std::map<std::string, std::string> StateDomains::values() const {
  std::map<std::string, std::string> result;
  for (const auto &[name, domain] : m_domains) {
    if (!domain.bytes) {
      throw std::logic_error("Missing state domain bytes.");
    }
    result.emplace(name, *domain.bytes);
  }
  return result;
}

} // namespace nodo::core
