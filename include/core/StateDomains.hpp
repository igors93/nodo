#ifndef NODO_CORE_STATE_DOMAINS_HPP
#define NODO_CORE_STATE_DOMAINS_HPP

#include "crypto/Hash256.hpp"

#include <cstddef>
#include <initializer_list>
#include <map>
#include <memory>
#include <string>

namespace nodo::core {

// Canonical bytes of the deterministic state domains with the Merkle leaf
// hash of each one. Bytes and hashes are computed together when a domain is
// added and are immutable, so copies and unchanged domains are shared.
class StateDomains {
public:
  struct Domain {
    std::shared_ptr<const std::string> bytes;
    std::size_t leafIndex = 0;
    crypto::Hash256 leafHash;
  };

  StateDomains() = default;
  // Implicit: a plain map is the same commitment input without the sharing.
  StateDomains(const std::map<std::string, std::string> &values);
  StateDomains(
      std::initializer_list<std::map<std::string, std::string>::value_type> values)
      : StateDomains(std::map<std::string, std::string>(values)) {}
  // Copy a version to reuse its hashes. Only canonical bytes can be supplied
  // for a replacement, never a hash computed under another key or index.
  void set(const std::string &name, std::string bytes);

  bool empty() const { return m_domains.empty(); }
  std::size_t size() const { return m_domains.size(); }
  const std::map<std::string, Domain> &entries() const { return m_domains; }
  // Every name and value must be present to form a commitment.
  bool isComplete() const;
  std::map<std::string, std::string> values() const;

  static crypto::Hash256 leafHash(const std::string &name,
                                  const std::string &bytes, std::size_t leafIndex);

private:
  std::map<std::string, Domain> m_domains;
};

} // namespace nodo::core

#endif
