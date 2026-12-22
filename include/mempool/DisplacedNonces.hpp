#pragma once

#include "core/MonetaryOutput.hpp"

#include <set>
#include <span>

namespace nodo::mempool {

// Feed one sender in ascending nonce order after removing exact finalized
// IDs. Only competing orders lose their change outputs. A dependent order
// leaves a nonce gap, so its entire remaining suffix must leave the queue.
class DisplacedNonces {
public:
  explicit DisplacedNonces(std::uint64_t spent) : m_spent(spent) {}

  bool drops(std::uint64_t nonce, const crypto::Hash256 &id,
             std::span<const crypto::Hash256> inputs) {
    if (nonce <= m_spent) {
      m_missing.insert(core::changeLotId(id));
      return true;
    }
    if (!m_gap) {
      for (const auto &input : inputs) {
        if (m_missing.contains(input)) {
          m_gap = true;
          break;
        }
      }
    }
    return m_gap;
  }

private:
  std::uint64_t m_spent;
  std::set<crypto::Hash256> m_missing;
  bool m_gap = false;
};

} // namespace nodo::mempool
