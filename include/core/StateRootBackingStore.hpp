#ifndef NODO_CORE_STATE_ROOT_BACKING_STORE_HPP
#define NODO_CORE_STATE_ROOT_BACKING_STORE_HPP

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>

namespace nodo::core {

/*
 * Abstract durable backing store for historical height -> stateRoot entries.
 */
class StateRootBackingStore {
public:
  virtual ~StateRootBackingStore() = default;

  virtual std::optional<crypto::Hash256>
  loadStateRoot(std::uint64_t height) const = 0;
  virtual void putStateRoot(std::uint64_t height,
                            const crypto::Hash256 &stateRoot) = 0;
  virtual void truncateStateRootsAfterHeight(std::uint64_t height) = 0;
  virtual void clearStateRoots() = 0;
  virtual std::uint64_t storedStateRootCount() const = 0;
  virtual std::optional<std::uint64_t> lowestStoredStateRootHeight() const {
    return std::nullopt;
  }
  virtual std::optional<std::uint64_t> highestStoredStateRootHeight() const {
    return std::nullopt;
  }
};

} // namespace nodo::core

#endif
