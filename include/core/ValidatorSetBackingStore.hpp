#ifndef NODO_CORE_VALIDATOR_SET_BACKING_STORE_HPP
#define NODO_CORE_VALIDATOR_SET_BACKING_STORE_HPP

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>

namespace nodo::core {

class ValidatorRegistry;

/*
 * Abstract durable backing store for historical validator-set transitions.
 *
 * Implementations persist each distinct ValidatorRegistry indexed by its
 * activation height so ValidatorSetHistory only keeps a bounded LRU cache in
 * RAM even across thousands of epoch transitions.
 */
class ValidatorSetBackingStore {
public:
  virtual ~ValidatorSetBackingStore() = default;

  virtual std::optional<ValidatorRegistry>
  loadValidatorSetChange(std::uint64_t changeHeight) const = 0;
  virtual std::optional<std::uint64_t>
  findFloorValidatorSetChangeHeight(std::uint64_t height) const = 0;
  virtual std::optional<std::uint64_t>
  findNextValidatorSetChangeHeight(std::uint64_t afterHeight) const = 0;
  virtual void putValidatorSetChange(std::uint64_t changeHeight,
                                     const ValidatorRegistry &registry) = 0;
  virtual void truncateValidatorSetChangesAfterHeight(std::uint64_t height) = 0;
  virtual void clearValidatorSetChanges() = 0;
  virtual std::uint64_t storedValidatorSetChangeCount() const = 0;
  // Count the changes visible to a historical version. Indexed stores can
  // answer with an upper bound search, without reading the registries.
  virtual std::uint64_t
  storedValidatorSetChangeCountThrough(std::uint64_t height) const {
    auto count = storedValidatorSetChangeCount();
    auto cursor = height;
    while (const auto next = findNextValidatorSetChangeHeight(cursor)) {
      if (*next <= cursor || count == 0) {
        throw std::runtime_error("Invalid validator change index.");
      }
      --count;
      cursor = *next;
    }
    return count;
  }
  // Optional summary for the entire table, excluding the first activation.
  virtual std::optional<std::uint64_t> storedValidatorSetChangeOffsetGcd() const {
    return std::nullopt;
  }
};

} // namespace nodo::core

#endif
