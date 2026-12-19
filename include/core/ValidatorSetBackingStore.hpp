#ifndef NODO_CORE_VALIDATOR_SET_BACKING_STORE_HPP
#define NODO_CORE_VALIDATOR_SET_BACKING_STORE_HPP

#include <cstdint>
#include <optional>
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
};

} // namespace nodo::core

#endif
