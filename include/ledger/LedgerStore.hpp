#ifndef NODO_LEDGER_LEDGER_STORE_HPP
#define NODO_LEDGER_LEDGER_STORE_HPP

#include <cstdint>
#include <stdexcept>

/*
 * Types shared by the isolated successor stores of roadmaps 3.21 and 3.22
 * (docs/spec/protection-persistence.md, docs/spec/funding-persistence.md).
 */
namespace nodo::ledger {

// An uncertain or damaged publication, or books that fail their checks.
// Like the 3.6 barrier, nothing more is applied or published until the
// store reopens from a complete version.
class StoreBlocked : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

struct StoreStats {
  std::uint64_t publications = 0;
  std::uint64_t lastAppendedBytes = 0;
  std::uint64_t maxAppendedBytes = 0;
  std::uint64_t lastDirtyRows = 0;
  std::uint64_t maxDirtyRows = 0;
  std::uint64_t maxDirtyHeight = 0;
  std::uint64_t generation = 0;
  std::uint64_t pageBytes = 0;
};

} // namespace nodo::ledger

#endif
