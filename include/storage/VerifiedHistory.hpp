#ifndef NODO_STORAGE_VERIFIED_HISTORY_HPP
#define NODO_STORAGE_VERIFIED_HISTORY_HPP

#include <cstdint>
#include <memory>
#include <vector>

namespace nodo::storage {

// Process-local scratch storage for records derived from verified replay.
// The canonical artifacts remain the only durable source for restart.
class VerifiedHistory {
public:
  VerifiedHistory();
  ~VerifiedHistory();
  VerifiedHistory(VerifiedHistory &&) noexcept;
  VerifiedHistory &operator=(VerifiedHistory &&) noexcept;
  VerifiedHistory(const VerifiedHistory &) = delete;
  VerifiedHistory &operator=(const VerifiedHistory &) = delete;

  std::uint64_t size() const;
  void append(const std::vector<unsigned char> &bytes);
  std::vector<unsigned char> at(std::uint64_t index) const;
  // Adjust only the visible prefix. The next append reuses the discarded tail.
  void truncate(std::uint64_t count);

private:
  struct Impl;
  std::unique_ptr<Impl> m_impl;
};

} // namespace nodo::storage

#endif
