#ifndef NODO_UTILS_ATOMIC_SHARED_PTR_HPP
#define NODO_UTILS_ATOMIC_SHARED_PTR_HPP

#include <atomic>
#include <memory>
#include <mutex>
#include <utility>

namespace nodo::utils {

#if defined(__cpp_lib_atomic_shared_ptr)
template <typename T>
using AtomicSharedPtr = std::atomic<std::shared_ptr<T>>;
#else
// Older Apple libc++ lacks the shared_ptr specialization. Serialize only
// pointer publication. Retire the previous object after releasing the lock.
template <typename T> class AtomicSharedPtr {
public:
  std::shared_ptr<T> load(std::memory_order = std::memory_order_seq_cst) const {
    std::lock_guard lock(m_mutex);
    return m_value;
  }

  void store(std::shared_ptr<T> value,
             std::memory_order = std::memory_order_seq_cst) {
    std::lock_guard lock(m_mutex);
    m_value.swap(value);
  }

  bool compare_exchange_strong(std::shared_ptr<T> &expected, std::shared_ptr<T> desired) {
    std::shared_ptr<T> current;
    {
      std::lock_guard lock(m_mutex);
      if (m_value == expected && !m_value.owner_before(expected) && !expected.owner_before(m_value)) {
        m_value.swap(desired);
        return true;
      }
      current = m_value;
    }
    expected = std::move(current);
    return false;
  }

private:
  mutable std::mutex m_mutex;
  std::shared_ptr<T> m_value;
};
#endif

} // namespace nodo::utils
#endif
