#ifndef NODO_UTILS_PERSISTENT_VECTOR_HPP
#define NODO_UTILS_PERSISTENT_VECTOR_HPP

#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <iterator>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::utils {

// Append-only sequence over PersistentMap. A copy is one pointer, an append
// and an indexed read are logarithmic, and stored values never change.
template <class Value> class PersistentVector {
  using Map = PersistentMap<std::size_t, Value>;

public:
  using value_type = Value;

  class const_iterator {
  public:
    using iterator_category = std::bidirectional_iterator_tag;
    using value_type = Value;
    using difference_type = std::ptrdiff_t;
    using pointer = const Value *;
    using reference = const Value &;

    const_iterator() = default;
    explicit const_iterator(typename Map::const_iterator it) : m_it(it) {}
    reference operator*() const { return m_it->second; }
    pointer operator->() const { return &m_it->second; }
    const_iterator &operator++() {
      ++m_it;
      return *this;
    }
    const_iterator operator++(int) { return const_iterator(m_it++); }
    const_iterator &operator--() {
      --m_it;
      return *this;
    }
    const_iterator operator--(int) { return const_iterator(m_it--); }
    friend bool operator==(const const_iterator &, const const_iterator &) = default;

  private:
    typename Map::const_iterator m_it;
  };
  using iterator = const_iterator;
  using const_reverse_iterator = std::reverse_iterator<const_iterator>;

  PersistentVector() = default;
  explicit PersistentVector(std::vector<Value> values) {
    for (auto &value : values) {
      push_back(std::move(value));
    }
  }

  std::size_t size() const { return m_values.size(); }
  bool empty() const { return m_values.empty(); }
  const Value &at(std::size_t index) const { return m_values.at(index); }
  const Value &operator[](std::size_t index) const { return m_values.at(index); }
  const Value &front() const { return at(0); }
  const Value &back() const { return at(size() - 1); }
  const_iterator begin() const { return const_iterator(m_values.begin()); }
  const_iterator end() const { return const_iterator(m_values.end()); }
  const_reverse_iterator rbegin() const { return const_reverse_iterator(end()); }
  const_reverse_iterator rend() const { return const_reverse_iterator(begin()); }

  void push_back(Value value) { m_values.insert_or_assign(size(), std::move(value)); }
  void clear() { m_values.clear(); }
  bool sharesWith(const PersistentVector &other) const {
    return m_values.sharesWith(other.m_values);
  }
  // Visit entries that differ between immutable versions. A vector
  // append shares the entire prefix, so no event history is scanned.
  template <class Visit>
  static void difference(const PersistentVector &before, const PersistentVector &after,
                         Visit visit) {
    Map::difference(before.m_values, after.m_values, std::move(visit));
  }
  std::vector<Value> toVector() const { return {begin(), end()}; }

private:
  Map m_values;
};

} // namespace nodo::utils

#endif
