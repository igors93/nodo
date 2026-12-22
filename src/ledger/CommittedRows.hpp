#pragma once

// Committed rows shared by the isolated successor ledgers (roadmaps 3.21
// and 3.22, docs/spec/protection-persistence.md and
// docs/spec/funding-persistence.md). Every table is a DomainTree of
// canonical rows. A table caches the rows touched at one height, records
// which rows changed and writes only those into its tree, so per-height work
// depends on the records of that height, never on the size of the history.

#include "core/DomainTree.hpp"
#include "crypto/Hash256.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace nodo::ledger {

using Bytes = std::vector<std::uint8_t>;
using Bytes32 = crypto::Hash256;

// --- canonical row encoding ---------------------------------------------------------

struct Out {
  static constexpr bool reading = false;
  std::string bytes;
};

struct In {
  static constexpr bool reading = true;
  std::string_view bytes;
  std::size_t at = 0;

  std::string_view take(std::size_t size) {
    if (size > bytes.size() - at) {
      throw std::runtime_error("ledger row is truncated");
    }
    const auto part = bytes.substr(at, size);
    at += size;
    return part;
  }
};

template <typename A> void uint(A &a, std::uint64_t &value, std::size_t width) {
  if constexpr (A::reading) {
    value = 0;
    for (const char c : a.take(width)) {
      value = (value << 8) | static_cast<std::uint8_t>(c);
    }
  } else {
    for (std::size_t index = width; index-- > 0;) {
      a.bytes.push_back(static_cast<char>(static_cast<std::uint8_t>(value >> (8 * index))));
    }
  }
}

// Containers nest each other, so every overload is declared before use.
template <typename A, typename T>
  requires std::is_integral_v<T>
void io(A &a, T &value);
template <typename A> void io(A &a, Bytes32 &value);
template <typename A> void io(A &a, Bytes &value);
template <typename A> void io(A &a, std::string &value);
template <typename A, typename T> void io(A &a, std::vector<T> &values);
template <typename A, typename T> void io(A &a, std::optional<T> &value);
template <typename A, typename X, typename Y> void io(A &a, std::pair<X, Y> &value);
template <typename A, typename... T> void io(A &a, std::tuple<T...> &value);
template <typename A, typename K, typename V> void io(A &a, std::map<K, V> &values);
template <typename A, typename T> void io(A &a, std::set<T> &values);

template <typename A, typename T>
  requires std::is_integral_v<T>
void io(A &a, T &value) {
  std::uint64_t wide = static_cast<std::uint64_t>(value);
  uint(a, wide, sizeof(T));
  if constexpr (A::reading) {
    value = static_cast<T>(wide);
  }
}

template <typename A> void io(A &a, Bytes32 &value) {
  if constexpr (A::reading) {
    const auto part = a.take(32);
    value = *Bytes32::fromBytes(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(part.data()), part.size()));
  } else {
    a.bytes.append(reinterpret_cast<const char *>(value.data()), 32);
  }
}

template <typename A> void io(A &a, Bytes &value) {
  std::uint64_t size = value.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    const auto part = a.take(static_cast<std::size_t>(size));
    value.assign(part.begin(), part.end());
  } else {
    a.bytes.append(reinterpret_cast<const char *>(value.data()), value.size());
  }
}

template <typename A> void io(A &a, std::string &value) {
  std::uint64_t size = value.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    value = std::string(a.take(static_cast<std::size_t>(size)));
  } else {
    a.bytes.append(value);
  }
}

template <typename A, typename T> void io(A &a, std::vector<T> &values) {
  std::uint64_t size = values.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    if (size > a.bytes.size() - a.at) {
      throw std::runtime_error("ledger row count exceeds its input");
    }
    values.resize(static_cast<std::size_t>(size));
  }
  for (T &value : values) {
    io(a, value);
  }
}

template <typename A, typename T> void io(A &a, std::optional<T> &value) {
  std::uint8_t present = value.has_value() ? 1 : 0;
  io(a, present);
  if (present > 1) {
    throw std::runtime_error("ledger row optional flag");
  }
  if (present) {
    if (!value) {
      value.emplace();
    }
    io(a, *value);
  } else if constexpr (A::reading) {
    value.reset();
  }
}

template <typename A, typename X, typename Y> void io(A &a, std::pair<X, Y> &value) {
  io(a, value.first);
  io(a, value.second);
}

template <typename A, typename... T> void io(A &a, std::tuple<T...> &value) {
  std::apply([&](auto &...items) { (io(a, items), ...); }, value);
}

template <typename A, typename K, typename V> void io(A &a, std::map<K, V> &values) {
  std::uint64_t size = values.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    values.clear();
    for (std::uint64_t index = 0; index < size; ++index) {
      std::pair<K, V> entry;
      io(a, entry);
      if (!values.empty() && !(values.rbegin()->first < entry.first)) {
        throw std::runtime_error("ledger row map order");
      }
      values.emplace_hint(values.end(), std::move(entry));
    }
  } else {
    for (auto &[key, value] : values) {
      K copy = key;
      io(a, copy);
      io(a, value);
    }
  }
}

template <typename A, typename T> void io(A &a, std::set<T> &values) {
  std::uint64_t size = values.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    values.clear();
    for (std::uint64_t index = 0; index < size; ++index) {
      T entry{};
      io(a, entry);
      if (!values.empty() && !(*values.rbegin() < entry)) {
        throw std::runtime_error("ledger row set order");
      }
      values.emplace_hint(values.end(), std::move(entry));
    }
  } else {
    for (const T &value : values) {
      T copy = value;
      io(a, copy);
    }
  }
}

template <typename T> std::string encode(const T &value) {
  Out out;
  T copy = value;
  io(out, copy);
  return std::move(out.bytes);
}

template <typename T> T decode(std::string_view bytes) {
  In in{bytes};
  T value{};
  io(in, value);
  if (in.at != bytes.size()) {
    throw std::runtime_error("ledger row has trailing bytes");
  }
  return value;
}

// --- tables --------------------------------------------------------------------------

class RowsBase {
public:
  explicit RowsBase(std::string name) : m_name(std::move(name)) {}
  virtual ~RowsBase() = default;
  RowsBase(const RowsBase &) = delete;
  RowsBase &operator=(const RowsBase &) = delete;

  const std::string &name() const { return m_name; }
  core::DomainTree &tree() { return m_tree; }
  const core::DomainTree &tree() const { return m_tree; }
  // Writes the changed rows into the tree and drops the height cache.
  virtual void flush() = 0;
  virtual std::size_t dirty() const = 0;
  // Rows written into the tree since the table was created.
  std::uint64_t written() const { return m_written; }
  // Replaces the tree, for example by its lazily loaded persisted copy.
  void replace(core::DomainTree tree) {
    if (dirty() != 0) {
      throw std::logic_error("ledger table replaced with unflushed rows");
    }
    m_tree = std::move(tree);
    drop();
  }

protected:
  virtual void drop() = 0;
  std::string m_name;
  core::DomainTree m_tree;
  std::uint64_t m_written = 0;
};

template <typename K, typename V> class Rows final : public RowsBase {
public:
  using RowsBase::RowsBase;

  const V *find(const K &key) const {
    const auto cached = m_cache.find(key);
    if (cached != m_cache.end()) {
      return cached->second ? &*cached->second : nullptr;
    }
    auto &slot = m_cache[key];
    if (const std::string *raw = m_tree.get(encode(key))) {
      slot = decode<V>(*raw);
    }
    return slot ? &*slot : nullptr;
  }
  bool contains(const K &key) const { return find(key) != nullptr; }
  const V &at(const K &key) const {
    const V *value = find(key);
    if (value == nullptr) {
      throw std::logic_error("ledger row is missing from " + m_name);
    }
    return *value;
  }
  // Loads or default-constructs the row and marks it changed.
  V &edit(const K &key) {
    (void)find(key);
    auto &slot = m_cache[key];
    if (!slot) {
      slot.emplace();
    }
    m_dirty.insert(key);
    return *slot;
  }
  void put(const K &key, V value) {
    m_cache[key] = std::move(value);
    m_dirty.insert(key);
  }
  void erase(const K &key) {
    m_cache[key].reset();
    m_dirty.insert(key);
  }
  void flush() override {
    m_written += m_dirty.size();
    for (const K &key : m_dirty) {
      const auto &slot = m_cache.at(key);
      if (slot) {
        m_tree.set(encode(key), encode(*slot));
      } else {
        m_tree.erase(encode(key));
      }
    }
    m_dirty.clear();
    m_cache.clear();
  }
  std::size_t dirty() const override { return m_dirty.size(); }

private:
  void drop() override { m_cache.clear(); }
  mutable std::map<K, std::optional<V>> m_cache;
  std::set<K> m_dirty;
};

// H(domain, for each table by name: str(name) || tree_root || u64(rows)).
inline Bytes32 tablesRoot(std::string_view domain, std::vector<RowsBase *> tables) {
  std::sort(tables.begin(), tables.end(),
            [](const RowsBase *a, const RowsBase *b) { return a->name() < b->name(); });
  std::string data;
  for (RowsBase *table : tables) {
    std::string name = table->name();
    Out out;
    io(out, name);
    Bytes32 root = table->tree().root();
    io(out, root);
    std::uint64_t rows = table->tree().size();
    io(out, rows);
    data += out.bytes;
  }
  return crypto::taggedHash(domain, data);
}

} // namespace nodo::ledger
