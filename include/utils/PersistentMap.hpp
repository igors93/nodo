#ifndef NODO_UTILS_PERSISTENT_MAP_HPP
#define NODO_UTILS_PERSISTENT_MAP_HPP

#include <algorithm>
#include <array>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

namespace nodo::utils {

// Ordered map with immutable, shared AVL nodes. A copy is one pointer. A
// change allocates only the path to its key, so a discarded copy costs
// nothing and can never alter the version it started from. Every accessor is
// const: use insert_or_assign() or update() to replace a value.
//
// Iterators retain their version, including the path back to its root.
// Bare references need a map or iterator that still owns the entry.
template <class Key, class Value, class Less = std::less<Key>>
class PersistentMap {
  struct Node;
  using NodePtr = std::shared_ptr<const Node>;

public:
  using key_type = Key;
  using mapped_type = Value;
  using value_type = std::pair<const Key, Value>;
  using size_type = std::size_t;
  using Entry = std::shared_ptr<const value_type>;

  class const_iterator {
  public:
    using iterator_category = std::bidirectional_iterator_tag;
    using value_type = PersistentMap::value_type;
    using difference_type = std::ptrdiff_t;
    using pointer = const value_type *;
    using reference = const value_type &;

    const_iterator() = default;
    const_iterator(const const_iterator &other) { *this = other; }
    const_iterator &operator=(const const_iterator &other) {
      if (this == &other) {
        return *this;
      }
      m_root = other.m_root;
      m_depth = other.m_depth;
      std::copy_n(other.m_path.begin(), m_depth, m_path.begin());
      return *this;
    }

    reference operator*() const { return *current()->entry; }
    pointer operator->() const { return current()->entry.get(); }

    const_iterator &operator++() {
      if (const Node *next = current()->right.get()) {
        descend(next, &Node::left);
      } else {
        ascend(&Node::right);
      }
      return *this;
    }
    const_iterator operator++(int) {
      auto before = *this;
      ++*this;
      return before;
    }
    const_iterator &operator--() {
      if (m_depth == 0) {
        descend(m_root.get(), &Node::right);
      } else if (const Node *next = current()->left.get()) {
        descend(next, &Node::right);
      } else {
        ascend(&Node::left);
      }
      return *this;
    }
    const_iterator operator--(int) {
      auto before = *this;
      --*this;
      return before;
    }
    friend bool operator==(const const_iterator &a, const const_iterator &b) {
      return a.current() == b.current() && (!a.current() || a.m_root == b.m_root);
    }

  private:
    friend class PersistentMap;
    // An AVL tree of this height needs more entries than fit in memory.
    static constexpr std::size_t kMaxDepth = 64;

    const Node *current() const { return m_depth ? m_path[m_depth - 1] : nullptr; }
    void push(const Node *node) { m_path[m_depth++] = node; }
    void descend(const Node *node, NodePtr Node::*side) {
      for (; node; node = (node->*side).get()) {
        push(node);
      }
    }
    void ascend(NodePtr Node::*side) {
      const Node *child = nullptr;
      do {
        child = m_path[--m_depth];
      } while (m_depth && (m_path[m_depth - 1]->*side).get() == child);
    }

    NodePtr m_root;
    std::size_t m_depth = 0;
    std::array<const Node *, kMaxDepth> m_path;
  };
  using iterator = const_iterator;
  using const_reverse_iterator = std::reverse_iterator<const_iterator>;

  PersistentMap() = default;
  PersistentMap(std::initializer_list<value_type> values) {
    for (const auto &value : values) {
      emplace(value.first, value.second);
    }
  }
  template <class Map>
    requires std::is_convertible_v<typename Map::value_type, value_type>
  explicit PersistentMap(const Map &values) {
    for (const auto &[key, value] : values) {
      emplace(key, value);
    }
  }

  size_type size() const { return sizeOf(m_root); }
  bool empty() const { return !m_root; }
  void clear() { m_root.reset(); }
  // True only if both are the same immutable version, hence equal.
  bool sharesWith(const PersistentMap &other) const { return m_root == other.m_root; }

  const_iterator begin() const {
    auto it = end();
    it.descend(m_root.get(), &Node::left);
    return it;
  }
  const_iterator end() const {
    const_iterator it;
    it.m_root = m_root;
    return it;
  }
  const_reverse_iterator rbegin() const { return const_reverse_iterator(end()); }
  const_reverse_iterator rend() const { return const_reverse_iterator(begin()); }

  const_iterator lower_bound(const Key &key) const {
    return bound([&](const Key &candidate) { return !Less{}(candidate, key); });
  }
  const_iterator upper_bound(const Key &key) const {
    return bound([&](const Key &candidate) { return Less{}(key, candidate); });
  }
  const_iterator find(const Key &key) const {
    auto it = lower_bound(key);
    return it == end() || Less{}(key, it->first) ? end() : it;
  }
  const Value *get(const Key &key) const {
    const Node *node = m_root.get();
    while (node) {
      const Key &candidate = node->entry->first;
      if (Less{}(key, candidate)) {
        node = node->left.get();
      } else if (Less{}(candidate, key)) {
        node = node->right.get();
      } else {
        return &node->entry->second;
      }
    }
    return nullptr;
  }
  bool contains(const Key &key) const { return get(key) != nullptr; }
  size_type count(const Key &key) const { return contains(key) ? 1 : 0; }
  const Value &at(const Key &key) const {
    if (const Value *value = get(key)) {
      return *value;
    }
    throw std::out_of_range("PersistentMap key is absent.");
  }

  // Keeps an existing entry, like std::map::emplace. Returns true if inserted.
  template <class... Args> bool emplace(const Key &key, Args &&...args) {
    if (contains(key)) {
      return false;
    }
    put(key, Value(std::forward<Args>(args)...));
    return true;
  }
  void insert_or_assign(const Key &key, Value value) { put(key, std::move(value)); }

  // Replaces the value at key with the result of change(copy). The key must
  // exist. Nothing changes if the callback throws.
  template <class Change> void update(const Key &key, Change change) {
    Value value = at(key);
    change(value);
    put(key, std::move(value));
  }

  bool erase(const Key &key) {
    if (!contains(key)) {
      return false;
    }
    m_root = remove(m_root, key);
    return true;
  }

  friend bool operator==(const PersistentMap &a, const PersistentMap &b) {
    bool equal = a.size() == b.size();
    if (equal) {
      difference(a, b, [&](const value_type *left, const value_type *right) {
        equal = equal && left && right && left->second == right->second;
      });
    }
    return equal;
  }

  // Calls visit(before, after) in key order for every entry that the two
  // versions do not share. One pointer is null for an insertion or removal.
  // Shared subtrees are skipped, so the cost follows the changes between
  // the versions and not their size.
  template <class Visit>
  static void difference(const PersistentMap &before, const PersistentMap &after,
                         Visit visit) {
    constexpr const value_type *kAbsent = nullptr;
    // A visitor may publish a new version of either input.
    const NodePtr leftRoot = before.m_root, rightRoot = after.m_root;
    Cursor a(leftRoot.get()), b(rightRoot.get());
    while (!a.done() || !b.done()) {
      if (a.done() || b.done()) {
        Cursor &rest = a.done() ? b : a;
        if (rest.expand()) {
          continue;
        }
        if (const value_type *entry = rest.entry()) {
          if (a.done()) {
            visit(kAbsent, entry);
          } else {
            visit(entry, kAbsent);
          }
        }
        rest.pop();
        continue;
      }
      if (a.node() == b.node() && a.whole() == b.whole()) {
        a.pop();
        b.pop();
        continue;
      }
      // Open the taller side first so that both reach a shared subtree.
      if (a.whole() || b.whole()) {
        (a.height() >= b.height() ? a : b).expand();
        continue;
      }
      const value_type *left = a.entry(), *right = b.entry();
      if (Less{}(left->first, right->first)) {
        visit(left, kAbsent);
        a.pop();
      } else if (Less{}(right->first, left->first)) {
        visit(kAbsent, right);
        b.pop();
      } else {
        if (left != right) {
          visit(left, right);
        }
        a.pop();
        b.pop();
      }
    }
  }

  // The number of entries with a smaller key.
  size_type rank(const Key &key) const {
    size_type result = 0;
    for (const Node *node = m_root.get(); node;) {
      if (Less{}(node->entry->first, key)) {
        result += sizeOf(node->left) + 1;
        node = node->right.get();
      } else {
        node = node->left.get();
      }
    }
    return result;
  }

private:
  struct Node {
    Entry entry;
    NodePtr left, right;
    size_type size;
    int height;
  };

  // A stack of unvisited subtrees and single entries, next one on top.
  class Cursor {
  public:
    explicit Cursor(const Node *root) { push(root, true); }
    bool done() const { return m_stack.empty(); }
    const Node *node() const { return m_stack.back().first; }
    bool whole() const { return m_stack.back().second; }
    int height() const { return whole() ? node()->height : 0; }
    const value_type *entry() const { return node()->entry.get(); }
    void pop() { m_stack.pop_back(); }
    bool expand() {
      if (!whole()) {
        return false;
      }
      const Node *top = node();
      pop();
      push(top->right.get(), true);
      push(top, false);
      push(top->left.get(), true);
      return true;
    }

  private:
    void push(const Node *node, bool whole) {
      if (node) {
        m_stack.emplace_back(node, whole);
      }
    }
    std::vector<std::pair<const Node *, bool>> m_stack;
  };

  static size_type sizeOf(const NodePtr &node) { return node ? node->size : 0; }
  static int height(const NodePtr &node) { return node ? node->height : 0; }

  static NodePtr make(Entry entry, NodePtr left, NodePtr right) {
    const size_type size = sizeOf(left) + sizeOf(right) + 1;
    const int tall = std::max(height(left), height(right)) + 1;
    return std::make_shared<const Node>(
        Node{std::move(entry), std::move(left), std::move(right), size, tall});
  }
  static NodePtr balance(const Entry &entry, NodePtr left, NodePtr right) {
    if (height(left) > height(right) + 1) {
      if (height(left->left) >= height(left->right)) {
        return make(left->entry, left->left, make(entry, left->right, std::move(right)));
      }
      const auto &middle = left->right;
      return make(middle->entry, make(left->entry, left->left, middle->left),
                  make(entry, middle->right, std::move(right)));
    }
    if (height(right) > height(left) + 1) {
      if (height(right->right) >= height(right->left)) {
        return make(right->entry, make(entry, std::move(left), right->left), right->right);
      }
      const auto &middle = right->left;
      return make(middle->entry, make(entry, std::move(left), middle->left),
                  make(right->entry, middle->right, right->right));
    }
    return make(entry, std::move(left), std::move(right));
  }
  static NodePtr insert(const NodePtr &node, const Entry &entry) {
    if (!node) {
      return make(entry, nullptr, nullptr);
    }
    if (Less{}(entry->first, node->entry->first)) {
      return balance(node->entry, insert(node->left, entry), node->right);
    }
    if (Less{}(node->entry->first, entry->first)) {
      return balance(node->entry, node->left, insert(node->right, entry));
    }
    return make(entry, node->left, node->right);
  }
  static NodePtr remove(const NodePtr &node, const Key &key) {
    if (Less{}(key, node->entry->first)) {
      return balance(node->entry, remove(node->left, key), node->right);
    }
    if (Less{}(node->entry->first, key)) {
      return balance(node->entry, node->left, remove(node->right, key));
    }
    if (!node->left || !node->right) {
      return node->left ? node->left : node->right;
    }
    const Node *next = node->right.get();
    while (next->left) {
      next = next->left.get();
    }
    return balance(next->entry, node->left, remove(node->right, next->entry->first));
  }
  void put(const Key &key, Value value) {
    m_root = insert(m_root, std::make_shared<const value_type>(key, std::move(value)));
  }

  template <class Reached> const_iterator bound(Reached reached) const {
    auto it = end();
    std::size_t found = 0;
    for (const Node *node = m_root.get(); node;) {
      it.push(node);
      if (reached(node->entry->first)) {
        found = it.m_depth;
        node = node->left.get();
      } else {
        node = node->right.get();
      }
    }
    it.m_depth = found;
    return it;
  }

  NodePtr m_root;
};

} // namespace nodo::utils

#endif
