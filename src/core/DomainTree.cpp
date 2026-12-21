#include "core/DomainTree.hpp"

#include "core/DomainPageError.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"

#include "utils/AtomicSharedPtr.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <stdexcept>
#include <utility>
#include <variant>

namespace nodo::core {
namespace {
using Hash = crypto::Hash256;
using Reader = serialization::CanonicalReader;
using Writer = serialization::CanonicalWriter;
using Page = DomainTree::Page;
using Subtree = DomainTree::Subtree;
constexpr auto depth = DomainTree::kDepth;
constexpr std::uint32_t branchBytes = 3 + 2 * (8 + 4 + 32 + 32 + 32 + 8 + 8 + 2);

void require(bool condition, const char *message) {
  if (!condition) throw std::invalid_argument(message);
}

const Hash &emptyRoot() {
  static const Hash value = crypto::taggedHash("DOMAIN/EMPTY/018", std::string_view{});
  return value;
}

Hash routeOf(std::string_view key) {
  require(key.size() <= DomainTree::kMaxKeyBytes, "Oversized domain key.");
  return crypto::taggedHash("DOMAIN/KEY/018", key);
}

bool rightAt(const Hash &route, std::uint16_t bit) {
  return (route.bytes()[bit / 8] & (0x80U >> (bit % 8))) != 0;
}

std::uint16_t divergence(const Hash &a, const Hash &b) {
  for (std::uint16_t i = 0; i < Hash::SIZE; ++i) {
    const auto diff = static_cast<std::uint8_t>(a.bytes()[i] ^ b.bytes()[i]);
    if (diff) return static_cast<std::uint16_t>(8 * i + std::countl_zero(diff));
  }
  return depth;
}

Subtree leaf(const DomainTree::Terminal &terminal) {
  require(terminal.bytes <= DomainTree::kMaxValueBytes, "Oversized domain value.");
  Writer bytes;
  bytes.writeHash(terminal.route);
  bytes.writeHash(terminal.valueHash);
  bytes.writeUInt64(terminal.bytes);
  return {crypto::taggedHash("DOMAIN/LEAF/018", bytes.byteString()), terminal.route,
          1, terminal.bytes, depth};
}

void validate(const Subtree &s) {
  require(s.split <= depth && s.count && (s.count == 1) == (s.split == depth) &&
              s.count <= std::numeric_limits<std::size_t>::max() &&
              (depth - s.split >= 64 || s.count <= (std::uint64_t{1} << (depth - s.split))) &&
              s.bytes <= static_cast<unsigned __int128>(s.count) * DomainTree::kMaxValueBytes,
          "Impossible domain subtree.");
}

void writeChild(Writer &out, const Subtree &s) {
  out.writeHash(s.hash);
  out.writeHash(s.first);
  out.writeUInt64(s.count);
  out.writeUInt64(s.bytes);
  out.writeUInt16(s.split);
}

Subtree join(std::uint16_t split, const Subtree &left, const Subtree &right) {
  validate(left);
  validate(right);
  require(split < left.split && split < right.split && left.first < right.first &&
              divergence(left.first, right.first) == split,
          "Noncanonical domain branch.");
  require(left.count <= std::numeric_limits<std::size_t>::max() - right.count &&
              left.bytes <= UINT64_MAX - right.bytes, "Domain totals overflow.");
  Writer bytes;
  bytes.writeUInt16(split);
  writeChild(bytes, left);
  writeChild(bytes, right);
  return {crypto::taggedHash("DOMAIN/NODE/018", bytes.byteString()), left.first,
          left.count + right.count, left.bytes + right.bytes, split};
}

std::string describe(std::string_view domain, std::uint64_t count,
                     std::uint64_t bytes, const Hash &root) {
  require(!domain.empty() && domain.size() <= 64 &&
              std::all_of(domain.begin(), domain.end(),
                          [](unsigned char c) { return c >= 0x21 && c <= 0x7e; }),
          "Invalid domain name.");
  Writer out;
  out.writeRaw("NDT018");
  out.writeString(domain);
  out.writeUInt64(count);
  out.writeUInt64(bytes);
  out.writeHash(root);
  return out.byteString();
}

Subtree reconstruct(std::string_view key, std::optional<std::string_view> value,
                    const DomainTree::Proof &proof) {
  const auto route = routeOf(key);
  if (!proof.terminal) {
    require(!value && proof.steps.empty(), "Missing domain proof leaf.");
    return {emptyRoot(), {}, 0, 0, depth};
  }
  const auto &end = *proof.terminal;
  require(proof.steps.size() <= depth && (route == end.route) == value.has_value(),
          "Invalid domain proof claim.");
  if (value) {
    require(value->size() <= DomainTree::kMaxValueBytes && value->size() == end.bytes &&
                crypto::taggedHash("DOMAIN/VALUE/018", *value) == end.valueHash,
            "Wrong domain row value.");
  }
  // Even an absence proof must reconstruct the terminal leaf. Accepting an
  // arbitrary subtree digest here would allow the root itself as a witness.
  auto current = leaf(end);
  for (auto it = proof.steps.rbegin(); it != proof.steps.rend(); ++it) {
    require(it->split < current.split, "Unordered domain proof.");
    current = rightAt(route, it->split) ? join(it->split, it->sibling, current)
                                        : join(it->split, current, it->sibling);
  }
  return current;
}

void checkPage(const Page &page) {
  require(page.size >= 9 && page.size <= DomainTree::kMaxPageBytes &&
              page.offset <= UINT64_MAX - page.size, "Invalid domain page range.");
}

void checkChildren(const Page &parent, const Page &left, const Page &right) {
  checkPage(left);
  checkPage(right);
  require(left.offset + left.size <= parent.offset && right.offset + right.size <= parent.offset &&
              (left.offset + left.size <= right.offset || right.offset + right.size <= left.offset),
          "Overlapping or forward domain page reference.");
}

void writePage(Writer &out, const Page &page, const Subtree &s) {
  out.writeUInt64(page.offset);
  out.writeUInt32(page.size);
  out.writeHash(page.digest);
  writeChild(out, s);
}
} // namespace

struct DomainTree::Node {
  using Ptr = std::shared_ptr<const Node>;
  using Token = std::shared_ptr<const void>;
  struct Leaf {
    std::string key;
    std::string value;
    Hash valueHash;
  };
  struct Branch {
    Ptr left;
    Ptr right;
  };
  struct Source {
    std::weak_ptr<const void> store;
    Loader load;
  };
  struct Deferred {
    std::shared_ptr<const Source> source;
    Page page;
    mutable utils::AtomicSharedPtr<const Node> resolved;
  };
  struct Location {
    std::weak_ptr<const void> store;
    Page page;
  };

  using Body = std::variant<Leaf, Branch, std::unique_ptr<Deferred>>;
  const Subtree meta;
  const Body body;
  // At most one hint per node. An invalidated generation or a different
  // store requires fresh references even when logical hashes coincide.
  mutable utils::AtomicSharedPtr<const Location> location;

  Node(Subtree state, Body contents) : meta(state), body(std::move(contents)) {}

  static Ptr row(std::string key, std::string value, const Hash &route) {
    require(value.size() <= kMaxValueBytes, "Oversized domain value.");
    const auto digest = crypto::taggedHash("DOMAIN/VALUE/018", value);
    const auto state = leaf({route, digest, value.size()});
    return std::make_shared<Node>(state, Leaf{std::move(key), std::move(value), digest});
  }

  static Ptr branch(std::uint16_t split, Ptr left, Ptr right) {
    const auto state = join(split, left->meta, right->meta);
    return std::make_shared<Node>(state, Branch{std::move(left), std::move(right)});
  }

  static Ptr change(const Ptr &node, const Hash &route, std::string_view key,
                    const Ptr &replacement, std::size_t &hashes) {
    if (!node) return replacement;
    const auto split = node->meta.split;
    const auto diff = divergence(node->meta.first, route);
    if (diff < split) {
      if (!replacement) return node;
      ++hashes;
      return rightAt(route, diff) ? branch(diff, node, replacement)
                                  : branch(diff, replacement, node);
    }
    const auto &contents = node->resolve().body;
    if (split == kDepth) {
      require(std::get<Leaf>(contents).key == key, "Domain key collision.");
      if (replacement && replacement->meta == node->meta) return node;
      return replacement;
    }
    const auto &children = std::get<Branch>(contents);
    const bool right = rightAt(route, split);
    const auto &old = right ? children.right : children.left;
    auto next = change(old, route, key, replacement, hashes);
    if (next == old) return node;
    if (!next) return right ? children.left : children.right;
    ++hashes;
    return right ? branch(split, children.left, std::move(next))
                 : branch(split, std::move(next), children.right);
  }

  void each(const std::function<void(const std::string &, const std::string &)> &visit) const {
    // A cold archive export must not pin every page in the read cache.
    // Hold the unpinned branch only until both of its children are visited.
    if (const auto *lazy = std::get_if<std::unique_ptr<Deferred>>(&body)) {
      auto page = (*lazy)->resolved.load();
      if (!page) page = checkedPage(**lazy);
      page->each(visit);
    } else if (const auto *entry = std::get_if<Leaf>(&body)) {
      visit(entry->key, entry->value);
    } else {
      const auto &children = std::get<Branch>(body);
      children.left->each(visit);
      children.right->each(visit);
    }
  }

  // Child metadata is part of the parent's authenticated bytes. Check every
  // loaded page against it, including the key prefix and partition bounds.
  static Ptr deferred(Reader &in, const std::shared_ptr<const Source> &source, Page &page) {
    page = {in.readUInt64(), in.readUInt32(), in.readHash()};
    checkPage(page);
    Subtree state{in.readHash(), in.readHash(), in.readUInt64(), in.readUInt64(), in.readUInt16()};
    validate(state);
    if (state.split == kDepth) {
      require(page.size >= state.bytes + 9 && page.size - state.bytes - 9 <= kMaxKeyBytes,
              "Invalid domain leaf page size.");
    } else {
      require(page.size == branchBytes, "Invalid domain branch page size.");
    }
    // Even with no key bytes, a subtree needs one leaf frame per row
    // and one branch page per split in the append-only file prefix.
    using Wide = unsigned __int128;
    const auto minimum = Wide{state.count} * 9 + Wide{state.count - 1} * branchBytes + state.bytes;
    require(minimum <= page.offset + page.size, "Domain page cannot contain its declared subtree.");
    auto lazy = std::make_unique<Deferred>();
    lazy->source = source;
    lazy->page = page;
    return std::make_shared<Node>(state, std::move(lazy));
  }

  static Ptr read(const std::shared_ptr<const Source> &source, const Page &page) {
    checkPage(page);
    const auto encoded = source->load(page);
    require(encoded.size() == page.size && crypto::sha256(encoded) == page.digest,
            "Domain page checksum mismatch.");
    Reader in(encoded, kMaxValueBytes);
    Ptr result;
    const auto tag = in.readUInt8();
    if (tag == 0) {
      auto key = in.readString();
      const auto route = routeOf(key);
      auto value = in.readString();
      result = row(std::move(key), std::move(value), route);
    } else {
      require(tag == 1 && page.size == branchBytes, "Invalid domain page type.");
      const auto split = in.readUInt16();
      Page leftPage, rightPage;
      auto left = deferred(in, source, leftPage);
      auto right = deferred(in, source, rightPage);
      checkChildren(page, leftPage, rightPage);
      result = branch(split, std::move(left), std::move(right));
    }
    in.requireFullyConsumed();
    result->location.store(std::make_shared<Location>(source->store, page));
    return result;
  }

  Ptr checkedPage(const Deferred &lazy) const {
    try {
      auto loaded = read(lazy.source, lazy.page);
      require(loaded->meta == meta, "Domain child differs from the authenticated descriptor.");
      return loaded;
    } catch (const std::logic_error &error) {
      throw DomainPageError(lazy.page.offset, error.what());
    } catch (const std::runtime_error &error) {
      throw DomainPageError(lazy.page.offset, error.what());
    }
  }

  const Node &resolve() const {
    const auto *lazy = std::get_if<std::unique_ptr<Deferred>>(&body);
    if (!lazy) return *this;
    auto &cache = (*lazy)->resolved;
    if (const auto hit = cache.load()) return *hit;
    const auto loaded = checkedPage(**lazy);
    Ptr other;
    // Cache once. A reference into the materialized leaf stays valid for the
    // lifetime of the tree even if another reader fills the same page.
    return cache.compare_exchange_strong(other, loaded) ? *loaded : *other;
  }

  Page write(const Token &store, const Appender &append) const {
    if (const auto last = location.load(); last && last->store.lock() == store)
      return last->page;
    if (const auto *lazy = std::get_if<std::unique_ptr<Deferred>>(&body)) {
      if ((*lazy)->source->store.lock() == store) return (*lazy)->page;
      return resolve().write(store, append);
    }
    Writer out;
    Page leftPage, rightPage;
    if (const auto *entry = std::get_if<Leaf>(&body)) {
      out.writeUInt8(0);
      out.writeString(entry->key);
      out.writeString(entry->value);
    } else {
      const auto &children = std::get<Branch>(body);
      leftPage = children.left->write(store, append);
      rightPage = children.right->write(store, append);
      out.writeUInt8(1);
      out.writeUInt16(meta.split);
      writePage(out, leftPage, children.left->meta);
      writePage(out, rightPage, children.right->meta);
    }
    const auto encoded = out.byteString();
    const auto page = append(encoded);
    checkPage(page);
    require(page.size == encoded.size() && crypto::sha256(encoded) == page.digest,
            "Store returned an incorrect domain page.");
    if (meta.split != kDepth) checkChildren(page, leftPage, rightPage);
    location.store(std::make_shared<Location>(store, page));
    return page;
  }
};

void DomainTree::set(std::string key, std::string value) {
  const auto route = routeOf(key);
  auto item = Node::row(std::move(key), std::move(value), route);
  std::size_t hashes = 3; // key route, value digest and terminal
  m_root = Node::change(m_root, route, std::get<Node::Leaf>(item->body).key, item, hashes);
  m_hashes = hashes;
}

void DomainTree::erase(const std::string &key) {
  std::size_t hashes = 1;
  m_root = Node::change(m_root, routeOf(key), key, {}, hashes);
  m_hashes = hashes;
}

const std::string *DomainTree::get(std::string_view key) const {
  const auto route = routeOf(key);
  auto node = m_root.get();
  while (node && node->meta.split < kDepth) {
    const auto &children = std::get<Node::Branch>(node->resolve().body);
    node = (rightAt(route, node->meta.split) ? children.right : children.left).get();
  }
  if (!node || node->meta.first != route) return nullptr;
  const auto &entry = std::get<Node::Leaf>(node->resolve().body);
  require(entry.key == key, "Domain key collision.");
  return &entry.value;
}

void DomainTree::forEach(
    const std::function<void(const std::string &, const std::string &)> &visit) const {
  if (const auto version = m_root) version->each(visit);
}

std::size_t DomainTree::size() const { return m_root ? m_root->meta.count : 0; }
std::uint64_t DomainTree::payloadBytes() const { return m_root ? m_root->meta.bytes : 0; }
Hash DomainTree::root() const { return m_root ? m_root->meta.hash : emptyRoot(); }

std::string DomainTree::summary(std::string_view domain) const {
  return describe(domain, size(), payloadBytes(), root());
}

DomainTree::Proof DomainTree::prove(std::string_view key) const {
  const auto route = routeOf(key);
  Proof result;
  auto node = m_root.get();
  if (!node) return result;
  while (node->meta.split < kDepth) {
    const auto &children = std::get<Node::Branch>(node->resolve().body);
    const auto bit = node->meta.split;
    const bool right = rightAt(route, bit);
    result.steps.push_back({bit, (right ? children.left : children.right)->meta});
    node = (right ? children.right : children.left).get();
  }
  const auto &entry = std::get<Node::Leaf>(node->resolve().body);
  require(node->meta.first != route || entry.key == key, "Domain key collision.");
  result.terminal = Terminal{node->meta.first, entry.valueHash, entry.value.size()};
  return result;
}

bool DomainTree::verify(std::string_view key, std::optional<std::string_view> value,
                        const Hash &expectedRoot, const Proof &proof) {
  try {
    return reconstruct(key, value, proof).hash == expectedRoot;
  } catch (const std::invalid_argument &) {
    return false;
  }
}

bool DomainTree::verifySummary(std::string_view domain, std::string_view key,
                               std::optional<std::string_view> value,
                               std::string_view expectedSummary, const Proof &proof) {
  try {
    const auto tree = reconstruct(key, value, proof);
    return describe(domain, tree.count, tree.bytes, tree.hash) == expectedSummary;
  } catch (const std::invalid_argument &) {
    return false;
  }
}

Page DomainTree::persist(const std::shared_ptr<const void> &store, const Appender &append) const {
  require(store && append, "Domain storage requires an append generation.");
  return m_root ? m_root->write(store, append) : Page{};
}

DomainTree DomainTree::restore(const std::shared_ptr<const void> &store, const Page &page,
                               const Loader &load) {
  require(store && load, "Domain storage requires a read generation.");
  DomainTree tree;
  if (page != Page{}) {
    auto source = std::make_shared<Node::Source>(store, load);
    tree.m_root = Node::read(source, page);
  }
  return tree;
}
} // namespace nodo::core
