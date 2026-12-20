#include "../common/TestFramework.hpp"
#include "../common/DomainTreeReference.hpp"

#include "core/DomainTree.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <map>
#include <stdexcept>
#include <utility>

namespace {
using nodo::core::DomainTree;
using nodo::crypto::Hash256;
using nodo::test::require;
using Page = DomainTree::Page;
using nodo::test::domainReference::Rows;
using nodo::test::domainReference::hash;
using nodo::test::domainReference::integer;
using nodo::test::domainReference::replay;

template <typename F> void rejects(F operation, std::string_view message) {
  try {
    operation();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(std::string(message));
}

void compare(const DomainTree &tree, const Rows &rows) {
  const auto expected = replay(rows);
  require(tree.size() == expected.count && tree.payloadBytes() == expected.bytes,
          "Domain totals differ from replay. Rows " + std::to_string(tree.size()) + "/" +
              std::to_string(expected.count) + " bytes " + std::to_string(tree.payloadBytes()) + "/" +
              std::to_string(expected.bytes));
  require(tree.root() == expected.root, "Domain replay mismatch at " + std::to_string(rows.size()) +
          " rows. Got " + tree.root().toHex() + " expected " + expected.root.toHex());
  require(tree.summary("burns") == "NDT018" + integer(5, 4) + "burns" + integer(expected.count) +
                                       integer(expected.bytes) + expected.root.toBytes(),
          "Wrong summary framing.");
  Rows actual;
  std::optional<Hash256> last;
  tree.forEach([&](const auto &key, const auto &value) {
    const auto route = hash("KEY", key);
    require(!last || *last < route, "Domain walk must be in strict route order.");
    last = route;
    actual.emplace(key, value);
  });
  require(actual == rows, "Domain export changed the rows.");
}

void mutations() {
  Rows rows{{"", ""}, {"a", "12"}, {"b", "345"}, {std::string("a\0b", 3), "678"},
            {std::string(1, '\xff'), std::string("v\0", 2)}};
  DomainTree tree, reversed;
  compare(tree, {});
  for (const auto &[key, value] : rows) tree.set(key, value);
  for (auto it = rows.rbegin(); it != rows.rend(); ++it) reversed.set(it->first, it->second);
  compare(tree, rows);
  require(reversed.root() == tree.root(), "Insertion order changed the domain root.");
  const auto old = tree;
  tree.set("b", "a different length");
  tree.erase("a");
  tree.erase("absent");
  compare(old, rows);
  rows["b"] = "a different length";
  rows.erase("a");
  compare(tree, rows);
  require(!tree.get("a") && old.get("a") && *old.get("a") == "12",
          "A new version modified a pinned leaf.");
  tree.forEach([&](const auto &key, const auto &) { tree.erase(key); });
  compare(tree, {});
}

void proofs() {
  DomainTree tree;
  require(DomainTree::verify("absent", std::nullopt, tree.root(), tree.prove("absent")),
          "Empty tree absence proof failed.");
  tree.set("present", "");
  auto absent = tree.prove("absent");
  require(DomainTree::verify("absent", std::nullopt, tree.root(), absent),
          "Single-leaf absence proof failed.");
  absent.terminal->route = hash("KEY", "other");
  require(!DomainTree::verify("present", std::nullopt, tree.root(), absent),
          "A fabricated terminal route hid an existing leaf.");

  for (int i = 0; i < 128; ++i) tree.set(integer(i), std::to_string(i));
  for (int i = 0; i < 256; ++i) {
    const auto key = integer(i);
    const auto value = std::to_string(i);
    const auto expected = i < 128 ? std::optional<std::string_view>(value) : std::nullopt;
    const auto proof = tree.prove(key);
    require(DomainTree::verifySummary("burns", key, expected, tree.summary("burns"), proof),
            "Proof differs from the committed summary.");
    require(!DomainTree::verifySummary("staking", key, expected, tree.summary("burns"), proof),
            "Proof crossed domain boundaries.");
    require(!DomainTree::verify(key, "wrong", tree.root(), proof), "Wrong row was accepted.");
    if (i < 128)
      require(!DomainTree::verify(key, std::nullopt, tree.root(), proof), "False absence.");
  }

  const auto proof = tree.prove("present");
  require(DomainTree::verify("present", "", tree.root(), proof), "Empty value lost.");
  auto invalid = [&](auto change) {
    auto changed = proof;
    change(changed);
    require(!DomainTree::verify("present", "", tree.root(), changed), "Malformed domain proof.");
  };
  invalid([](auto &p) { p.steps[0].sibling.hash = {}; });
  invalid([](auto &p) { p.steps[0].sibling.count = UINT64_MAX; });
  invalid([](auto &p) { ++p.steps[0].sibling.bytes; });
  invalid([](auto &p) { p.steps[0].split = 256; });
  invalid([](auto &p) { p.steps.resize(257); });
  invalid([](auto &p) { p.steps.pop_back(); });
  invalid([](auto &p) { p.terminal.reset(); });
  tree.set("b", "updated");
  require(!DomainTree::verify("present", "", tree.root(), proof), "Stale proof accepted.");
}

struct File {
  std::shared_ptr<const void> token = std::make_shared<int>(0);
  std::string bytes;
  std::size_t writes = 0, reads = 0;

  Page write(const DomainTree &tree, std::size_t failAt = 0) {
    writes = 0;
    return tree.persist(token, [&](std::string_view page) {
      const auto offset = bytes.size();
      bytes.append(page);
      if (++writes == failAt) throw std::runtime_error("Interrupted append.");
      return Page{offset, static_cast<std::uint32_t>(page.size()), nodo::crypto::sha256(page)};
    });
  }
  DomainTree open(const Page &page) {
    reads = 0;
    return DomainTree::restore(token, page, [this](const Page &item) {
      ++reads;
      return bytes.substr(item.offset, item.size);
    });
  }
};

void pages() {
  DomainTree tree;
  Rows rows;
  File file;
  require(file.write(tree) == Page{} && file.open({}).root() == tree.root(),
          "Empty page was not canonical.");
  for (int i = 0; i < 512; ++i) {
    const auto key = integer(i);
    rows[key] = "v";
    tree.set(key, "v");
  }
  const auto page = file.write(tree);
  require(file.writes == 2 * rows.size() - 1, "Wrong number of radix pages.");
  require(file.write(tree) == page && file.writes == 0, "Unchanged pages rewritten.");
  auto loaded = file.open(page);
  require(file.reads == 1 && loaded.root() == tree.root(), "Cold open scanned the domain.");
  const auto proof = loaded.prove(integer(1));
  require(file.reads == proof.steps.size() + 1 && file.reads <= 257 &&
              DomainTree::verify(integer(1), "v", tree.root(), proof),
          "Cold proof read unrelated pages.");
  auto changed = loaded;
  changed.set(integer(1), "new");
  const auto replacement = file.write(changed);
  require(file.writes == proof.steps.size() + 1 && file.reads == file.writes,
          "Change rewrote rows outside its path.");
  // A full export should keep the pinned proof path but release every
  // one-off page before a second cold scan.
  file.reads = 0;
  compare(loaded, rows);
  const auto scanReads = file.reads;
  require(scanReads == 2 * rows.size() - 1 - (proof.steps.size() + 1),
          "Domain scan did not reuse the pinned path.");
  file.reads = 0;
  compare(loaded, rows);
  require(file.reads == scanReads, "Domain scan pinned every historical page.");
  compare(file.open(page), rows);
  rows[integer(1)] = "new";
  compare(file.open(replacement), rows);
  File archive;
  const auto copied = archive.write(file.open(replacement));
  require(archive.writes == 2 * rows.size() - 1, "Storage generations shared offsets.");
  compare(archive.open(copied), rows);

  auto invalid = page;
  invalid.digest = {};
  rejects([&] { file.open(invalid); }, "Bad root checksum accepted.");
  // Recompute the outer hash after redirecting the left child to its parent.
  auto cyclic = file.bytes.substr(page.offset, page.size);
  cyclic.replace(3, 8, integer(page.offset));
  file.bytes.replace(page.offset, page.size, cyclic);
  invalid.digest = nodo::crypto::sha256(cyclic);
  rejects([&] { file.open(invalid); }, "Forward page reference accepted.");
  archive.bytes[1] ^= 1;
  auto damaged = archive.open(copied);
  rejects([&] { damaged.forEach([](const auto &, const auto &) {}); },
          "Bad deferred page checksum accepted.");
}

void interruptions() {
  DomainTree initial;
  for (int i = 0; i < 32; ++i) initial.set(integer(i), "before");
  auto updated = initial;
  updated.set(integer(5), "after");
  const auto pathLength = updated.prove(integer(5)).steps.size() + 1;
  for (std::size_t at = 1; at <= pathLength; ++at) {
    File file;
    const auto committed = file.write(initial);
    const auto length = file.bytes.size();
    rejects([&] { file.write(updated, at); }, "Append interruption did not fire.");
    require(file.writes == at, "Incorrect interruption position.");
    file.bytes.resize(length);
    file.token = std::make_shared<int>(1);
    const auto old = file.open(committed);
    require(*old.get(integer(5)) == "before", "Uncommitted change became visible.");
    const auto retried = file.open(file.write(updated));
    require(*retried.get(integer(5)) == "after" && retried.root() == updated.root(),
            "Retry reused a discarded reference.");
  }
}

void limits() {
  const std::string key(DomainTree::kMaxKeyBytes, 'k');
  DomainTree tree;
  tree.set(key, std::string(DomainTree::kMaxValueBytes - 1, 'a'));
  tree.set(key, std::string(DomainTree::kMaxValueBytes, 'b'));
  const auto root = tree.root();
  rejects([&] { tree.set(key, std::string(DomainTree::kMaxValueBytes + 1, 'c')); },
          "Oversized value accepted.");
  rejects([&] { tree.set(key + "x", "v"); }, "Oversized key accepted.");
  require(root == tree.root(), "Failed writes changed the tree.");
  File file;
  const auto page = file.write(tree);
  require(page.size == DomainTree::kMaxPageBytes, "Maximum page framing mismatch.");
  const auto loaded = file.open(page);
  require(loaded.root() == root && *loaded.get(key) == *tree.get(key),
          "A maximum-size field cannot be reloaded.");
  auto larger = page;
  ++larger.size;
  rejects([&] { file.open(larger); }, "Oversized page accepted.");
  require(file.reads == 0, "Oversized page was read before enforcing its limit.");
}

void benchmark(std::size_t history) {
  using Clock = std::chrono::steady_clock;
  DomainTree tree;
  Rows rows;
  const std::string value(96, 'x');
  for (std::size_t i = 0; i < history; ++i) {
    const auto key = integer(2 * i + 2);
    tree.set(key, value);
    rows.emplace(key, value);
  }
  // Same live state. Only the number of immutable historical entries grows.
  for (const auto position : {0U, 1U, 2U}) {
    constexpr int samples = 64;
    std::size_t peak = 0, maxSteps = 0;
    Clock::duration mutation{}, proofTime{};
    for (int n = 0; n < samples; ++n) {
      auto changed = tree;
      const auto key = integer(position == 0 ? 0 : position == 1 ? history + 1 : 2 * history + 2) +
                       integer(n);
      const auto begin = Clock::now();
      changed.set(key, value);
      const auto root = changed.root();
      const auto mutated = Clock::now();
      const auto proof = changed.prove(key);
      const auto done = Clock::now();
      mutation += mutated - begin;
      proofTime += done - mutated;
      peak = std::max(peak, changed.lastHashCount());
      maxSteps = std::max(maxSteps, proof.steps.size());
      require(changed.lastHashCount() == proof.steps.size() + 3 && peak <= 259,
              "Updating a domain exceeded the single-path bound.");
      require(DomainTree::verify(key, value, root, proof), "Benchmark proof failed.");
      if (!n) {
        rows.emplace(key, value);
        compare(changed, rows);
        rows.erase(key);
      }
    }
    std::cout << "history=" << history << " position=" << position
              << " max_hashes=" << peak << " max_steps=" << maxSteps
              << " update_ns=" << std::chrono::duration_cast<std::chrono::nanoseconds>(mutation).count() / samples
              << " proof_ns=" << std::chrono::duration_cast<std::chrono::nanoseconds>(proofTime).count() / samples
              << '\n';
  }
}
} // namespace

int main() {
  try {
    mutations();
    proofs();
    pages();
    interruptions();
    limits();
    for (std::size_t history : {16U, 256U, 4096U}) benchmark(history);
    // Opt in to the independent million-row rebuild outside the normal
    // parallel suite, where three complete reference maps are expensive.
    if (const auto *extended = std::getenv("NODO_LONG_DOMAIN_BENCHMARK");
        extended && std::string_view(extended) == "1") {
      benchmark(65'536);
      benchmark(1'000'000);
    }
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Domain tree verification failed. " << error.what() << '\n';
    return 1;
  }
}
