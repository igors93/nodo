#include "../common/TestFramework.hpp"
#include "storage/VerifiedHistory.hpp"

#include <atomic>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
using nodo::storage::VerifiedHistory;
using nodo::test::require;
using Bytes = std::vector<unsigned char>;

static_assert(!std::is_copy_constructible_v<VerifiedHistory>);
static_assert(std::is_nothrow_move_constructible_v<VerifiedHistory>);
static_assert(std::is_nothrow_move_assignable_v<VerifiedHistory>);

template <class Error, class Operation>
void mustReject(Operation operation) {
  try {
    operation();
  } catch (const Error &) {
    return;
  }
  throw std::runtime_error("Expected verified history bounds check to fail.");
}

void testRollbackAndMove() {
  VerifiedHistory history;
  history.truncate(0);
  mustReject<std::out_of_range>([&] { (void)history.at(0); });
  mustReject<std::out_of_range>([&] { history.truncate(1); });

  const Bytes binary{0, 13, 10, 26, 127, 128, 255};
  history.append(binary);
  history.append({});
  history.append(Bytes(120000, 9));
  history.append({1, 2});
  require(history.at(2) == Bytes(120000, 9) && history.at(1).empty() &&
              history.at(0) == binary,
          "Random reads must preserve binary and empty records.");
  history.truncate(3);
  history.truncate(2);
  mustReject<std::out_of_range>([&] { (void)history.at(2); });
  mustReject<std::out_of_range>([&] { history.truncate(4); });
  VerifiedHistory moved(std::move(history));
  moved.append({3});
  require(moved.size() == 3 && moved.at(2) == Bytes{3} && moved.at(0) == binary,
          "Appending after rollback must preserve the retained prefix.");

  history.append({7});
  history = std::move(moved);
  history.truncate(1);
  history.append(Bytes(160000, 8));
  require(history.at(1) == Bytes(160000, 8) && history.at(0) == binary,
          "A larger replacement must also preserve the retained prefix.");
  history.truncate(0);
  history.append({4});
  require(history.size() == 1 && history.at(0) == Bytes{4},
          "Truncating to zero must reset both cursors.");
  mustReject<std::out_of_range>([&] {
    (void)history.at(std::numeric_limits<std::uint64_t>::max());
  });
  mustReject<std::length_error>([&] { history.append(Bytes(64 * 1024 * 1024 + 1)); });
  require(history.size() == 1 && history.at(0) == Bytes{4},
          "Rejecting an oversized append must leave the old history intact.");
}

Bytes fixture(std::uint64_t i) {
  return Bytes(1 + i % 4096, static_cast<unsigned char>(i));
}

void testIndependentReaders() {
  VerifiedHistory first, second;
  for (std::uint64_t i = 0; i < 1000; ++i) {
    first.append(fixture(i));
    second.append(fixture(i + 1));
  }
  std::atomic<bool> ok{true};
  const auto read = [&](std::uint64_t offset) {
    try {
      for (std::uint64_t i = 0; i < 1000; ++i) {
        const auto index = (i * 71 + offset) % 1000;
        if (first.at(index) != fixture(index) || second.at(index) != fixture(index + 1)) {
          ok.store(false);
        }
      }
    } catch (const std::exception &) {
      ok.store(false);
    }
  };
  std::jthread reader(read, 0);
  read(47);
  reader.join();
  require(ok.load(), "Concurrent readers must use independent record positions.");
}
} // namespace

int main() {
  try {
    testRollbackAndMove();
    testIndependentReaders();
    std::cout << "Verified history tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Verified history tests failed: " << error.what() << '\n';
    return 1;
  }
}
