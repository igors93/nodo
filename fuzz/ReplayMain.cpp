#include "FuzzSupport.hpp"
#include "crypto/Hash256.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

#define NODO_FUZZ_TARGET(name, limit) \
  extern "C" int nodo_fuzz_##name(const std::uint8_t *, std::size_t);
#include "FuzzTargets.inc"
#undef NODO_FUZZ_TARGET

namespace {
namespace fs = std::filesystem;
using Json = nlohmann::json;

struct Target {
  int (*run)(const std::uint8_t *, std::size_t);
  std::size_t maxBytes;
};

Target findTarget(std::string_view name) {
#define NODO_FUZZ_TARGET(target, limit) \
  if (name == #target) { return {nodo_fuzz_##target, limit}; }
#include "FuzzTargets.inc"
#undef NODO_FUZZ_TARGET
  throw std::invalid_argument("Unknown fuzz target");
}

struct Trace final : nodo::fuzz::ReplayObserver {
  Json selectors = Json::array();
  Json counts = Json::array();
  Json checks = Json::object();
  void selected(unsigned selector, unsigned count) override {
    selectors.push_back(selector);
    counts.push_back(count);
  }
  void checked(const char *decoder, bool accepted) override {
    auto &entry = checks[decoder];
    if (entry.is_null()) {
      entry = {0, 0};
    }
    const auto index = accepted ? 1 : 0;
    entry[index] = entry[index].get<unsigned>() + 1;
  }
};

std::vector<fs::path> collect(const fs::path &path) {
  std::vector<fs::path> inputs;
  if (fs::is_directory(path)) {
    for (const auto &item : fs::directory_iterator(path)) {
      if (!item.is_regular_file() || item.is_symlink()) {
        throw std::invalid_argument("Unexpected corpus entry " + item.path().string());
      }
      inputs.push_back(item.path());
    }
  } else if (fs::is_regular_file(path)) {
    inputs.push_back(path);
  }
  if (inputs.empty()) {
    throw std::invalid_argument("Missing or empty corpus " + path.string());
  }
  std::sort(inputs.begin(), inputs.end());
  return inputs;
}
} // namespace

int main(int argc, char **argv) {
  try {
    const bool report = argc >= 4 && std::string_view(argv[2]) == "--report";
    const int first = report ? 4 : 2;
    if (argc <= first) {
      throw std::invalid_argument(
          "usage: nodo_fuzz_replay <target> [--report FILE] <file-or-directory>...");
    }
    const Target target = findTarget(argv[1]);
    Json rows = Json::array();
    std::size_t total = 0;
    for (int index = first; index < argc; ++index) {
      for (const auto &path : collect(argv[index])) {
        const auto length = fs::file_size(path);
        if (length > target.maxBytes) {
          throw std::invalid_argument("Input exceeds target budget " + path.string());
        }
        std::ifstream file(path, std::ios::binary);
        std::vector<std::uint8_t> bytes(length);
        if (!file || (length && !file.read(reinterpret_cast<char *>(bytes.data()), length)) ||
            file.peek() != std::char_traits<char>::eof() || file.bad()) {
          throw std::runtime_error("Cannot read " + path.string());
        }
        std::cerr << "replay " << path.string() << " (" << length << " bytes)" << std::endl;
        Trace trace;
        if (report) {
          nodo::fuzz::observer = &trace;
        }
        (void)target.run(bytes.data(), bytes.size());
        nodo::fuzz::observer = nullptr;
        ++total;
        if (report) {
          rows.push_back({{"corpus", index - first}, {"file", path.filename().string()},
                          {"sha256", nodo::crypto::sha256(bytes).toHex()},
                          {"size", length}, {"route", trace.selectors},
                          {"counts", trace.counts}, {"checks", trace.checks}});
        }
      }
    }
    if (report) {
      std::ofstream out(argv[3], std::ios::binary);
      out << Json{{"target", argv[1]}, {"max_bytes", target.maxBytes},
                  {"inputs", std::move(rows)}}.dump() << '\n';
      if (!out.flush()) {
        throw std::runtime_error("Cannot write replay report");
      }
    }
    std::cerr << "Replayed " << total << " inputs of " << argv[1] << ".\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Replay failed: " << error.what() << "\n";
    return 2;
  }
}
