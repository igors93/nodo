#include "FuzzSupport.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>
#include <vector>

// CMake compiles every fuzz target with its entry point renamed to
// nodo_fuzz_<target>, so one executable replays all of them. A target missing
// from this list, or from CMakeLists.txt, is a link error or an unknown name.
#define NODO_FUZZ_TARGETS(X)                                                   \
  X(transaction)                                                               \
  X(block)                                                                     \
  X(vote)                                                                      \
  X(quorum_certificate)                                                        \
  X(network_message)                                                           \
  X(encrypted_frame)                                                           \
  X(genesis)                                                                   \
  X(snapshot)                                                                  \
  X(history)                                                                   \
  X(json_rpc)

#define NODO_DECLARE(name)                                                     \
  extern "C" int nodo_fuzz_##name(const std::uint8_t *, std::size_t);
NODO_FUZZ_TARGETS(NODO_DECLARE)

namespace {

using Target = int (*)(const std::uint8_t *, std::size_t);

Target findTarget(std::string_view name) {
#define NODO_MATCH(target)                                                     \
  if (name == #target) {                                                       \
    return nodo_fuzz_##target;                                                 \
  }
  NODO_FUZZ_TARGETS(NODO_MATCH)
  return nullptr;
}

} // namespace

// Runs one fuzz target over files and directories without libFuzzer, so every
// compiler and platform replays the seeds and the regression inputs in CTest.
// A missing path is an error: an empty replay must not look like a pass.
int main(int argc, char **argv) {
  if (argc < 3) {
    std::cerr << "usage: nodo_fuzz_replay <target> <file-or-directory>...\n";
    return 2;
  }
  const Target target = findTarget(argv[1]);
  if (target == nullptr) {
    std::cerr << "Unknown fuzz target: " << argv[1] << "\n";
    return 2;
  }

  std::vector<std::filesystem::path> inputs;
  for (int index = 2; index < argc; ++index) {
    const std::filesystem::path path(argv[index]);
    if (std::filesystem::is_directory(path)) {
      for (const auto &entry : std::filesystem::directory_iterator(path)) {
        if (entry.is_regular_file()) {
          inputs.push_back(entry.path());
        }
      }
    } else if (std::filesystem::is_regular_file(path)) {
      inputs.push_back(path);
    } else {
      std::cerr << "Missing fuzz input: " << path.string() << "\n";
      return 2;
    }
  }
  if (inputs.empty()) {
    std::cerr << "No fuzz inputs to replay.\n";
    return 2;
  }
  std::sort(inputs.begin(), inputs.end());

  for (const std::filesystem::path &path : inputs) {
    std::ifstream file(path, std::ios::binary);
    const std::vector<char> raw((std::istreambuf_iterator<char>(file)),
                                std::istreambuf_iterator<char>());
    if (!file.is_open() || file.bad()) {
      std::cerr << "Unreadable fuzz input: " << path.string() << "\n";
      return 2;
    }
    // Printed before the run, so a crash names its input.
    std::cerr << "replay " << path.string() << " (" << raw.size()
              << " bytes)" << std::endl;
    const std::vector<std::uint8_t> bytes(raw.begin(), raw.end());
    (void)target(bytes.data(), bytes.size());
  }
  std::cerr << "Replayed " << inputs.size() << " inputs of " << argv[1]
            << ".\n";
  return 0;
}
