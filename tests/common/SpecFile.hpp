#ifndef NODO_TESTS_COMMON_SPEC_FILE_HPP
#define NODO_TESTS_COMMON_SPEC_FILE_HPP

#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

namespace nodo::test {

// Never search the working directory or its parents for protocol fixtures.
inline std::string readSpecFile(const std::string &name) {
  const auto path = std::filesystem::path(NODO_TEST_SPEC_DIRECTORY) / name;
  std::ifstream file(path, std::ios::binary);
  if (!file.is_open()) {
    throw std::runtime_error("cannot open " + path.generic_string());
  }
  return std::string(std::istreambuf_iterator<char>(file),
                     std::istreambuf_iterator<char>());
}

} // namespace nodo::test

#endif
