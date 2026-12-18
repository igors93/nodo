#ifndef NODO_TESTS_COMMON_VECTOR_FILE_HPP
#define NODO_TESTS_COMMON_VECTOR_FILE_HPP

#include "TestFramework.hpp"

#include "crypto/Hex.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace nodo::test {

using Bytes = std::vector<unsigned char>;

// The vector file is an object of arrays of flat objects whose values are
// strings, unsigned integers or arrays of strings. This reads just that shape.
struct VectorRecord {
  std::map<std::string, std::string> scalars;
  std::map<std::string, std::vector<std::string>> lists;

  const std::string &text(const std::string &name) const {
    const auto found = scalars.find(name);
    require(found != scalars.end(), "missing vector field " + name);
    return found->second;
  }
  std::uint64_t number(const std::string &name) const {
    return std::stoull(text(name));
  }
  Bytes bytes(const std::string &name) const {
    const std::string &hex = text(name);
    return hex.empty() ? Bytes{} : crypto::hexDecode(hex);
  }
  template <typename Array> Array array(const std::string &name) const {
    const Bytes raw = bytes(name);
    Array result{};
    require(raw.size() == result.size(), "wrong vector field size " + name);
    std::copy(raw.begin(), raw.end(), result.begin());
    return result;
  }
};

class VectorFile {
public:
  explicit VectorFile(std::string text) : m_text(std::move(text)) {
    expect('{');
    do {
      const std::string section = string();
      expect(':');
      if (peek() == '[') {
        records(m_sections[section]);
      } else {
        (void)scalar();
      }
    } while (next(','));
    expect('}');
  }

  const std::vector<VectorRecord> &section(const std::string &name,
                                     std::size_t expectedCount) const {
    const auto found = m_sections.find(name);
    require(found != m_sections.end() && found->second.size() == expectedCount,
            "unexpected number of vectors in " + name);
    return found->second;
  }

private:
  std::string m_text;
  std::size_t m_at = 0;
  std::map<std::string, std::vector<VectorRecord>> m_sections;

  char peek() {
    m_at = m_text.find_first_not_of(" \r\n", m_at);
    require(m_at != std::string::npos, "vector file ends early");
    return m_text[m_at];
  }
  bool next(char expected) {
    if (peek() != expected) {
      return false;
    }
    ++m_at;
    return true;
  }
  void expect(char expected) {
    require(next(expected),
            std::string("vector file expects '") + expected + "'");
  }
  std::string string() {
    expect('"');
    const std::size_t end = m_text.find('"', m_at);
    require(end != std::string::npos, "unterminated vector string");
    const std::string value = m_text.substr(m_at, end - m_at);
    require(value.find('\\') == std::string::npos, "escaped vector string");
    m_at = end + 1;
    return value;
  }
  std::string scalar() {
    if (peek() == '"') {
      return string();
    }
    const std::size_t end = m_text.find_first_not_of("0123456789", m_at);
    require(end > m_at, "unsupported vector value");
    const std::string value = m_text.substr(m_at, end - m_at);
    m_at = end;
    return value;
  }
  void records(std::vector<VectorRecord> &out) {
    expect('[');
    do {
      VectorRecord record;
      expect('{');
      do {
        const std::string name = string();
        expect(':');
        if (next('[')) {
          auto &values = record.lists[name];
          while (!next(']')) {
            values.push_back(string());
            (void)next(',');
          }
        } else {
          record.scalars[name] = scalar();
        }
      } while (next(','));
      expect('}');
      out.push_back(std::move(record));
    } while (next(','));
    expect(']');
  }
};

inline std::string readSpecFile(const std::string &name) {
  std::filesystem::path prefix;
  for (int depth = 0; depth < 6; ++depth, prefix /= "..") {
    std::ifstream file(prefix / "docs" / "spec" / name, std::ios::binary);
    if (file.is_open()) {
      return std::string(std::istreambuf_iterator<char>(file),
                         std::istreambuf_iterator<char>());
    }
  }
  throw std::runtime_error("cannot find docs/spec/" + name);
}

} // namespace nodo::test

#endif
