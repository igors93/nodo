#pragma once

#include <cstdint>
#include <string>
#include <system_error>

namespace nodo::core {

// Reading an immutable child can fail during execution, long after opening
// its authenticated parent. Report this as local storage failure all the
// way to the certified-block barrier, even for a checksum mismatch.
class DomainPageError final : public std::system_error {
public:
  DomainPageError(std::uint64_t offset, const char *reason)
      : std::system_error(std::make_error_code(std::errc::io_error),
                          "Cannot load domain page at offset " + std::to_string(offset) +
                              ": " + reason) {}
};

} // namespace nodo::core
