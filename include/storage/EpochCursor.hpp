#pragma once

#include "crypto/Hash256.hpp"

namespace nodo::storage {

// The journal already persists the individual QCs and settlement records.
// Bind their ordered projection to the A/B tip without another copy of them.
struct EpochCursor {
  crypto::Hash256 parent;
  crypto::Hash256 digest;
  bool operator==(const EpochCursor &) const = default;
};

} // namespace nodo::storage
