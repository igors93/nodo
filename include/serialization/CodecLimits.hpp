#pragma once

#include <cstddef>

namespace nodo::serialization {
// Single canonical object or row. Framed containers enforce their own
// aggregate bound separately from this per-object budget.
inline constexpr std::size_t kMaxObjectBytes = 16U * 1024U * 1024U;
} // namespace nodo::serialization
