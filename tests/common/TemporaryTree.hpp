#pragma once

#include <filesystem>

namespace nodo::test {

// A short fixture root can contain bootstrap/<id>/.../<hash>.page
// beyond MAX_PATH. MinGW can loop in remove_all on those descendants.
// Use extended paths only for recursive cleanup, keeping real CLI paths.
inline std::filesystem::path temporaryTreeCleanupPath(const std::filesystem::path &path) {
#ifdef _WIN32
  const auto full = std::filesystem::absolute(path).lexically_normal().make_preferred().native();
  if (full.starts_with(LR"(\\?\)") || full.starts_with(LR"(\\.\)")) return full;
  if (full.starts_with(LR"(\\)")) return LR"(\\?\UNC\)" + full.substr(2);
  return LR"(\\?\)" + full;
#else
  return path;
#endif
}

} // namespace nodo::test
