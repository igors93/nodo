#ifndef NODO_NODE_V1_ARTIFACT_STREAM_HPP
#define NODO_NODE_V1_ARTIFACT_STREAM_HPP

#include <filesystem>
#include <iosfwd>
#include <vector>

namespace nodo::node {

inline bool hasV1History(const std::filesystem::path &root) {
  return std::filesystem::exists(root / "writer.v1.lock") ||
         std::filesystem::exists(root / "history.v1") ||
         std::filesystem::exists(root / "history.v1.pending");
}

// A local sequence of u32 big-endian lengths and complete canonical objects.
// No trust is associated with the file framing.
std::vector<std::vector<unsigned char>>
readV1Frames(const std::filesystem::path &path, std::size_t maxFrames);
std::vector<std::vector<unsigned char>>
readV1Frames(std::istream &input, std::size_t maxFrames);

} // namespace nodo::node
#endif
