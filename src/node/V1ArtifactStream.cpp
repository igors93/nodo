#include "node/V1ArtifactStream.hpp"

#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/V1ValidationContext.hpp"
#include "storage/AtomicFile.hpp"

#include <fstream>
#include <limits>
#include <stdexcept>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace nodo::node {

namespace {
using Chain = V1ValidationContext;
using Bytes = Chain::Bytes;
using Encoding = serialization::V1EncodingPrimitives;

void appendFrame(std::string &log, const Bytes &frame) {
  for (int shift : {24, 16, 8, 0}) {
    log.push_back(static_cast<char>((frame.size() >> shift) & 255));
  }
  log.append(reinterpret_cast<const char *>(frame.data()), frame.size());
}

template <typename Consume>
void readFrames(std::istream &input, std::size_t limit, Consume consume) {
  if (!input) {
    throw std::runtime_error("Cannot open V1 stream");
  }
  while (input.peek() != std::char_traits<char>::eof()) {
    unsigned char length[4]{};
    if (!limit || !input.read(reinterpret_cast<char *>(length), sizeof(length))) {
      throw std::invalid_argument("Invalid V1 stream framing");
    }
    --limit;
    std::uint32_t size = 0;
    for (auto byte : length) {
      size = (size << 8) | byte;
    }
    // Captured network frames also carry the four-byte transport length.
    if (size < 8 || size > Encoding::maxObjectBytes(Encoding::Kind::NETWORK_ENVELOPE) + 4U) {
      throw std::invalid_argument("Invalid V1 frame size");
    }
    Bytes frame(size);
    if (!input.read(reinterpret_cast<char *>(frame.data()), size)) {
      throw std::invalid_argument("Truncated V1 frame");
    }
    consume(std::move(frame));
  }
  if (!input.eof() || input.bad()) {
    throw std::runtime_error("Failed to read V1 stream");
  }
}
} // namespace

std::vector<Bytes> readV1Frames(const std::filesystem::path &path, std::size_t maxFrames) {
  std::ifstream input(path, std::ios::binary);
  return readV1Frames(input, maxFrames);
}

std::vector<Bytes> readV1Frames(std::istream &input, std::size_t maxFrames) {
  std::vector<Bytes> frames;
  readFrames(input, maxFrames, [&](Bytes frame) { frames.push_back(std::move(frame)); });
  return frames;
}

struct V1ValidationContext::WriterLock {
  int descriptor = -1;

  explicit WriterLock(const std::filesystem::path &path) {
#ifdef _WIN32
    if (_wsopen_s(&descriptor, path.c_str(), _O_RDWR | _O_CREAT | _O_NOINHERIT,
                  _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0) {
      throw std::runtime_error("Cannot lock V1 data directory");
    }
#else
    descriptor = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (descriptor < 0 || ::flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
      if (descriptor >= 0) {
        ::close(descriptor);
      }
      throw std::runtime_error("Cannot lock V1 data directory");
    }
#endif
  }
  ~WriterLock() {
#ifdef _WIN32
    _close(descriptor);
#else
    ::close(descriptor);
#endif
  }
};

void FinalizedBlockStore::reload(Chain &chain, const std::filesystem::path &directory) {
  if (chain.nextHeight() != 1 || chain.m_lock || directory.empty()) {
    throw std::invalid_argument("V1 reload requires a fresh context");
  }
  const NodeDataDirectoryConfig development(directory);
  if (std::filesystem::exists(development.manifestPath()) ||
      std::filesystem::exists(development.storageSchemaVersionPath())) {
    throw std::invalid_argument("V1 verification requires a separate data directory");
  }
  std::filesystem::create_directories(directory);
  auto lock = std::make_shared<Chain::WriterLock>(directory / "writer.v1.lock");
  const auto path = directory / "history.v1";
  if (std::filesystem::is_symlink(path)) {
    throw std::invalid_argument("V1 history must be a local regular file");
  }
  if (std::filesystem::exists(path)) {
    if (!std::filesystem::is_regular_file(path)) {
      throw std::invalid_argument("Invalid V1 history file");
    }
    // Validate in isolation. A malformed tail must never install a prefix.
    Chain replay(chain.chainId(), chain.genesisHash(), chain.m_genesis.ruleSetHash,
                 Chain::Codec::encodeGenesis(chain.m_genesis));
    std::ifstream input(path, std::ios::binary);
    readFrames(input, std::numeric_limits<std::size_t>::max(), [&](const Bytes &bytes) {
      replay.apply(replay.checkArtifact(bytes));
      appendFrame(replay.m_log, bytes);
    });
    if (replay.m_log.empty()) {
      throw std::invalid_argument("Empty V1 history");
    }
    chain.m_state = std::move(replay.m_state);
    chain.m_root = replay.m_root;
    chain.m_headers = std::move(replay.m_headers);
    chain.m_sets = std::move(replay.m_sets);
    chain.m_log = std::move(replay.m_log);
  }
  chain.m_directory = std::filesystem::absolute(directory);
  chain.m_lock = std::move(lock);
}

bool V1ValidationContext::commit(const std::vector<Bytes> &batch) {
  if (m_storageFailed) {
    m_error = "Storage failure requires fresh V1 replay";
    return false;
  }
  if (batch.empty()) {
    m_error = "Empty artifact batch";
    return false;
  }
  auto initial = m_state;
  const auto root = m_root;
  const auto height = m_headers.size();
  const auto length = m_log.size();
  const auto previousEpoch = epoch(nextHeight());
  m_error.clear();
  try {
    for (const auto &bytes : batch) {
      apply(checkArtifact(bytes));
      if (m_lock) {
        appendFrame(m_log, bytes);
      }
    }
    if (m_lock) {
      // A directory sync error can follow a successful rename. In that
      // case only a new replay may determine the durable tip.
      m_storageFailed = true;
      storage::AtomicFile::writeTextFile(m_directory / "history.v1", m_log);
      m_storageFailed = false;
    }
    return true;
  } catch (const std::exception &error) {
    m_headers.resize(height);
    m_log.resize(length);
    // apply() adds a set when a boundary block executes. A later failure
    // in this batch must leave the same epoch available for a retry.
    m_sets.erase(m_sets.upper_bound(previousEpoch), m_sets.end());
    m_state = std::move(initial);
    m_root = root;
    m_error = error.what();
    return false;
  }
}

bool FinalizedBlockStore::persist(Chain &chain, const Bytes &artifact) {
  if (!chain.m_lock) {
    chain.m_error = "V1 persistence requires an attached directory";
    return false;
  }
  return chain.commit({artifact});
}

bool PersistentBlockStateSyncApplier::importFinalizedBatch(
    Chain &chain, const std::vector<Bytes> &artifacts) {
  return chain.commit(artifacts);
}

bool PersistentBlockStateSyncApplier::verifySnapshot(Chain &chain, const Bytes &page) {
  try {
    return chain.verifySnapshot(Chain::Codec::decodeStateSnapshot(page));
  } catch (const std::exception &) {
    return false;
  }
}

bool V1ValidationContext::sync(const std::vector<Bytes> &artifacts) {
  return PersistentBlockStateSyncApplier::importFinalizedBatch(*this, artifacts);
}

} // namespace nodo::node
