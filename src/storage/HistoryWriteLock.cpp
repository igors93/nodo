#include "storage/HistoryWriteLock.hpp"

#include <stdexcept>

namespace nodo::storage {

HistoryWriteLock::HistoryWriteLock(const std::filesystem::path &rootPath)
    : m_lock((rootPath.empty()
                  ? throw std::invalid_argument("Missing data directory for history lock.")
                  : rootPath / "history.write.lock"),
             "history", "Another operation is writing or recovering node history") {}

HistoryWriteLock::~HistoryWriteLock() noexcept = default;

} // namespace nodo::storage
