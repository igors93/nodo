#ifndef NODO_STORAGE_ATOMIC_FILE_HPP
#define NODO_STORAGE_ATOMIC_FILE_HPP

#include "crypto/SecureMemory.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::storage {

class AtomicFile {
public:
    /*
     * Writes through an unbuffered stream: the bytes go from the caller's
     * buffer to the operating system without a stream-buffer copy, so a
     * caller that wipes its buffer (a key file) leaves no copy behind.
     */
    static void writeTextFile(
        const std::filesystem::path& path,
        std::string_view contents
    );

    // Publish deletion durably. If the name was absent, return false.
    static bool removeDurable(const std::filesystem::path& path);
    // Isolate an unpublished directory after an interrupted bootstrap.
    static void retireDirectory(const std::filesystem::path& path,
                                const std::filesystem::path& backup);
    static void syncParent(const std::filesystem::path& path);

    // Thread-local test observer. A test may throw or terminate its child
    // process at a particular boundary. There is no runtime configuration.
    using FaultHook = void (*)(std::string_view step, const std::filesystem::path& path);
    static void setFaultHookForTesting(FaultHook hook) noexcept;
    static void notifyFaultHookForTesting(std::string_view step,
                                          const std::filesystem::path& path);

    static std::string readTextFile(
        const std::filesystem::path& path
    );

    /*
     * Reads a file that holds secrets (a key file) straight into secure
     * memory through an unbuffered stream; the contents are wiped when the
     * returned buffer is released.
     */
    static crypto::SecureBuffer readSensitiveFile(
        const std::filesystem::path& path
    );

    static bool isTemporaryWriteFile(
        const std::filesystem::path& path
    );

    static std::vector<std::filesystem::path> listTemporaryWriteFiles(
        const std::filesystem::path& directory
    );

    static std::size_t removeTemporaryWriteFiles(
        const std::filesystem::path& directory
    );

private:
    static std::filesystem::path makeTemporaryPath(
        const std::filesystem::path& path
    );
};

} // namespace nodo::storage

#endif
