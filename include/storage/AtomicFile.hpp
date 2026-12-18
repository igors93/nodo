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
