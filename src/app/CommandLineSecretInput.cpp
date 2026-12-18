#include "app/CommandLineSecretInput.hpp"

#include <cstdlib>
#include <iostream>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace nodo::app {

crypto::SecureBuffer readSecretLine(std::istream& input) {
    crypto::SecureBuffer line;
    // A typical passphrase fits without reallocation; growth beyond it is
    // still safe, since the secure allocator wipes every block it releases.
    line.reserve(256);

    char character = '\0';
    while (input.get(character) && character != '\n') {
        line.push_back(static_cast<unsigned char>(character));
    }
    crypto::secureWipe(&character, sizeof(character));
    return line;
}

crypto::SecureBuffer readPasswordNoEcho(const std::string& prompt) {
    std::cout << prompt;
    std::cout.flush();

#ifdef _WIN32
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(hStdin, &mode);
    SetConsoleMode(hStdin, mode & (~ENABLE_ECHO_INPUT));

    crypto::SecureBuffer password = readSecretLine(std::cin);

    SetConsoleMode(hStdin, mode);
#else
    termios oldt;
    tcgetattr(STDIN_FILENO, &oldt);
    termios newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    crypto::SecureBuffer password = readSecretLine(std::cin);

    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif

    std::cout << "\n";
    return password;
}

crypto::SecureBuffer passwordFromEnvironmentOrPrompt(const std::string& prompt) {
    const char* environmentValue = std::getenv("NODO_KEY_PASSWORD");
    if (environmentValue != nullptr && environmentValue[0] != '\0') {
        return crypto::SecureBuffer::copyOf(std::string_view(environmentValue));
    }
    return readPasswordNoEcho(prompt);
}

crypto::KeyStoreLoadResult loadKeyWithPrompt(
    const std::filesystem::path& keysDir,
    const std::string& keyId
) {
    const crypto::KeyStoreLoadResult metaLoad =
        crypto::KeyStore::loadKey(keysDir, keyId, {}, true);

    if (metaLoad.status() != crypto::KeyStoreStatus::OK) {
        return metaLoad;
    }

    if (metaLoad.metadata().encryptionLevel() ==
        crypto::KeyEncryptionLevel::PLAINTEXT) {
        return crypto::KeyStore::loadKey(keysDir, keyId);
    }

    const crypto::SecureBuffer password = passwordFromEnvironmentOrPrompt(
        "Enter password for key '" + keyId + "': ");

    return crypto::KeyStore::loadKey(keysDir, keyId, password.view());
}

} // namespace nodo::app
