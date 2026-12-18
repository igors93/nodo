#ifndef NODO_APP_COMMAND_LINE_SECRET_INPUT_HPP
#define NODO_APP_COMMAND_LINE_SECRET_INPUT_HPP

#include "crypto/KeyStore.hpp"
#include "crypto/SecureMemory.hpp"

#include <filesystem>
#include <istream>
#include <string>

namespace nodo::app {

/*
 * Password input for the CLI (roadmap 2.9). Passwords are read straight into
 * secure memory, never into a std::string, and are wiped when released.
 */

/*
 * Reads one line (without its '\n') from `input` into secure memory, one
 * character at a time so no growing std::string leaves copies behind.
 */
crypto::SecureBuffer readSecretLine(std::istream& input);

/* Prompts on standard output and reads one line from standard input without echo. */
crypto::SecureBuffer readPasswordNoEcho(const std::string& prompt);

/* NODO_KEY_PASSWORD when it is set and non-empty, otherwise a no-echo prompt. */
crypto::SecureBuffer passwordFromEnvironmentOrPrompt(const std::string& prompt);

/*
 * Loads a key, asking for its password only when the key file is encrypted.
 */
crypto::KeyStoreLoadResult loadKeyWithPrompt(
    const std::filesystem::path& keysDir,
    const std::string& keyId
);

} // namespace nodo::app

#endif
