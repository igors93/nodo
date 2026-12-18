#include "app/CommandLineSecretInput.hpp"

#include "../common/TestFramework.hpp"

#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

using nodo::app::readSecretLine;
using nodo::test::require;

namespace {

void testReadsLinesLikeGetline() {
    std::istringstream input("correct horse battery staple\nsecond line\nlast");

    require(readSecretLine(input).view() == "correct horse battery staple",
            "The first line was not read exactly.");
    require(readSecretLine(input).view() == "second line",
            "The second line was not read exactly.");
    require(readSecretLine(input).view() == "last",
            "A final line without a newline was lost.");
    require(readSecretLine(input).empty(), "Reading past the end returned data.");
}

void testKeepsCarriageReturnsAndLongInput() {
    // std::getline keeps '\r'; the secure reader must not change the password.
    std::istringstream crlf("windows-password\r\n");
    require(readSecretLine(crlf).view() == "windows-password\r",
            "The secure reader changed the bytes of a CRLF line.");

    const std::string longPassword(1000, 'p');
    std::istringstream longInput(longPassword + "\n");
    require(readSecretLine(longInput).view() == longPassword,
            "A long password was truncated.");

    std::istringstream empty("\n");
    require(readSecretLine(empty).empty(), "An empty line was not empty.");
}

} // namespace

int main() {
    try {
        testReadsLinesLikeGetline();
        testKeepsCarriageReturnsAndLongInput();
    } catch (const std::exception& error) {
        std::cerr << "CommandLineSecretInputTests failed: " << error.what() << "\n";
        return 1;
    }

    std::cout << "CommandLineSecretInputTests passed\n";
    return 0;
}
