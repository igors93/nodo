# Build

Run commands from the repository root. These instructions use a
single-configuration generator. [CMakeLists.txt](../../CMakeLists.txt)
reads the software version from [VERSION](../../VERSION). The [compatibility
table](../status.md#compatibility) identifies the separate wire and storage
versions.

## Prerequisites

- CMake and CTest 3.20 or later, Git and a build tool such as Make.
- A C11 compiler and a C++20 compiler with `unsigned __int128`. Configuration
  checks that the latter compiles. CI uses GCC and Clang on Linux,
  AppleClang on macOS and 64-bit MinGW GCC on Windows. MSVC is unsupported.
- OpenSSL 3 development headers and libcrypto. CMake looks for
  `OpenSSL::Crypto` with a `pkg-config` fallback. Finding an older
  libcrypto can still lead to missing headers such as `openssl/core_names.h`
  in the [key encryption service](../../src/crypto/KeyEncryptionService.cpp).
- External blst headers and library built for the same platform and
  toolchain. The [installer](../../scripts/install_blst.sh) requires Bash,
  Git and a C compiler. Fetching dependencies needs network access unless
  local copies are supplied.
- Python 3.10 or newer for the [documentation and vector checks](testing.md). The
  C++ build does not run those checks.

## Install blst on Unix-like systems

On Ubuntu, install `build-essential`, `cmake`, `git` and `libssl-dev`.
On macOS use the Xcode command line tools, CMake and Homebrew OpenSSL.

```bash
./scripts/install_blst.sh
export BLST_ROOT="$HOME/.nodo/deps/blst"
```

The installer checks the Git revision for blst v0.3.11, builds it in
a temporary directory and copies headers and a library outside the
repository. For a different prefix, set `BLST_INSTALL_PREFIX` before
installation and set `BLST_ROOT` to that location for configuration.
CMake also searches the default home prefix and system locations.

[Dependency configuration](../../cmake/NodoDependencies.cmake) checks
SHA-256 hashes of both `blst.h` and `blst_aux.h`. It locates the library
separately. Use the same release for all three files and preserve the
original header line endings.

## Unix-like build

For a Debug build with Make, the [Bash wrapper](../../scripts/cmake_build.sh)
uses `build/cmake` and defaults to one build job. Set `NODO_BUILD_JOBS`
to change the job count. On macOS with Homebrew, first set
`export OPENSSL_ROOT_DIR="$(brew --prefix openssl)"`.

```bash
./scripts/cmake_build.sh
./build/nodo --help
```

## Windows build

Use an MSYS2 MINGW64 shell with `git` and the `mingw-w64-x86_64-` packages
for `gcc`, `cmake`, `openssl` and `make`. The [Windows CI job](../../.github/workflows/ci.yml)
uses MinGW Makefiles. In this shell, install blst to a Windows-accessible
path and configure the same generator. The first command handles a CRLF
checkout of the Bash script and keeps Git from converting the pinned
blst headers when cloning.

```bash
tr -d '\r' < scripts/install_blst.sh | \
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=false \
  BLST_INSTALL_PREFIX=/c/nodo-deps/blst bash
cmake -S . -B build/cmake -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Debug -DBLST_ROOT=/c/nodo-deps/blst
cmake --build build/cmake --parallel 2
./build/nodo.exe --help
```

Alternatively, after installing blst, use PowerShell with the same MinGW
toolchain, CMake, Git and `mingw32-make` on `PATH`. The batch wrapper runs
a parallel Debug build and leaves generator selection to CMake. For a
standard MSYS2 installation and the prefix above, use

```powershell
$env:Path = "C:\msys64\mingw64\bin;$env:Path"
$env:CMAKE_GENERATOR = "MinGW Makefiles"
$env:BLST_ROOT = "C:\nodo-deps\blst"
.\scripts\cmake_build.bat
.\build\nodo.exe --help
```

Keep the MinGW runtime DLLs available on `PATH`. CMake tries to copy the
required toolchain and OpenSSL DLLs beside executables when it finds them.

## Direct CMake build

With a suitable generator selected and dependencies installed, the Linux
GCC Debug CI configuration uses warnings as errors. The wrappers leave
this option at its cached value, initially off.

```bash
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Debug -DNODO_WARNINGS_AS_ERRORS=ON
cmake --build build/cmake --parallel 2
```

A normal build includes the CLI, CTest runners, seed generator, fuzz replay
and V1 probe. Building only `--target nodo` skips the test tools. Run
[the tests](testing.md) before using the [CLI walkthrough](verified-commands.md).

## Offline configuration

Give the installer `BLST_SOURCE_DIR` pointing to a clean Git checkout at
the pinned commit, including its Git metadata. Provide local Asio and
nlohmann/json source trees matching the revision and release in
[NodoDependencies.cmake](../../cmake/NodoDependencies.cmake). The local
overrides bypass the downloads. Verify the local inputs separately.
Set `ASIO_SRC` to the tree containing `asio/include` and `JSON_SRC` to
the extracted release root with its `CMakeLists.txt`.

```bash
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Debug \
  -DNODO_ASIO_SOURCE_DIR="$ASIO_SRC" -DNODO_JSON_SOURCE_DIR="$JSON_SRC" \
  -DFETCHCONTENT_FULLY_DISCONNECTED=ON
cmake --build build/cmake --parallel 2
```

## Sanitized build

On Linux with Make and compiler sanitizer runtimes, the local wrapper
creates a separate Debug tree for AddressSanitizer and UndefinedBehaviorSanitizer.
Invoke it through Bash. It builds in parallel and leaves test execution
to CTest. The equivalent CI job uses `build/cmake-san` for its own tree.

```bash
bash scripts/cmake_build_sanitized.sh
ASAN_OPTIONS=halt_on_error=1:detect_leaks=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
ctest --test-dir build/cmake-sanitized --output-on-failure --parallel 1 --no-tests=error
```

## Clean build

CMake caches the generator and compiler in the configured directory.
Choose a fresh directory when switching toolchains. **All the
single-configuration trees above output the CLI to the same `build/nodo`
or `build/nodo.exe` path.** Keep one CLI build active per checkout or use
separate checkouts. A newer executable from another build can outlive an
incremental rebuild.

[clean.sh](../../scripts/clean.sh) and [clean.bat](../../scripts/clean.bat)
delete the entire `build` directory, including every build tree, downloaded
sources, test logs and anything else placed there. Keep node data and
private keys outside that directory. Save any required artifacts first.
