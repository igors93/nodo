# Build

From the repository root use a clean, single-configuration CMake tree.
[CMakeLists.txt](../../CMakeLists.txt) reads the software version from
[VERSION](../../VERSION). See the separate [wire and storage versions](../status.md#compatibility).

## Prerequisites

- CMake and CTest 3.20 or later for local builds. The CI runner requires
  CTest 3.21 or later for JUnit output. Use a distribution with archive support
  for gzip, xz and, on Windows, zstd.
- A native C11 and C++20 toolchain with `unsigned __int128`, an assembler,
  archiver, linker and either Make or Ninja. CI uses GCC and Clang on Linux,
  AppleClang on macOS and MinGW GCC with UCRT on Windows. Cross-compiling
  is unsupported because configuration executes a cryptographic link probe.
- Python 3.10 or newer with its standard library and system CA certificates.
  Use CPython 3.12 for the optional [Python tools](../development/python-dependencies.md).
- Perl and GNU Make on Linux and macOS for the static OpenSSL build.
  See the [permitted system packages and provenance](../development/dependencies.md).

CMake verifies the [locked archives](../../cmake/dependencies.lock.json),
builds BLST from the exact source of the public headers and links static
libcrypto. A first configure fetches missing inputs over HTTPS unless
[offline mode](#offline-configuration) is selected. No system installation
of BLST, Asio, nlohmann/json or OpenSSL is used.

**Upgrading a checkout.** Select a fresh CMake build directory. Remove
legacy dependency overrides such as `BLST_ROOT` and `OPENSSL_ROOT_DIR`
from your environment and command line. The old blst installer and direct
source-tree overrides have been retired. Leave node data directories alone.

## Unix-like build

On Ubuntu use the native build toolchain, CMake, Python, Make and Perl.
On macOS use Xcode command line tools with CMake, Python and Perl.
For a Debug build with Make the [Bash wrapper](../../scripts/cmake_build.sh)
selects `build/cmake` and defaults to one build job. Set `NODO_BUILD_JOBS`
to change that count.

```bash
./scripts/cmake_build.sh
./build/nodo --help
```

## Windows build

Use x86-64 MinGW with the Universal CRT. With MSYS2 select **UCRT64**
and its GCC, CMake and Ninja packages. The older MSVCRT target and MSVC
are incompatible with the selected library or compiler requirements.
From PowerShell with Python available, for a standard MSYS2 installation
run

```powershell
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
$env:CMAKE_GENERATOR = "Ninja"
.\scripts\cmake_build.bat
.\build\nodo.exe --help
```

Keep the same environment for the test wrapper. The [Windows CI job](../../.github/workflows/ci.yml)
uses a preinstalled MinGW UCRT compiler and Ninja. The MinGW runtime
DLLs come from the compiler directory. The node no longer requires a
libcrypto DLL.

## Direct CMake build

With the toolchain selected, the Linux GCC Debug job uses warnings as
errors. The wrappers leave this option at its cached value, initially off.

```bash
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Debug -DNODO_WARNINGS_AS_ERRORS=ON
cmake --build build/cmake --parallel 2
```

A normal build includes the CLI, CTest runners, seed generator, fuzz replay
and V1 probe. Building only `--target nodo` skips the test tools. Run
[the tests](testing.md) before using the [CLI walkthrough](verified-commands.md).

## Reproduce a clean CI build

The [native CI runner](../../scripts/ci_native.py) requires a **new directory
outside the checkout** for each configuration. From the repository root,
choose unused sibling paths. Use `python` on Windows in the
[UCRT64 environment](#windows-build).

```bash
python3 scripts/ci_native.py --work ../nodo-debug --config Debug
python3 scripts/ci_native.py --work ../nodo-release --config Release
```

Both jobs enable `-Werror`, keep test assertions active, build grouped
test runners and check the CLI, vectors and [enabled suite](testing.md#run-all-c-tests).
Each workspace contains the CMake tree in `build`, the CLI in
`build/bin` and the inventories, JUnit results and build records in
`reports`. Use `--parallel 2` to limit concurrent build and test jobs.
With a [prepared cache](#offline-configuration), append
`--offline-cache build/archives` to each command. This disables dependency
downloads. The integration tests still require local network sockets.

## Offline configuration

Prepare the archives once on a connected host. The first command below
fetches both platform variants. For a single target use `--platform unix`
or `--platform windows`. Copy the archive directory alongside the same
trusted checkout on the offline host. The build machines must already
have the [system tools](../development/dependencies.md#system-packages).

```bash
python3 scripts/prepare_dependencies.py --cache build/archives --platform all
```

On the offline host, verify the selected files and build from an empty
configuration directory. Use `python` instead of `python3` on Windows.

```bash
python3 scripts/prepare_dependencies.py --cache build/archives --offline
cmake -S . -B build/cmake -DNODO_OFFLINE=ON -DNODO_DEPENDENCY_CACHE=build/archives -DCMAKE_BUILD_TYPE=Debug -DNODO_WARNINGS_AS_ERRORS=ON
cmake --build build/cmake --parallel 2
ctest --test-dir build/cmake --output-on-failure --no-tests=error
```

The cache path is resolved at configuration. Keep the archives available
for later builds. Missing files in offline mode or a SHA-256 mismatch
stop configuration. For legacy callers `FETCHCONTENT_FULLY_DISCONNECTED=ON`
also forbids downloads. A pre-existing unpacked source directory cannot
satisfy these checks. See [dependency tests](testing.md#dependency-checks)
for the isolated network test and reproducibility comparison.

## Sanitized build

On Linux with Make and compiler sanitizer runtimes, the local wrapper
creates a separate Debug tree for AddressSanitizer and UndefinedBehaviorSanitizer.
Invoke it through Bash. It builds in parallel and leaves test execution
to CTest. CI uses the [external runner](#reproduce-a-clean-ci-build)
with `--mode asan` and runs the suite serially.

```bash
bash scripts/cmake_build_sanitized.sh
ASAN_OPTIONS=halt_on_error=1:detect_leaks=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
ctest --test-dir build/cmake-sanitized --output-on-failure --parallel 1 --no-tests=error
```

## Clean build

CMake caches the generator and compiler in the configured directory.
Choose a fresh directory when switching toolchains or updating the dependency
lock or preparation scripts. Trees under the checkout share the default
CLI path `build/nodo` or `build/nodo.exe`. External trees default to
`bin/nodo` or `bin/nodo.exe` inside their own CMake build directory.
Use separate external trees or choose a distinct
`-DNODO_CLI_OUTPUT_DIRECTORY=/absolute/path` for each parallel build.
The [documentation checks](testing.md#documentation-checks) read the selected
output directory from the CMake cache.

[clean.sh](../../scripts/clean.sh) and [clean.bat](../../scripts/clean.bat)
delete the entire `build` directory, including every build tree, downloaded
sources, test logs and anything else placed there. Keep node data and
private keys outside that directory. Save any required artifacts first.
