# Dependency integrity and reproducibility

Trust starts with a reviewed checkout and the platform toolchain. Inspect
changes to the locks, verification scripts and CI together. Use a private
build directory. An archive cache from another machine is acceptable after
verification. Never reuse another machine's configured CMake tree, build
rules, object files or generated reports as trusted inputs.

## Native inputs

[dependencies.lock.json](../../cmake/dependencies.lock.json) records each URL,
archive root, platform and SHA-256. GitHub release asset names are locators.
Only the pinned bytes are accepted, even if a release asset is replaced.
The current build consumes these inputs.

| Input | Source and use |
| --- | --- |
| Standalone Asio | [Git revision](https://github.com/chriskohlhoff/asio/commit/12e0ce9e0500bf0f247dbd1ae894272656456079), headers under `asio/include`, `ASIO_STANDALONE` |
| nlohmann/json | [3.12.0](https://github.com/nlohmann/json/releases/tag/v3.12.0), multi-header tree with implicit conversions disabled |
| BLST | [Supranational revision](https://github.com/supranational/blst/commit/3dd0f804b1819e5d03fb22ca2e6fac105932043a) corresponding to v0.3.11, static library and two public headers |
| OpenSSL on Linux and macOS | [3.5.10 release](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10), static libcrypto and generated headers from the same source build |
| OpenSSL on Windows | [MSYS2 UCRT64 package](https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-openssl-3.6.5-1-any.pkg.tar.zst), version 3.6.5-1, headers and static libcrypto from the same package |

The Windows archive was checked against the MSYS2 detached signature with
key fingerprint `5F944B027F7FE2091985AA2EFA11531AA0AA7F57`. The Unix
source digest comes from the [OpenSSL release checksum](https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz.sha256).
The automated check uses the reviewed SHA-256 entries. Updating either
platform requires reviewing upstream provenance and checking both sets of
cryptographic tests and vectors. Keep the upstream licenses and notices with
any redistributed artifacts.

## Configuration and build

1. [Prepare the cache](../getting-started/build.md#offline-configuration).
   The [downloader](../../scripts/prepare_dependencies.py) verifies existing
   archives on every invocation. It downloads a missing file to a temporary
   directory before publishing it. A wrong digest fails even online.
2. [CMake](../../cmake/NodoDependencies.cmake) rejects external BLST and
   OpenSSL paths and unverified source overrides. Clear `CPATH`,
   `C_INCLUDE_PATH` and `CPLUS_INCLUDE_PATH` before configuring and
   building. Avoid injecting headers with `-I`, `-isystem` or `-include`
   in compiler flags. These can precede the verified headers. The
   [builder](../../scripts/build_dependencies.py) copies the selected archives
   to a private workspace, rechecks the bytes and extracts them with CMake.
   It never runs a CMake project from an arbitrary dependency tree.
3. BLST's `bindings/blst.h`, `bindings/blst_aux.h`, `src/server.c` and
   `build/assembly.S` come from one verified extraction. The C compiler
   builds both translation units with `__BLST_PORTABLE__` and a fixed
   optimization level. The archiver receives only those two object files.
   Neither host CPU detection nor a library search selects the implementation.
4. A [native link probe](../../cmake/DependencyProbe.c) uses those precise
   include paths and static libraries. It derives a BLS key and checks group
   membership, compares the OpenSSL library and header versions and fetches
   Argon2id. Failure aborts configuration. The probe supplements provenance
   checks. An API-compatible library alone cannot substitute for the locked input.
5. CMake records the resulting fingerprint in the private CMake cache.
   Reconfiguration and the `nodo_verify_dependencies` build prerequisite
   verify the original archives, staged file names and bytes, library hashes,
   preparation scripts, tool hashes and local report. Build-time checks
   always run offline. A mismatch requires investigation and a clean build.
   Keep lock updates separate from generated output. Never edit the stored
   fingerprint to accept mismatching files.

## System packages

System packages form the host trust boundary. Provision them through the
platform's authenticated package or image service before going offline.
CMake never installs them. The supported native families are Linux x86-64,
macOS with AppleClang, and Windows x86-64 MinGW UCRT. Other native builds
require the same primitives and are outside the CI matrix.

| Platform | Permitted build and CI facilities |
| --- | --- |
| All | OS kernel, SDK, C/C++ runtimes, headers, assembler, linker, archiver, TLS root certificates, Git, CMake/CTest, Make or Ninja, Python 3.10+ standard library. CPython 3.12 with venv and bootstrap pip for [locked optional tools](python-dependencies.md). |
| Ubuntu 24.04 | build-essential, GCC/G++ 13, binutils, libc6-dev, Make, Perl, GCC gcov 13 and sanitizers. Clang 18, its runtime, sanitizers and libFuzzer for the Clang jobs. Bash, coreutils, curl, tar, gzip, xz, util-linux and sudo for CI setup and network isolation. The formal verification job uses the preinstalled Java 21 runtime. |
| macOS 15 | Xcode and command line tools including AppleClang, platform SDK, Make, Perl, Bash and shasum. |
| Windows 2025 CI or local Windows | Native MinGW UCRT64 GCC/G++, binutils, Ninja, PowerShell and the compiler's libstdc++, libgcc and winpthreads DLLs. The UCRT target is checked at configure time. |

[System tool selection](../../cmake/NodoSystemTools.cmake) hashes CMake,
CTest, the build program, compilers, archiver, ranlib, linker, Python and
the platform-specific Make/Perl or runtime DLLs. A first trusted configure
emits `system-tools.sha256` and prints the SHA-256 of that file. Subsequent
configures enforce the recorded fingerprint. To require an approved
toolchain on a new build tree, set `TOOLS_SHA` to the digest from a reviewed
build using the same generator and pass it at first configure.

```bash
cmake -S . -B build/reproduce -DNODO_OFFLINE=ON -DNODO_DEPENDENCY_CACHE=build/archives -DNODO_SYSTEM_TOOLS_SHA256="$TOOLS_SHA" -DNODO_CLI_OUTPUT_DIRECTORY=build/reproduce/bin
cmake --build build/reproduce --target nodo --parallel 2
```

The fingerprint detects changes to these files. It cannot authenticate
the first host or the entire SDK. Hosted runner labels select OS families.
Their installed package revisions can change. Record the runner image ID,
system package versions, compiler paths and options, source revision, generator,
`system-tools.sha256` and `dependency-provenance.json` for each comparison.
The JSON records archive identities, verification recipe, tool paths, tool
digests, static libraries and staged tree digest.

## CI and verification scope

[CI](../../.github/workflows/ci.yml) uses full commit IDs for all external
Actions and records the build inputs in per-job artifacts. It builds cppcheck
from a pinned, SHA-256-verified source archive. Python tools and transitive
wheels use [hash locks](python-dependencies.md). The fuzz cache contains
untrusted corpus inputs only. [Declaration checks](../../scripts/check_dependency_pins.py)
reject floating action references and unexpected native input declarations.

The [TLA+ Tools lock](../../tools/tlc.lock.json) records the 1.8.0 release
asset, source revision and SHA-256. The
[TLC runner](../../scripts/check_v1_models.py) uses a private copy and
checks the digest and embedded revision before starting Java. The CI job
records the Java version and hashes the launcher and runtime modules.
For an offline run, provision Java 21 and the locked JAR, then run
`python scripts/check_v1_models.py --jar /path/to/tla2tools.jar --output build/model-report`
from the checkout root with a fresh output directory. The node build has
no Java dependency. See [ADR 0015](../spec/adr-0015-consensus-formal-model.md)
for model boundaries and how to read the evidence.

The Linux offline job prepares the archives, then uses a network namespace
with only loopback and drops privileges. The [test script](../../scripts/test_dependencies.py)
runs the negative controls and builds the CLI twice in distinct clean CMake
trees against one toolchain. It checks that the staged trees, tools and
provenance reports agree, then compares the two static libraries and CLI
byte for byte by SHA-256 and runs the local signed-block workflow. The test
uses Debug with debug symbols disabled. The build maps source and build
paths, uses a fixed epoch for dependency compilation, disables PE linker
timestamps and suppresses the Mach-O UUID.

Use the exact same compiler paths for both builds. OpenSSL embeds its
compiler invocation, so even two names for one compiler such as
`/usr/bin/cc` and `/usr/bin/gcc-13` can yield different library bytes.
This comparison is scoped to equal inputs on one host. It does not promise
identical binaries across operating systems, SDKs, compilers or build flags.
The broader matrix in [0.12 and release requirements in 8.5](../roadmap.md)
still require independent evidence, including release reproducibility,
signed artifacts, an SBOM and deployment and migration work.
