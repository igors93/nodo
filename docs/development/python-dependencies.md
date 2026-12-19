# Python tools and offline installation

The C++ node has no Python runtime dependency. The source preparation
and [documentation checks](../getting-started/testing.md#documentation-checks)
use the standard library. Extra developer tools have separate locks.
Each entry specifies an exact version and SHA-256 digests of accepted
PyPI wheels, including transitive dependencies.

| Lock | Purpose |
| --- | --- |
| [pip](../../tools/python/pip.lock) | Installer used inside the disposable environment |
| [vectors](../../tools/python/vectors.lock) | Ed25519 generation with cryptography, runtime BLS12-381 signing and verification with py-ecc, and Unicode table generation with Unicode 16.0.0 |
| [diagnostics](../../tools/python/diagnostics.lock) | pytest and its dependencies for the [diagnostic tests](../../diagnostics/python/README.md) |
| [coverage](../../tools/python/coverage.lock) | gcovr, coverage.py and their dependencies. The coverage job selects the matching system gcov separately. |
| [build](../../tools/python/build.lock) | Optional wheel build of the local diagnostic package, matching [pyproject.toml](../../diagnostics/python/pyproject.toml) |

Use standard CPython 3.12 with its system-provided `venv` and bootstrap pip.
The locks include wheels for glibc Linux x86-64, Windows x64 and macOS
Apple silicon. Use the same OS, CPU, Python ABI and compatible system
libraries for download and installation. An unsupported platform or
missing wheel should fail. Never fall back to an unverified source build.

## Prepare the wheel directory

From the repository root on a connected machine, use a fresh directory
for this lock revision. For a smaller bundle, keep `pip.lock` and only
the groups you intend to install. Each lock enables hash checking and
wheel-only resolution.

```bash
python -m pip --isolated --disable-pip-version-check download --dest build/python-wheels -r tools/python/pip.lock -r tools/python/vectors.lock -r tools/python/coverage.lock -r tools/python/diagnostics.lock -r tools/python/build.lock
```

Transfer the directory with the matching checkout. Preserve a copy
outside `build/` before running the clean scripts.

## Install without an index

Create a fresh environment. In Bash run the following commands.

```bash
python -m venv build/python-tools
source build/python-tools/bin/activate
```

On Windows use `python -m venv build/python-tools` and
`.\build\python-tools\Scripts\Activate.ps1` in PowerShell. If your shell
does not allow activation, use the environment's Python executable
explicitly for every command below.

```bash
python -m pip --isolated --disable-pip-version-check install --no-index --find-links build/python-wheels --force-reinstall -r tools/python/pip.lock
python -m pip --isolated --disable-pip-version-check install --no-index --find-links build/python-wheels --force-reinstall --report build/python-install.json -r tools/python/vectors.lock -r tools/python/coverage.lock -r tools/python/diagnostics.lock -r tools/python/build.lock
python -m pip check
python scripts/test_python_dependencies.py
python scripts/generate_unicode_nfc_data.py --check
```

The install report lists selected wheel URLs, hashes, versions and the
environment. Preserve it alongside the lock revision. Reinstallation
forces pip to check the wheel bytes even if an existing version matches.
[The lock tests](../../scripts/test_python_dependencies.py) also offer
pip a substituted wheel under the expected filename in a temporary
directory and require rejection for the hash mismatch.

The [Unicode generator](../../scripts/generate_unicode_nfc_data.py)
uses the standard database when it matches Unicode 16.0.0 and otherwise
requires the matching unicodedata2 wheel. It checks the generated table's
SHA-256 before writing. With `--check` it compares the committed table
without modifying the checkout. The [V1 vector verifier](../../scripts/verify_v1_vectors.py)
uses only the standard library, including the interpreter's NFC checks.
The [runtime profile generator](../../scripts/generate_runtime_profile_vectors.py)
uses py-ecc to check the proof of possession, vote, proposal and aggregate
signatures independently of BLST. Run
`python scripts/generate_runtime_profile_vectors.py --check` in the locked
environment to verify the [published bytes](../spec/runtime-profile-vectors.json).

The [diagnostics](../../diagnostics/python/README.md) can run directly
from source. To build the package separately after installing the
build lock, disable automatic build-environment downloads.

```bash
python -m pip --isolated --disable-pip-version-check wheel --no-index --no-deps --no-build-isolation --wheel-dir build/python-packages diagnostics/python
```

## Module coverage

On Ubuntu 24.04 use GCC 13, matching gcov 13 and the CPython 3.12
environment above with the coverage and diagnostics locks. Start with a
new external directory. From the repository root in Bash run

```bash
work="$(mktemp -d)/nodo"
CC=gcc-13 CXX=g++-13 python scripts/ci_native.py --mode coverage --work "$work"
python scripts/test_module_coverage.py
python scripts/module_coverage.py --build-dir "$work/build" --nodo "$work/build/bin/nodo" --output "$work/reports/coverage" --gcov gcov-13
```

The [native driver](../../scripts/ci_native.py) builds all targets with
`NODO_COVERAGE=ON` and runs the full CTest suite. The
[report command](../../scripts/module_coverage.py) runs pytest, the CLI
scenarios and the focused CTest diagnostics from an unrelated directory.
It directs them to the selected build and CLI. The instrumented node
contributes native execution counts during the Python checks, so gcovr
runs last. Do not reuse the report directory or merge counters from
different builds.

- `native.json` and `native.xml` contain the gcovr file summary and
  Cobertura report for production C/C++ code, including instrumented
  headers. Executable header lines count toward their owning source
  directory. Nested modules such as `node/consensus` remain separate.
- `python.json` and `python.xml` contain coverage.py results for the
  diagnostics package and both entry points. The test cases themselves
  do not count towards diagnostic coverage.
- `modules.json` and `modules.md` aggregate executed and total line and
  branch counts. The report includes files with no hits. Missing source
  units, absent Python modules, empty execution data and skipped CLI
  scenarios fail the job. A dash indicates no measurable lines or branches.
  Native and Python branch counts use their respective tools' definitions.
- `pytest.xml` and the [diagnostic reports](../../diagnostics/python/README.md)
  accompany the coverage reports.

## Update a lock

Review the chosen release, its wheel filenames and declared dependencies
for each supported platform. Compare the downloaded files' SHA-256 hashes
with the digests in the version-specific PyPI release metadata. Update
all affected groups together, including the diagnostic build metadata
when changing packaging tools. Check the diff for added packages,
platform markers and hashes. Repeat the offline installation and run
the relevant [tests and vector comparisons](../getting-started/testing.md).
Changing the Unicode database also requires a review of the affected
protocol bytes and the committed table digest.
