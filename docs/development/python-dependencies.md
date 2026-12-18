# Python tools and offline installation

The C++ node has no Python runtime dependency. The source preparation
and [documentation checks](../getting-started/testing.md#documentation-checks)
use the standard library. Extra developer tools have separate locks.
Each entry specifies an exact version and SHA-256 digests of accepted
PyPI wheels, including transitive dependencies.

| Lock | Purpose |
| --- | --- |
| [pip](../../tools/python/pip.lock) | Installer used inside the disposable environment |
| [vectors](../../tools/python/vectors.lock) | Ed25519 vector generation with cryptography and Unicode table generation with Unicode 16.0.0 |
| [diagnostics](../../tools/python/diagnostics.lock) | pytest and its dependencies for the [diagnostic tests](../../diagnostics/python/README.md) |
| [coverage](../../tools/python/coverage.lock) | gcovr and its dependencies. The coverage job selects the matching system gcov separately. |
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
without modifying the checkout. The separate [vector verifier](../../scripts/verify_v1_vectors.py)
uses only the standard library, including the interpreter's NFC checks.

The [diagnostics](../../diagnostics/python/README.md) can run directly
from source. To build the package separately after installing the
build lock, disable automatic build-environment downloads.

```bash
python -m pip --isolated --disable-pip-version-check wheel --no-index --no-deps --no-build-isolation --wheel-dir build/python-packages diagnostics/python
```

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
