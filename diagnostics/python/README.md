# Nodo Python diagnostics

Use Python 3.10 or newer, a configured [CMake build](../../docs/getting-started/build.md)
and the development CLI. The relative paths below assume the repository root.
From elsewhere use absolute paths to the scripts and tests. The examples
use `python` for the active interpreter. Use `python3` where appropriate.
Install the [locked diagnostic tools](../../docs/development/python-dependencies.md)
for the first command. The scenario and CTest scripts load the package
from this checkout and otherwise use the standard library.

## Run the checks

In Bash or PowerShell, run

```bash
python -m pytest diagnostics/python/tests -q
python diagnostics/python/run_scenarios.py
python diagnostics/python/run_failed_tests_diagnostics.py
```

For external builds, set `NODO_BIN` to the absolute path of the CLI
and `NODO_CTEST_BUILD_DIR` to the directory containing
`CTestTestfile.cmake` before running the commands. Both overrides take
precedence over local build discovery. Use the same build for both.
The [module coverage job](../../docs/development/python-dependencies.md#module-coverage)
sets these variables and runs all three checks.

| Command | What it checks |
| --- | --- |
| `pytest` | Python helpers and the diagnostic harness. |
| [run_scenarios.py](run_scenarios.py) | CLI scenarios covering initialization, networks, keys, invalid inputs, manifest changes, reload and audit. These tests create and modify disposable data. |
| [run_failed_tests_diagnostics.py](run_failed_tests_diagnostics.py) | Reruns the tests in CTest's last failure log or the [default focused set](src/nodo_diag/ctest_runner.py) when no failures are listed. Also searches local artifacts and compares source fields heuristically. |

The two scripts write timestamped Markdown and JSON reports under
`diagnostics/reports/` or the directory specified by
`NODO_DIAGNOSTICS_DIR`. Review the console output for failed subtests.
Inspect reports for local paths, fixture contents and command output before
sharing them. Source comparisons cannot establish codec compatibility.

Run the [CTest suite and documented commands](../../docs/getting-started/testing.md)
separately. The documentation check reads the examples from Markdown,
starts real daemons and checks the on-disk schema and network version.
