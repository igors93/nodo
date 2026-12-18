# Nodo Python diagnostics

Use Python 3.10 or newer, a configured [CMake build](../../docs/getting-started/build.md)
and the development CLI. Run from the repository root. The commands below
use `python` for the active interpreter. Use `python3` where appropriate.
Install the [locked diagnostic tools](../../docs/development/python-dependencies.md)
for the first command. The two scenario and CTest scripts only need
the standard library and the local package on the import path.

## Run the checks

In Bash, use

```bash
export PYTHONPATH=diagnostics/python/src
python -m pytest diagnostics/python/tests -q
python diagnostics/python/run_scenarios.py
python diagnostics/python/run_failed_tests_diagnostics.py
```

In PowerShell, set `$env:PYTHONPATH = "diagnostics/python/src"` before
the same three Python commands. The package is already in the repository.
Set `NODO_BIN` to an absolute executable path if more than one build
exists. The [CLI runner](src/nodo_diag/cli_runner.py) checks that override
before looking in build directories.

| Command | What it checks |
| --- | --- |
| `pytest` | Python helpers and the diagnostic harness. |
| [run_scenarios.py](run_scenarios.py) | CLI scenarios covering initialization, networks, keys, invalid inputs, manifest changes, reload and audit. These tests create and modify disposable data. |
| [run_failed_tests_diagnostics.py](run_failed_tests_diagnostics.py) | Reruns the tests in CTest's last failure log or the [default focused set](src/nodo_diag/ctest_runner.py) when no failures are listed. Also searches local artifacts and compares source fields heuristically. |

The two scripts write timestamped Markdown and JSON reports under
`diagnostics/reports/`. Review the console output for failed subtests.
Inspect reports for local paths, fixture contents and command output before
sharing them. Source comparisons cannot establish codec compatibility.

Run the [CTest suite and documented commands](../../docs/getting-started/testing.md)
separately. The documentation check reads the examples from Markdown,
starts real daemons and checks the on-disk schema and network version.
