# Contributing to Nodo

Nodo is security-first infrastructure. Contributions should make the protocol easier to verify, audit, operate, or safely extend.

## Before You Start

- Read [Project Overview](docs/overview/project-overview.md).
- Read [Proof of Protection](docs/overview/proof-of-protection.md).
- Read [Development Guide](docs/development/contributing.md).

## Development Workflow

1. Work on a focused branch.
2. Keep changes scoped to one concern.
3. Update documentation when behavior changes.
4. Build and test code changes before submitting.
5. Do not include unrelated formatting churn.

## Build and Test

Start at the repository root. Follow the [build guide](docs/getting-started/build.md)
to select a C++20 toolchain and prepare the [verified dependencies](docs/development/dependencies.md). The
[test guide](docs/getting-started/testing.md) covers filters, platform
restrictions, sanitizers, V1 vectors and Python diagnostics.

For a Debug build and the enabled CTest suite, run the wrapper for
your platform. Each wrapper also builds the CLI.

On Windows use PowerShell with the [MinGW setup](docs/getting-started/build.md#windows-build).

```powershell
.\scripts\cmake_test_all.bat
```

On Linux or macOS use Bash.

```bash
./scripts/cmake_test_all.sh
```

Check local Markdown links with Python 3.10 or newer. To verify the
[operator examples](docs/getting-started/verified-commands.md) against the
current CLI, run the second command after a regular build. Use `python3`
if that is the interpreter name on your system.

```bash
python scripts/check_markdown_links.py
python scripts/check_documented_commands.py
```

The [CI workflow](.github/workflows/ci.yml) also runs for documentation
changes on pull requests to `main`. Keep version claims aligned with
the [official sources](docs/status.md#compatibility). Preserve the
markers used to extract executable examples and check the matching
assertions when updating a command.

## Contribution Rules

- Contributions are submitted under the repository's [MIT License](LICENSE).
- Contributors retain copyright to their own work and must have the right to
  submit it. No separate contributor license agreement is required.
- Do not disable or weaken tests to make a change pass.
- Do not remove protocol validation, P2P validation, storage validation, treasury validation, governance validation, or security gates.
- Do not create fake transports, fake approvals, fake governance, or fake evidence in production code.
- Keep comments in English and use them only when they clarify non-obvious behavior.
- Preserve the [closed V1 transaction and governance registries](docs/spec/adr-0011-fixed-function-v1.md). V1 is for noncommercial testing only.
- Keep mainnet blocked until programmable V2 passes independent public testing, external audits and the [Phase 10 release gate](docs/roadmap.md).

## Review Expectations

Explain what changed and why it is safe. Identify protected invariants,
updated tests and documentation, validation results and remaining limits
or follow-up work.
