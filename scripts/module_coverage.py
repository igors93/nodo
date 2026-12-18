#!/usr/bin/env python3
"""Collect native and Python coverage for a fresh, instrumented CTest build."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DIAGNOSTICS = Path("diagnostics/python")
PACKAGE = DIAGNOSTICS / "src/nodo_diag"
METRICS = ("line_covered", "line_total", "branch_covered", "branch_total")


def collect_python(build, nodo, output):
    """Run both diagnostic entry points and their tests outside the checkout."""
    diagnostics = ROOT / DIAGNOSTICS
    env = dict(os.environ, NODO_BIN=str(nodo), NODO_CTEST_BUILD_DIR=str(build),
               NODO_DIAGNOSTICS_DIR=str(output), COVERAGE_FILE=str(output / ".coverage"),
               PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(diagnostics / "src"))
    coverage = [sys.executable, "-m", "coverage"]
    run = [*coverage, "run", "--branch", f"--source={diagnostics}"]
    with tempfile.TemporaryDirectory() as work:
        subprocess.run([*run, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        f"--junitxml={output / 'pytest.xml'}", diagnostics / "tests"],
                       cwd=work, env=env, check=True)
        for entry in ("run_scenarios.py", "run_failed_tests_diagnostics.py"):
            subprocess.run([*run, "--append", diagnostics / entry], cwd=work, env=env, check=True)

    scenario, = output.glob("nodo_python_scenarios_*.json")
    summary = json.loads(scenario.read_text(encoding="utf-8"))["summary"]
    if not summary["total"] or summary["passed"] != summary["total"]:
        raise ValueError(f"Expected all diagnostic scenarios to run and pass, got {summary}")

    # Report relative to the checkout, with the scenario and test code excluded.
    include = f"--include={PACKAGE.as_posix()}/*.py,{DIAGNOSTICS.as_posix()}/run_*.py"
    for fmt in ("json", "xml"):
        subprocess.run([*coverage, fmt, include, "-o", output / f"python.{fmt}"],
                       cwd=ROOT, env=env, check=True)


def collect_native(build, gcov, output):
    # gcovr searches both .gcda and .gcno, retaining unexecuted units. Include
    # inline header code recorded by the test executables as well as nodo_core.
    subprocess.run([sys.executable, "-m", "gcovr", "--root", ".", "--filter",
                    "^(src|include|apps)/", "--gcov-executable", gcov,
                    "--json-summary", output / "native.json", "--cobertura", output / "native.xml",
                    "-j", "2", build], cwd=ROOT, check=True)


def module(path):
    if path.is_relative_to(PACKAGE):
        return "nodo_diag." + ".".join(path.relative_to(PACKAGE).with_suffix("").parts)
    if path.parent == DIAGNOSTICS:
        return path.stem
    if path.parts[0] in ("src", "include"):
        return path.parent.relative_to(path.parts[0]).as_posix()
    return path.parent.as_posix()


def aggregate(records, expected):
    """Count executed lines and branches, never average file percentages."""
    rows = {}
    seen = set()
    for path, counts in records:
        if path in seen or path.is_absolute() or ".." in path.parts:
            raise ValueError(f"Duplicate or unexpected file in coverage data: {path}")
        seen.add(path)
        row = rows.setdefault(module(path), dict.fromkeys(("files", *METRICS), 0))
        row["files"] += 1
        for key in METRICS:
            if not isinstance(counts[key], int) or counts[key] < 0:
                raise ValueError(f"Invalid {key} for {path}")
            row[key] += counts[key]
        for metric in ("line", "branch"):
            if counts[metric + "_covered"] > counts[metric + "_total"]:
                raise ValueError(f"Invalid {metric} count for {path}")

    if missing := expected - seen:
        raise ValueError("Missing files in coverage data: " + ", ".join(map(str, sorted(missing))))
    if not any(row["line_covered"] for row in rows.values()):
        raise ValueError("Empty coverage data or no executed lines")
    return rows


def summarize(output, root=ROOT):
    native = json.loads((output / "native.json").read_text(encoding="utf-8"))
    python = json.loads((output / "python.json").read_text(encoding="utf-8"))

    def diagnostics():
        for filename, record in python["files"].items():
            summary = record["summary"]
            yield Path(filename), dict(line_covered=summary["covered_lines"],
                                       line_total=summary["num_statements"],
                                       branch_covered=summary["covered_branches"],
                                       branch_total=summary["num_branches"])

    native_sources = {path.relative_to(root) for tree in ("src", "apps")
                      for path in (root / tree).rglob("*") if path.suffix in {".cpp", ".c"}}
    scripts = {*((root / PACKAGE).rglob("*.py")), *((root / DIAGNOSTICS).glob("run_*.py"))}
    return {
        "C/C++": aggregate(((Path(item["filename"]), item) for item in native["files"]),
                           native_sources),
        "Python": aggregate(diagnostics(), {path.relative_to(root) for path in scripts}),
    }


def markdown(reports):
    def fraction(covered, total):
        return f"{covered}/{total} ({covered / total:.1%})" if total else "—"

    lines = ["## Coverage by module", "", "| Language | Module | Files | Lines | Branches |",
             "| --- | --- | ---: | ---: | ---: |"]
    for language, modules in reports.items():
        for name, counts in sorted(modules.items()):
            hits = fraction(counts["line_covered"], counts["line_total"])
            branches = fraction(counts["branch_covered"], counts["branch_total"])
            lines.append(f"| {language} | {name} | {counts['files']} | {hits} | {branches} |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--nodo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gcov", default="gcov")
    args = parser.parse_args()
    build = args.build_dir.resolve(strict=True)
    nodo = args.nodo.resolve(strict=True)
    output = args.output.resolve()
    if build.is_relative_to(ROOT) or output.is_relative_to(ROOT):
        parser.error("Use a build and report directory outside the source tree")
    if not nodo.is_file() or not (build / "CTestTestfile.cmake").is_file():
        parser.error("Expected the node executable and a configured CTest tree")
    if not any(build.rglob("*.gcda")):
        parser.error("No GCC coverage data. Run CTest with NODO_COVERAGE enabled first")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error("Use a fresh, empty coverage report directory")
    collect_python(build, nodo, output)
    collect_native(build, args.gcov, output)
    reports = summarize(output)
    (output / "modules.json").write_text(json.dumps(reports, indent=2, sort_keys=True) + "\n",
                                         encoding="utf-8")
    report = markdown(reports)
    (output / "modules.md").write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
