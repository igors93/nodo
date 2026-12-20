#!/usr/bin/env python3
"""Compare the four canonical recovery outcomes across the native CI matrix."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
NATIVE = {"linux-gcc": "linux", "linux-clang": "linux", "macos": "macos", "windows": "windows"}
DIGESTS = {"blockHash", "stateRoot", "manifest", "qcs", "indexes", "consensus", "mempool"}
CASES = {(count, outcome) for count in (1, 2) for outcome in ("old", "new")}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_report(path):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), f"{path}: duplicate field")
        return result

    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 65536,
            f"Missing or invalid report: {path}")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def outcomes(report, platform):
    require(isinstance(report, dict) and type(report["schema"]) is int and report["schema"] == 1 and
            report["platform"] == platform, "Incorrect recovery platform or schema")
    rows = report["cases"]
    require(isinstance(rows, list) and len(rows) == len(CASES), "Incomplete recovery cases")
    values = {}
    for row in rows:
        require(isinstance(row, dict) and row.keys() == DIGESTS | {"count", "outcome", "cuts", "height"},
                "Missing or unexpected recovery field")
        key = count, outcome = row["count"], row["outcome"]
        require(type(count) is int and isinstance(outcome, str) and key in CASES and key not in values,
                f"Invalid or repeated recovery case {key}")
        height = 1 if outcome == "old" else 1 + count
        require(type(row["cuts"]) is int and row["cuts"] > 0 and
                type(row["height"]) is int and row["height"] == height,
                f"Missing interruption coverage or wrong height at {key}")
        for field in DIGESTS:
            require(isinstance(row[field], str) and re.fullmatch("[0-9a-f]{64}", row[field])
                    and row[field] != "0" * 64, f"Invalid {field} at {key}")
        # OSes differ in the number of metadata barriers. Compare the
        # recovered logical history and keep cut counts in the original file.
        values[key] = {k: v for k, v in row.items() if k != "cuts"}
    for field in DIGESTS:
        require(values[1, "old"][field] == values[2, "old"][field],
                f"Original {field} differs between single and batch cases")
    return values


def revision():
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    require(sha == os.environ.get("GITHUB_SHA", sha), "Checkout differs from CI revision")
    return sha


def certify_report(path, config, mask):
    # Only called after CTest and the full JUnit inventory have passed.
    report = read_report(path)
    require(isinstance(report, dict) and report.keys() == {"schema", "platform", "cases"},
            "Expected a fresh recovery report")
    platform = {"linux": "linux", "win32": "windows", "darwin": "macos"}.get(sys.platform, "other")
    outcomes(report, platform)
    report.update(revision=revision(), config=config, mask=mask)
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def compare(directory, sha):
    expected = {}
    for job, platform in NATIVE.items():
        for config in ("Debug", "Release"):
            for mask in (("windows",) if platform == "windows" else ("022", "077")):
                path = directory / f"recovery-{job}-{config}" / f"recovery-{mask}.json"
                expected[path] = platform, config, mask
    extra = set(directory.rglob("*.json")) - expected.keys()
    require(not extra, f"Unexpected recovery reports: {extra}")
    baseline = None
    for path, (platform, config, mask) in expected.items():
        try:
            report = read_report(path)
            require((report["revision"], report["config"], report["mask"]) == (sha, config, mask),
                    "Mismatched revision, build configuration or permissions")
            states = outcomes(report, platform)
        except (KeyError, ValueError, TypeError) as error:
            raise ValueError(f"{path}: {error}") from error
        if baseline is None:
            baseline = states
        for key, row in states.items():
            fields = sorted(k for k in row if row[k] != baseline[key][k])
            require(not fields, f"{path}: recovered {fields} differ for {key}")
        print(path.parent.name, mask, "cuts", sum(row["cuts"] for row in report["cases"]))
    return f"Compared {len(expected)} native recovery reports for {sha}. All four outcomes agree."


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    message = compare(parser.parse_args().directory, revision())
    print(message)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            print(message, file=stream)
