#!/usr/bin/env python3
"""Check dependency declarations without contacting a registry."""

import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ARCHIVES = {
    "asio.tar.gz": r"codeload\.github\.com/chriskohlhoff/asio/tar\.gz/[0-9a-f]{40}",
    "blst.tar.gz": r"codeload\.github\.com/supranational/blst/tar\.gz/[0-9a-f]{40}",
    "json.tar.xz": r"github\.com/nlohmann/json/releases/download/v\d+\.\d+\.\d+/json\.tar\.xz",
    "openssl.tar.gz": r"github\.com/openssl/openssl/releases/download/openssl-(\d+\.\d+\.\d+)/openssl-\1\.tar\.gz",
    "openssl.pkg.tar.zst": r"repo\.msys2\.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-openssl-\d+\.\d+\.\d+-\d+-any\.pkg\.tar\.zst",
}


def check_sources():
    entries = json.loads((ROOT / "cmake/dependencies.lock.json").read_text(encoding="utf-8"))
    if entries.keys() != ARCHIVES.keys():
        raise ValueError("Review the native archive list and all platform selectors")
    for name, entry in entries.items():
        pattern = "https://" + ARCHIVES[name]
        if not re.fullmatch(pattern, entry["url"]) or not re.fullmatch("[0-9a-f]{64}", entry["sha256"]):
            raise ValueError(f"Invalid source pin for {name}")
        if "codeload" in entry["url"] and not entry["root"].endswith(entry["url"].split("/")[-1]):
            raise ValueError(f"Archive root does not match Git revision for {name}")
        platform = {"openssl.tar.gz": "unix", "openssl.pkg.tar.zst": "windows"}.get(name)
        if entry.get("platform") != platform:
            raise ValueError(f"Unexpected platform for {name}")


def tlc_pin():
    entry = json.loads((ROOT / "tools/tlc.lock.json").read_text(encoding="utf-8"))
    release = "https://github.com/tlaplus/tlaplus/releases/download/"
    if not (re.fullmatch(r"\d+\.\d+\.\d+", entry["version"])
            and entry["url"] == f"{release}v{entry['version']}/tla2tools.jar"
            and re.fullmatch("[0-9a-f]{40}", entry["revision"])
            and re.fullmatch("[0-9a-f]{64}", entry["sha256"])):
        raise ValueError("Missing immutable TLA+ Tools release, revision or digest")
    return entry


def check_workflow(source, actions):
    for number, line in enumerate(source.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if re.search(r"\buses['\"]?\s*:", line):
            action = re.fullmatch(r"""(?:-\s*)?uses:\s*['"]?([\w./-]+)@([0-9a-f]{40})['"]?""", line)
            if not action or actions.setdefault(action[1], action[2]) != action[2]:
                raise ValueError(f"Missing or inconsistent action commit at line {number}: {line}")
        if "runs-on:" in line and not re.fullmatch(r"runs-on: (ubuntu-24\.04|windows-2025|macos-15)", line):
            raise ValueError(f"Unreviewed host at line {number}: {line}")
        if re.search(r"\b(git clone|apt(?:-get)? install|brew install|pacman -S)\b", line):
            raise ValueError(f"Unverified tool installation at line {number}: {line}")


def main():
    check_sources()
    tlc = tlc_pin()
    print("TLA+ Tools", tlc["version"], tlc["revision"], tlc["sha256"])
    actions = {}
    for workflow in (ROOT / ".github/workflows").glob("*.y*ml"):
        check_workflow(workflow.read_text(encoding="utf-8"), actions)
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    if not actions or not re.search(r"^ +revision=[0-9a-f]{40}$", ci, re.M) or not re.search(
            r'echo "[0-9a-f]{64}  cppcheck\.tar\.gz" \| sha256sum --check', ci):
        raise ValueError("Missing immutable Action or cppcheck pins")
    for action, revision in sorted(actions.items()):
        print(f"{action}@{revision}")
    print("Native archive, workflow and tool pins checked.")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError) as error:
        sys.exit(str(error))
