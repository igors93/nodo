#!/usr/bin/env python3
"""Populate or verify Nodo's archive cache. Never trust a cache hit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from urllib.request import urlopen


LOCK = Path(__file__).resolve().parents[1] / "cmake/dependencies.lock.json"
HOST = "windows" if os.name == "nt" else "unix"


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(path, expected):
    if path.is_symlink() or not path.is_file() or sha256(path) != expected:
        raise ValueError(f"SHA256 mismatch for {path}. Remove the bad archive and prepare again.")


def prepare(cache, offline, platform=HOST):
    entries = json.loads(LOCK.read_text(encoding="utf-8"))
    selected = {}
    for name, entry in entries.items():
        if platform != "all" and entry.get("platform", platform) != platform:
            continue
        selected[name] = entry
        path = cache / name
        if path.is_symlink() or path.exists():
            verify(path, entry["sha256"])
        elif offline:
            raise ValueError(f"Offline dependency missing: {path}")
        else:
            cache.mkdir(parents=True, exist_ok=True)
            print(f"Fetching {entry['url']}", file=sys.stderr, flush=True)
            with tempfile.TemporaryDirectory(dir=cache) as tmp:
                part = Path(tmp) / name
                with urlopen(entry["url"], timeout=120) as response, part.open("xb") as out:
                    if not response.geturl().startswith("https://"):
                        raise ValueError(f"Insecure redirect for {name}")
                    shutil.copyfileobj(response, out)
                verify(part, entry["sha256"])
                part.replace(path)
    return selected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--offline", action="store_true", help="verify only, prohibit downloads")
    parser.add_argument("--platform", choices=("unix", "windows", "all"), default=HOST)
    args = parser.parse_args()
    try:
        for archive, metadata in prepare(args.cache, args.offline, args.platform).items():
            print(metadata["sha256"], archive)
    except (OSError, ValueError) as error:
        sys.exit(str(error))
