#!/usr/bin/env python3
"""Exercise CMake's offline dependency checks in disposable build directories."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from check_documented_commands import Walkthrough, check_versions


ROOT = Path(__file__).resolve().parents[1]
PLATFORM = "windows" if sys.platform == "win32" else "unix"
LOCK = json.loads((ROOT / "cmake/dependencies.lock.json").read_text(encoding="utf-8"))
ARCHIVES = {name: entry for name, entry in LOCK.items()
            if entry.get("platform", PLATFORM) == PLATFORM}
CLI = "nodo.exe" if sys.platform == "win32" else "nodo"
BLST = Path("verified/blst/libblst.a")
CRYPTO = Path("verified/openssl/lib/libcrypto.a")
REPORT = Path("dependency-provenance.json")


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def configure(build, cache, *options, reject=None, env=None):
    command = [
        "cmake", "-S", ROOT, "-B", build,
        "-DNODO_OFFLINE=ON", f"-DNODO_DEPENDENCY_CACHE={cache}",
        f"-DNODO_CLI_OUTPUT_DIRECTORY={build / 'bin'}",
        "-DCMAKE_BUILD_TYPE=Debug", "-DNODO_WARNINGS_AS_ERRORS=ON",
        "-DCMAKE_CXX_FLAGS_DEBUG=-g0", "-DCMAKE_C_FLAGS_DEBUG=-g0", *options,
    ]
    result = subprocess.run(command, cwd=build.parent, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace")
    if reject is None:
        success = result.returncode == 0
    else:
        # A failed toolchain probe or unrelated configure error cannot pass a
        # negative test. Require both a failed configure and its expected reason.
        success = result.returncode > 0 and re.search(reject, result.stdout, re.I)
    if not success:
        raise RuntimeError(f"{command} returned {result.returncode}, "
                           f"expected {reject or 'success'}\n{result.stdout}")


def damage(path):
    # Preserve the size so checking only file sizes would miss the change.
    with path.open("r+b") as stream:
        offset = path.stat().st_size // 2
        stream.seek(offset)
        byte = stream.read(1)[0]
        stream.seek(offset)
        stream.write(bytes([byte ^ 1]))


def check_archives(work, cache):
    empty = work / "empty"
    empty.mkdir()
    print("Reject an empty offline cache", flush=True)
    configure(work / "missing", empty, reject="Offline dependency missing")
    damaged = work / "damaged"
    damaged.mkdir()
    for filename in ARCHIVES:
        shutil.copyfile(cache / filename, damaged / filename)
    for index, filename in enumerate(ARCHIVES):
        print(f"Reject modified {filename}", flush=True)
        damage(damaged / filename)
        configure(work / f"wrong-hash-{index}", damaged,
                  reject=rf"SHA256 mismatch for [^\n]*{re.escape(filename)}")
        shutil.copyfile(cache / filename, damaged / filename)


def check_overrides(work, cache, build):
    print("Reject an unapproved system tool fingerprint", flush=True)
    configure(work / "wrong-tools", cache, "-DNODO_SYSTEM_TOOLS_SHA256=" + "0" * 64,
              reject="system tools SHA256 mismatch")
    # Pair the exact upstream public headers with a valid static library
    # that has the right filename but implements another API.
    prefix = work / "mismatched"
    include = prefix / "include"
    include.mkdir(parents=True)
    for header in ("blst.h", "blst_aux.h"):
        shutil.copyfile(build / "verified/blst/bindings" / header, include / header)
    library = prefix / "lib/libblst.a"
    library.parent.mkdir()
    shutil.copyfile(build / CRYPTO, library)
    if digest(library) == digest(build / BLST):
        raise RuntimeError("Expected distinct BLST and OpenSSL archives")
    for name, path in (
        ("BLST_ROOT", prefix),
        ("BLST_SOURCE_DIR", prefix),
        ("BLST_INCLUDE_DIR", include),
        ("BLST_LIBRARY", library),
        ("NODO_ASIO_SOURCE_DIR", prefix),
        ("NODO_JSON_SOURCE_DIR", prefix),
        ("FETCHCONTENT_SOURCE_DIR_ASIO", prefix),
        ("FETCHCONTENT_SOURCE_DIR_BLST", prefix),
        ("FETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON", prefix),
        ("OPENSSL_ROOT_DIR", prefix),
        ("OPENSSL_INCLUDE_DIR", include),
        ("OPENSSL_CRYPTO_LIBRARY", library),
    ):
        print(f"Reject override {name}", flush=True)
        configure(work / name, cache, f"-D{name}={path}",
                  reject=rf"Unsupported dependency override\s+{name}\b")


def check_include_search(work, cache, build):
    print("Reject unverified headers in the compiler search path", flush=True)
    shadow = work / "shadow"
    shadow.mkdir()
    (shadow / "blst.h").write_text("#error unverified header\n", encoding="ascii")
    env = dict(os.environ, CPATH=str(shadow))
    configure(work / "environment", cache, env=env, reject="Unsupported dependency override CPATH")
    configure(work / "flags", cache, f"-DCMAKE_CXX_FLAGS=-I{shadow.as_posix()}",
              reject="Unsupported dependency override CMAKE_CXX_FLAGS")
    result = subprocess.run(["cmake", "--build", build, "--target", "nodo"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                            text=True, errors="replace")
    if result.returncode <= 0 or "Unsupported dependency override CPATH" not in result.stdout:
        raise RuntimeError(f"Expected build-time include path failure\n{result.stdout}")


def check_installed_files(work, cache, build):
    report = json.loads((build / REPORT).read_text(encoding="utf-8"))
    if report["sources"] != ARCHIVES:
        raise RuntimeError("Provenance report does not match the platform's locked inputs")
    for library in (BLST, CRYPTO):
        if report["libraries"][library.name] != digest(build / library):
            raise RuntimeError(f"Provenance report contains the wrong digest for {library}")
    for relative in (
        "verified/asio/include/asio.hpp",
        "verified/json/include/nlohmann/json.hpp",
        "verified/blst/bindings/blst.h",
        "verified/blst/bindings/blst_aux.h",
        BLST,
        "verified/openssl/include/openssl/opensslv.h",
        CRYPTO,
        REPORT,
    ):
        print(f"Reconfigure after substitution of {relative}", flush=True)
        path = build / relative
        if not path.resolve(strict=True).is_relative_to(build):
            raise RuntimeError(f"File outside disposable build: {path}")
        saved = work / "original"
        shutil.copy2(path, saved)
        try:
            if relative == BLST:
                shutil.copyfile(build / CRYPTO, path)
                verify = subprocess.run(
                    ["cmake", "--build", build, "--target", "nodo"],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                )
                if verify.returncode <= 0 or "integrity" not in verify.stdout.lower():
                    raise RuntimeError(f"Expected build-time integrity failure\n{verify.stdout}")
            else:
                damage(path)
            reason = ("SHA256 mismatch for .*dependency-provenance.json"
                      if relative == REPORT else "Dependency integrity mismatch")
            configure(build, cache, reject=reason)
        finally:
            shutil.copy2(saved, path)
    configure(build, cache)
    # CI retains this log even after the temporary trees are removed.
    print((build / "system-tools.sha256").read_text(encoding="utf-8"), flush=True)
    print(json.dumps(report, sort_keys=True), flush=True)
    return report


def build_and_exercise(build, cache, tool_pin, report):
    print(f"Clean offline build in {build}", flush=True)
    configure(build, cache, f"-DNODO_SYSTEM_TOOLS_SHA256={tool_pin}")
    if json.loads((build / REPORT).read_text(encoding="utf-8")) != report:
        raise RuntimeError("The clean build used different dependency inputs or outputs")
    subprocess.run(["cmake", "--build", build, "--target", "nodo", "--parallel", "4"],
                   cwd=build, check=True)
    executable = build / "bin" / CLI
    wire, schema = check_versions(build / "CMakeCache.txt")
    walkthrough = Walkthrough(executable, build, wire, schema)
    walkthrough.run(["--help"])
    # Exercise real Ed25519 and BLS signing, block production, reload and audit.
    walkthrough.local()
    return {str(path.relative_to(build)): digest(path)
            for path in (build / BLST, build / CRYPTO, executable)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True, help="Prepared dependency archive directory")
    parser.add_argument("--build", action="store_true", help="Compare two independent CLI builds")
    args = parser.parse_args()
    cache = args.cache.resolve(strict=True)
    original = {name: digest(cache / name) for name in ARCHIVES}
    with tempfile.TemporaryDirectory(prefix="nodo-deps-") as tmp:
        work = Path(tmp).resolve()
        check_archives(work, cache)
        build = work / "control"
        print("Configure with the original archives", flush=True)
        configure(build, cache)
        check_overrides(work, cache, build)
        check_include_search(work, cache, build)
        report = check_installed_files(work, cache, build)
        if args.build:
            tool_pin = digest(build / "system-tools.sha256")
            first = build_and_exercise(work / "first", cache, tool_pin, report)
            second = build_and_exercise(work / "second-clean-build", cache, tool_pin, report)
            if first != second:
                raise RuntimeError(f"Reproducibility failure\nFirst: {first}\nSecond: {second}")
            for path, sha in first.items():
                print(f"Reproduced {path} SHA256 {sha}")
    if original != {name: digest(cache / name) for name in ARCHIVES}:
        raise RuntimeError("A test modified a source archive")
    print("Offline dependency checks passed.")


if __name__ == "__main__":
    main()
