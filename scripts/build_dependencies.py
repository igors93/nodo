#!/usr/bin/env python3
"""Stage authenticated native dependencies for a single private CMake build."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from prepare_dependencies import LOCK, prepare, sha256, verify


ROOT = LOCK.parent.parent
WINDOWS = os.name == "nt"


def digest_tree(root):
    digest = hashlib.sha256()
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f"Dependency integrity failure: {root}")
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Dependency integrity failure: unexpected link {path}")
        if not path.is_dir():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(bytes.fromhex(sha256(path)))
    return digest.hexdigest()


def extract(args, tmp, name, packages, *parts):
    # Only expand authenticated bytes. Copy first to avoid using a mutable
    # shared cache between verification and extraction.
    entry = packages[name]
    archive = tmp / name
    shutil.copyfile(args.cache / name, archive)
    verify(archive, entry["sha256"])
    root = entry["root"]
    subprocess.run([args.cmake, "-E", "tar", "xf", archive, "--",
                    *(f"{root}/{part}" for part in parts)], cwd=tmp, check=True)
    return tmp / root


def build_blst(args, tmp, dest, packages):
    source = extract(args, tmp, "blst.tar.gz", packages, "src", "build", "bindings")
    dest.mkdir()
    (dest / "bindings").mkdir()
    for header in ("blst.h", "blst_aux.h"):
        shutil.copyfile(source / "bindings" / header, dest / "bindings" / header)
    # Use the same portable backend on all builders, independent of host ADX.
    for unit, obj in (("src/server.c", "server.o"), ("build/assembly.S", "assembly.o")):
        subprocess.run([args.cc, "-O2", "-fno-builtin", "-fPIC", "-D__BLST_PORTABLE__",
                        "-c", unit, "-o", obj], cwd=source, check=True)
    subprocess.run([args.ar, "rcs", dest / "libblst.a", "server.o", "assembly.o"],
                   cwd=source, check=True)


def build_crypto(args, tmp, dest, packages):
    if WINDOWS:
        source = extract(args, tmp, "openssl.pkg.tar.zst", packages,
                         "include/openssl", "lib/libcrypto.a")
    else:
        source = extract(args, tmp, "openssl.tar.gz", packages)
        # Build in the extracted tree, with relative source paths and a
        # constant install prefix. Never install into a system directory.
        env = dict(os.environ, CC=args.cc, AR=args.ar)
        for key in ("CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS", "MAKEFLAGS", "OPENSSL_LOCAL_CONFIG_DIR"):
            env.pop(key, None)
        log = args.stage.parent / "openssl-build.log"
        print(f"Building static OpenSSL, see {log}", file=sys.stderr, flush=True)
        with log.open("w") as out:
            for command in (["perl", "./Configure", "no-shared", "no-tests", "no-module",
                             "--prefix=/usr/local", "--libdir=lib"],
                            ["make", "-j4", "build_libs"]):
                subprocess.run(command, cwd=source, env=env, stdout=out, stderr=subprocess.STDOUT,
                               check=True)
    shutil.copytree(source / "include/openssl", dest / "include/openssl",
                    ignore=shutil.ignore_patterns("*.in"))
    (dest / "lib").mkdir()
    library = "lib/libcrypto.a" if WINDOWS else "libcrypto.a"
    shutil.copyfile(source / library, dest / "lib/libcrypto.a")


def stage(args, packages):
    if args.stage.exists() or args.stage.is_symlink():
        raise ValueError("Dependency integrity failure: untrusted staging tree, use a clean build")
    with tempfile.TemporaryDirectory(dir=args.stage.parent) as work:
        tmp = Path(work).resolve()
        output = tmp / "verified"
        output.mkdir()
        asio = extract(args, tmp, "asio.tar.gz", packages, "asio/include")
        (output / "asio").mkdir()
        (asio / "asio/include").rename(output / "asio/include")
        json_src = extract(args, tmp, "json.tar.xz", packages, "include")
        (output / "json").mkdir()
        (json_src / "include").rename(output / "json/include")
        build_blst(args, tmp, output / "blst", packages)
        build_crypto(args, tmp, output / "openssl", packages)
        probe = tmp / ("probe.exe" if WINDOWS else "probe")
        libraries = ["-lws2_32", "-lgdi32", "-lcrypt32"] if WINDOWS else ["-pthread", "-ldl"]
        subprocess.run([args.cc, "-I", output / "blst/bindings", "-I", output / "openssl/include",
                        ROOT / "cmake/DependencyProbe.c", output / "blst/libblst.a",
                        output / "openssl/lib/libcrypto.a", *libraries, "-o", probe], check=True)
        subprocess.run([probe], check=True)
        output.rename(args.stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("cache", "stage", "cc", "cxx", "ar", "cmake", "builder"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--expected")
    args = parser.parse_args()
    packages = prepare(args.cache, args.offline)
    os.environ.update(SOURCE_DATE_EPOCH="1700000000", ZERO_AR_DATE="1")
    tools = [args.cc, args.cxx, args.ar, args.cmake, args.builder, Path(sys.executable)]
    if not WINDOWS:
        tools.extend(Path(shutil.which(name) or name) for name in ("perl", "make"))
    if not args.expected:
        stage(args, packages)
    report = {
        "sources": packages,
        "recipe": {str(p.name): sha256(p) for p in (LOCK, Path(__file__), ROOT / "scripts/prepare_dependencies.py",
                                                  ROOT / "cmake/DependencyProbe.c")},
        "tools": {str(p): sha256(p) for p in tools},
        "tree": digest_tree(args.stage),
        "libraries": {p.name: sha256(p) for p in args.stage.rglob("*.a")},
    }
    contents = json.dumps(report, sort_keys=True, indent=2) + "\n"
    digest = hashlib.sha256(contents.encode()).hexdigest()
    if args.expected and args.expected != digest:
        raise ValueError("Dependency integrity mismatch (headers, libraries, tools or recipe). "
                         "Review the inputs and configure a clean build.")
    provenance = args.stage.parent / "dependency-provenance.json"
    if args.expected:
        verify(provenance, digest)
    else:
        with provenance.open("xb") as report_file:
            report_file.write(contents.encode())
    print(digest)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Dependency preparation failed: {error}")
