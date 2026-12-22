#!/usr/bin/env python3
"""Build in a new external tree, then run the selected CI checks from outside it."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from xml.etree import ElementTree

from check_storage_recovery import certify_report


ROOT = Path(__file__).resolve().parents[1]
POSIX_ONLY = {
    "node_" + name + "Tests" for name in (
        "RealTcpThreeNodeEndToEnd", "DistributedFinalization", "TransactionPropagation",
        "WrongGenesisRejection", "ProposerFailover", "EquivocationSlashingE2E",
        "GovernanceGossipE2E", "FourValidatorDevnet",
    )
}


def new_workspace(path):
    work = path.resolve()
    if work.is_relative_to(ROOT) or work.exists():
        raise ValueError(f"Expected a new directory outside the checkout: {work}")
    work.mkdir(parents=True)
    return work


def expected_tests():
    # A successful but accidentally filtered CTest run must fail this job.
    names = {p.relative_to(ROOT / "tests").with_suffix("").as_posix().replace("/", "_")
             for p in (ROOT / "tests").rglob("*.cpp")}
    names.update({"crypto_HashFailureInjectionTests", "crypto_SecretWipeFailureInjectionTests",
                  "fuzz_GenerateSeeds"})
    return names


def validate_inventory(tests, work, windows):
    names = set()
    disabled = set()
    directories = set()
    for test in tests:
        name = test["name"]
        props = {p["name"]: p["value"] for p in test["properties"]}
        if props.get("DISABLED"):
            disabled.add(name)
        directory = Path(props["WORKING_DIRECTORY"]).resolve(strict=True)
        if directory in directories or not directory.is_relative_to(work.resolve()):
            raise ValueError(f"Unexpected working directory for {name}: {directory}")
        directories.add(directory)
        names.add(name)
    missing = expected_tests() - names
    if missing or len(names) != len(tests) or disabled != (POSIX_ONLY if windows else set()):
        raise ValueError(f"Invalid CTest inventory. Missing {missing}, disabled {disabled}")
    replays = [name for name in names if name.startswith("fuzz_Replay_")]
    if not replays or len(replays) != len(list((ROOT / "fuzz").glob("*Fuzzer.cpp"))):
        raise ValueError("Incomplete fuzz corpus replay inventory")
    return names - disabled


def check_results(junit, enabled):
    cases = ElementTree.parse(junit).findall(".//testcase")
    if len(cases) != len({case.get("name") for case in cases}):
        raise ValueError("Duplicate test result")
    passed = {c.get("name") for c in cases if c.get("status") == "run"
              and not any(c.find(tag) is not None for tag in ("skipped", "failure", "error"))}
    if passed != enabled:
        raise ValueError(f"CTest results differ from inventory: {sorted(enabled ^ passed)}")
    print(f"Verified {len(passed)} enabled test results in {junit}", flush=True)


def run(*args, cwd, env=None):
    print("+", *args, flush=True)
    subprocess.run(args, cwd=cwd, check=True, env=env)


def full_suite(build, work, reports, label, parallel, native_config):
    caller = work / f"caller {label}"
    caller.mkdir()
    ctest = ["ctest", "--test-dir", build]
    inventory = subprocess.check_output([*ctest, "--show-only=json-v1"], cwd=caller)
    (reports / f"inventory-{label}.json").write_bytes(inventory)
    enabled = validate_inventory(json.loads(inventory)["tests"], work / f"cases-{label}",
                                 os.name == "nt")
    result = reports / f"ctest-{label}.xml"
    env = os.environ.copy()
    env.pop("NODO_POWER_PROBE_ACTION", None)
    env.pop("NODO_RECOVERY_REPORT", None)
    recovery = reports / f"recovery-{label}.json"
    if native_config:
        env["NODO_RECOVERY_REPORT"] = str(recovery)
    run(*ctest, "--no-tests=error", "--output-on-failure", "--parallel", str(parallel),
        "--output-junit", result, cwd=caller, env=env)
    check_results(result, enabled)
    if native_config:
        certify_report(recovery, native_config, label)


def configure_args(mode):
    if mode == "coverage":
        return ["-DNODO_COVERAGE=ON", "-DCMAKE_CXX_FLAGS_DEBUG=-g1"]
    if mode == "native":
        return []
    flags = {
        "asan": "-fsanitize=address,undefined -fno-sanitize-recover=all -g1",
        "tsan": "-fsanitize=thread -gline-tables-only",
        "fuzz": "-O1 -gline-tables-only -D_GLIBCXX_ASSERTIONS "
                "-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all",
    }[mode] + " -fno-omit-frame-pointer"
    extra = ["-DNODO_BUILD_FUZZERS=ON"] if mode == "fuzz" else []
    return [f"-DCMAKE_{lang}_FLAGS_DEBUG={flags}" for lang in ("C", "CXX")] + extra


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--config", choices=("Debug", "Release"), default="Debug")
    parser.add_argument("--mode", choices=("native", "asan", "tsan", "fuzz", "coverage"),
                        default="native")
    parser.add_argument("--parallel", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--offline-cache", type=Path)
    args = parser.parse_args()
    if args.parallel < 1 or (args.mode != "native" and args.config != "Debug"):
        parser.error("Use positive parallelism and Debug for instrumented jobs")
    work = new_workspace(args.work)
    build = work / "build"
    reports = work / "reports"
    reports.mkdir()
    targets = {"tsan": ["nodo_tests_node", "nodo_tests_p2p", "nodo_tests_consensus"],
               "fuzz": ["nodo_fuzzers"]}.get(args.mode, [])
    options = configure_args(args.mode)
    if args.offline_cache:
        options += ["-DNODO_OFFLINE=ON", f"-DNODO_DEPENDENCY_CACHE={args.offline_cache.resolve()}"]
    if os.name == "nt":
        options += ["-G", "Ninja"]
    masks = ("windows",) if os.name == "nt" else ("022", "077") if args.mode == "native" else ("022",)
    for index, label in enumerate(masks):
        if os.name != "nt":
            os.umask(int(label, 8))
        print(f"Testing {args.config} {args.mode} with mask {label}", flush=True)
        # The second pass reuses compiled objects, with a fresh working directory
        # per case. No test, binary or CMake cache is shared between matrix jobs.
        run("cmake", "-S", ROOT, "-B", build, f"-DCMAKE_BUILD_TYPE={args.config}",
            "-DNODO_WARNINGS_AS_ERRORS=ON", "-DNODO_TESTS_GROUPED=ON",
            f"-DNODO_CLI_OUTPUT_DIRECTORY={build / 'bin'}",
            f"-DNODO_TEST_WORK_DIRECTORY={work / ('cases-' + label)}", *options, cwd=work)
        for name in ("dependency-provenance.json", "system-tools.sha256", "CMakeCache.txt"):
            shutil.copyfile(build / name, reports / name)
        run("cmake", "--build", build, "--parallel", str(args.parallel),
            *(["--target", *targets] if targets else []), cwd=work)
        if args.mode == "fuzz":
            return  # Corpus restore and libFuzzer execution are separate steps.
        if args.mode == "tsan":
            run(sys.executable, ROOT / "scripts/run_tsan.py", "--build-dir", build, cwd=work)
            return
        if args.mode == "native" and index == 0:
            cli = build / "bin" / ("nodo.exe" if os.name == "nt" else "nodo")
            run(cli, "--help", cwd=work)
            run(sys.executable, ROOT / "scripts/check_documented_commands.py",
                "--build-dir", build, cwd=work)
            probe = build / ("nodo_v1_probe.exe" if os.name == "nt" else "nodo_v1_probe")
            run(sys.executable, ROOT / "scripts/verify_v1_vectors.py", "--probe", probe, cwd=work)
            probe = build / ("nodo_protection_probe.exe" if os.name == "nt"
                             else "nodo_protection_probe")
            run(sys.executable, "-B", ROOT / "scripts/verify_protection_evidence_vectors.py",
                "--probe", probe, cwd=work)
            probe = build / ("nodo_funding_probe.exe" if os.name == "nt" else "nodo_funding_probe")
            run(sys.executable, "-B", ROOT / "scripts/verify_funding_evidence_vectors.py",
                "--probe", probe, cwd=work)
            probe = build / ("nodo_payment_probe.exe" if os.name == "nt" else "nodo_payment_probe")
            run(sys.executable, "-B", ROOT / "scripts/verify_payment_request_vectors.py",
                "--probe", probe, cwd=work)
        full_suite(build, work, reports, label, 1 if args.mode == "asan" else args.parallel,
                   args.config if args.mode == "native" else None)
        run(sys.executable, ROOT / "scripts/check_fuzz_coverage.py",
            "--build-dir", build, "--mode", args.mode,
            "--output", reports / f"decoder-replay-{label}.json", cwd=work)


if __name__ == "__main__":
    main()
