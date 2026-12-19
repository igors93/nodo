#!/usr/bin/env python3
"""Run the instrumented network and consensus suites and check every result."""

import argparse
from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[1]
NODE_TESTS = {
    "node_CrossPlatformRealTcpHandshakeTests",
    "node_NodeDaemonProposerTests",
    "node_RealTcpProposalTests",
    "node_NodeRpcServerHttpTests",
    "node_ConsensusRelayLineTopologyTests",
    "node_TcpTestnetNodeRuntimeTests",
}
REQUIRED = NODE_TESTS | {
    "p2p_DiscoveryServiceTests",
    "p2p_TcpTransportSocketDeliveryTests",
    "consensus_ConsensusEventLoopCandidateTests",
    "consensus_ConsensusLockUnlockTests",
}
PATTERN = "^(consensus_.*|p2p_.*|" + "|".join(sorted(NODE_TESTS)) + ")$"


def expected_tests():
    # Derive the complete modules independently of CTest. A deleted test or
    # stale registration must not silently shrink the required selection.
    expected = set(REQUIRED)
    for module in ("consensus", "p2p"):
        for path in (ROOT / "tests" / module).rglob("*.cpp"):
            expected.add("_".join(path.relative_to(ROOT / "tests").with_suffix("").parts))
    return expected


def check_report(report):
    passed = set()
    for case in ElementTree.parse(report).iter("testcase"):
        name = case.attrib["name"]
        if (name in passed or case.get("status") != "run"
                or any(child.tag in {"failure", "skipped", "error"} for child in case)):
            raise ValueError(f"Failed, skipped or duplicate TSan test: {name}")
        passed.add(name)
    missing = expected_tests() - passed
    if missing:
        raise ValueError("Missing TSan tests: " + ", ".join(sorted(missing)))
    print(f"Verified {len(passed)} ThreadSanitizer test results.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    build = parser.parse_args().build_dir.resolve(strict=True)
    cache = dict(line.split(":STRING=", 1) for line in
                 (build / "CMakeCache.txt").read_text(encoding="utf-8").splitlines()
                 if line.startswith("CMAKE_") and ":STRING=" in line)
    config = cache["CMAKE_BUILD_TYPE"].upper()
    for language in ("C", "CXX"):
        key = f"CMAKE_{language}_FLAGS"
        flags = cache[key].split() + cache[f"{key}_{config}"].split()
        if "-fsanitize=thread" not in flags or "-fno-sanitize=thread" in flags:
            raise ValueError(f"Missing ThreadSanitizer instrumentation in {language} flags")
    report = build / "tsan.xml"
    report.unlink(missing_ok=True)
    subprocess.run(["ctest", "--test-dir", build, "--parallel", "1", "--timeout", "240",
                    "--output-on-failure", "--no-tests=error", "--output-junit", report,
                    "-R", PATTERN], check=True)
    check_report(report)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError, ElementTree.ParseError) as error:
        sys.exit(str(error))
