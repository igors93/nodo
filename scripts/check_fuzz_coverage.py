#!/usr/bin/env python3
"""Join the CMake inventory, byte-exact corpus and observed decoder outcomes."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "docs/development/decoder-coverage.md"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def revision():
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    require(os.environ.get("GITHUB_SHA", sha) == sha, "checkout differs from the audited revision")
    return sha


def inventory(build):
    targets = {}
    for line in (build / "fuzz-targets.tsv").read_text().splitlines():
        name, source, limit = line.split("\t")
        require(name not in targets and re.fullmatch("[a-z0-9_]+", name) and int(limit) > 0,
                f"invalid target {name}")
        targets[name] = (source, int(limit))
    sources = {p.stem for p in (ROOT / "fuzz").glob("*Fuzzer.cpp")}
    require(targets and len(sources) == len(targets) and
            {source for source, _ in targets.values()} == sources, "unregistered fuzz target")
    for directory in (build / "fuzz-seeds", ROOT / "fuzz/regressions"):
        require(set(targets) == {p.name for p in directory.iterdir() if p.is_dir()},
                f"unmapped corpus under {directory}")
    return targets


def verify_replay(report, target, limit, folders):
    require(report["target"] == target and report["max_bytes"] == limit,
            f"{target} budget or binary mismatch")
    expected = {}
    for i, folder in enumerate(folders):
        paths = list(folder.iterdir())
        require(paths, f"empty corpus {folder}")
        for path in paths:
            require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
                    f"invalid input {path}")
            expected[i, path.name] = path
    counts, positive, events = {}, set(), set()
    for row in report["inputs"]:
        key = row["corpus"], row["file"]
        path = expected.pop(key, None)
        require(path, f"{target} duplicate or unexpected replay {key}")
        raw = path.read_bytes()
        require(row["size"] == len(raw) and row["sha256"] == sha256(raw).hexdigest(),
                f"replayed bytes differ for {path}")
        route = tuple(row["route"])
        require(route and len(route) == len(row["counts"]) and row["checks"],
                f"no decoder reached for {path}")
        for level, width in enumerate(row["counts"]):
            require(0 < width <= 256 and width == counts.setdefault(route[:level], width)
                    and raw[level] % width == route[level], f"inconsistent selector for {path}")
        if not row["corpus"]:
            require(tuple(raw[:len(route)]) == route, f"aliased selector in {path}")
            for name, (bad, good) in row["checks"].items():
                require(bad >= 0 and good >= 0 and bad + good, f"empty observation in {path}")
                if good:
                    events.add(name)
                    positive.update(route[:i + 1] for i in range(len(route)))
    require(not expected, f"missing replay for {list(expected)[:3]}")
    for prefix, width in counts.items():
        for i in range(width):
            require(prefix + (i,) in positive, f"{target} missing positive route {prefix + (i,)}")
    return events


def expect(report, seed, check, accepted=True, *, corpus=0):
    rows = [r for r in report["inputs"] if r["corpus"] == corpus and r["file"] == seed]
    require(len(rows) == 1 and rows[0]["checks"].get(check, (0, 0))[int(accepted)] > 0 and
            not rows[0]["checks"][check][int(not accepted)],
            f"{report['target']}/{seed} must record {check} accepted={accepted}")


def verify_contract(reports, events):
    expect(reports["snapshot"], "full", "FullProtocolStateSnapshot::decode")
    for seed, codec in [("epoch", "EpochCheckpoint"), ("frontier", "ArchiveFrontier"),
                        ("domain-coin_lots", "CoinLotsDomainCodec")]:
        expect(reports["snapshot"], seed, codec + "::decode")
        expect(reports["snapshot"], seed + "-truncated", codec + "::decode", False)
    expect(reports["genesis"], "schema-4", "GenesisDocumentCodec::decodeHistorical")
    for version, suffix in [(13, "Historical"), (14, "")]:
        for outcome in range(8):
            seed = f"governance-{version}-{outcome}"
            expect(reports["record"], seed, "GovernanceExecutor::decode" + suffix)
            expect(reports["transaction"], seed, "GovernanceProposalPayload::decode" + suffix)
    for index in range(8):
        expect(reports["record"], f"invalid-governance-{index}", "GovernanceExecutor::decode", False)
    for kind, count in {"kind": 15, "transaction": 13, "domain": 13,
                        "message": 21, "record": 10}.items():
        for index in range(1, count + 1):
            require(f"V1 {kind} {index}" in events, f"missing V1 {kind} {index}")
    block = reports["block"]
    header = "SignedBlockProposalMessage::decodeHeader"
    body = "SignedBlockProposalMessage::decode"
    verify = "SignedBlockProposalMessage::verify"
    archived = "proposal-historical-header-only"
    expect(block, archived, "SignedProposalHeader::decode", corpus=1)
    expect(block, archived, header, False, corpus=1)
    expect(block, archived, body, False, corpus=1)
    for seed in ("header-only", "body-truncated", "qc-substitution", "qc-wrong-value",
                 "qc-bad-signature", "pre-vote", "header-truncated"):
        name = "proposal-" + seed
        expect(block, name, header, seed != "header-truncated")
        if seed != "header-truncated":
            expect(block, name, "SignedProposalHeader::verify")
        full = seed in ("pre-vote", "qc-wrong-value", "qc-bad-signature")
        expect(block, name, body, full)
        if full:
            expect(block, name, verify, seed == "pre-vote")
    for step in ("prevote", "precommit"):
        expect(reports["quorum_certificate"], "bls-" + step, "QuorumCertificate::verify(BLS)")
    for seed in ("bls-reproposal", "bls-alternate"):
        expect(block, seed, verify + "(BLS)")
        expect(block, seed, "SignedProposalHeader::verify(BLS)")
        expect(block, "historical-" + seed, body, False)
        expect(block, "historical-" + seed + "-header", "SignedProposalHeader::decode")
    for seed in ("equivocation", "bls-conflict", "historical-bls-conflict"):
        expect(reports["vote"], seed, "ProposerEquivocationEvidence::decode")
    for row in reports["vote"]["inputs"]:
        if not row["corpus"] and row["route"] == [4]:
            # Selector, object prefix, two signed headers, observation time.
            header_bytes = 445 if row["file"] == "historical-bls-conflict" else 469
            require(row["size"] == 1 + 8 + 2 * header_bytes + 8,
                    "equivocation must contain only two signed headers")
    protection = reports["protection_evidence"]
    for vector in json.loads((ROOT / "docs/spec/protection-evidence-vectors.json").read_bytes())["codec"]:
        expect(protection, "record-" + vector["name"], "ProtectionEvidenceCodec::decode",
               vector["valid"])
    expect(protection, "snapshot-session", "ProtectionEvidenceGate::restore")
    expect(protection, "snapshot-checksum", "ProtectionEvidenceGate::restore", False, corpus=1)
    for seed, accepted in (("assignment", True), ("stop", True),
                           ("duplicate-enrollment", False), ("foreign-record", False)):
        expect(protection, seed, "ProtectionEvidenceGate::apply", accepted)
    funding = reports["funding_evidence"]
    for vector in json.loads((ROOT / "docs/spec/funding-evidence-vectors.json").read_bytes())["codec"]:
        expect(funding, "record-" + vector["name"], "FundingEvidenceCodec::decode",
               vector["valid"])
    expect(funding, "genesis-approved", "FundingVerifier::verifyGenesis")
    for seed in ("genesis-bad-owner-signature", "genesis-shared-control"):
        expect(funding, seed, "FundingVerifier::verifyGenesis", False)
    expect(funding, "books-clock", "FundingBooks::apply")
    for seed in ("books-second-genesis", "books-other-rules"):
        expect(funding, seed, "FundingBooks::apply", False)
    expect(funding, "source-sum-wrap", "FundingEvidenceCodec::decode", False, corpus=1)
    payment = reports["payment_documents"]
    vectors = json.loads((ROOT / "docs/spec/payment-request-vectors.json").read_bytes())
    for entry in vectors["carriers"]:
        if entry["carrier"] == "LINK" and entry["hex"]:
            expect(payment, "link-" + entry["name"], "PaymentDocumentCodec::openCarrier",
                   entry["expect"] == "OK")
    for entry in vectors["documents"]:
        expect(payment, "document-" + entry["name"], "PaymentDocumentCodec::decode",
               entry["valid"])
    for seed, accepted in (("evidence-height-1", True), ("evidence-height-2", True),
                           ("evidence-forged-vote", False), ("evidence-change-output", False),
                           ("evidence-key-rotation", False), ("evidence-malformed", False)):
        expect(payment, seed, "PaymentVerifier::verifyEvidence", accepted)
    expect(payment, "lowercase-link", "PaymentDocumentCodec::openCarrier", False, corpus=1)
    node = reports["v1_node"]
    expect(node, "finalize", "RuntimeBlockPipeline::commitCertifiedBlock")
    expect(node, "reload", "FinalizedBlockStore::reload")
    expect(node, "reload-truncated", "FinalizedBlockStore::reload", False)
    for vector in json.loads((ROOT / "docs/spec/v1-node-vectors.json").read_bytes())["invalid"]:
        for path in ("BlockVotingPhase::validateForPrevote", "BlockProductionPhase::produce"):
            expect(node, "proposal-" + vector["name"], path, False)
        expect(node, "artifact-" + vector["name"], "V1ValidationContext::sync", False)


def render(reports):
    lines = [
        "# Decoder coverage by corpus input", "",
        "Generated by [check_fuzz_coverage.py](../../scripts/check_fuzz_coverage.py). "
        "See [boundaries](decoder-boundaries.md) for scope and production limits.", "",
        "Every row runs in `fuzz_Replay_<target>` under CTest, including GCC ASan and UBSan. "
        "The [Clang job](../../.github/workflows/ci.yml) replays the same corpus under "
        "ASan, LSan and UBSan before 60 seconds of libFuzzer per target. "
        "The byte budget includes all selector bytes. A dot separates nested selectors.", "",
        "Inputs are relative to `fuzz-seeds/<target>/` in the build tree. "
        "`R/` denotes [regressions](../../fuzz/regressions) under the same target. "
        "`+` indicates a successful check or call, `−` a refusal and `±` both outcomes "
        "including negative controls. A successful parser call alone does not imply "
        "signature verification or admission. The archived JSON records individual counts "
        "and the SHA-256 of the bytes actually consumed.", "",
        "| Target | Route | Max bytes | Observed checks | Corpus |",
        "| --- | --- | ---: | --- | --- |",
    ]
    for target, report in sorted(reports.items()):
        groups = defaultdict(list)
        for row in report["inputs"]:
            checks = tuple(("±" if bad and good else "+" if good else "−") + name
                           for name, (bad, good) in sorted(row["checks"].items()))
            name = ("R/" if row["corpus"] else "") + row["file"]
            groups[tuple(row["route"]), checks].append(name)
        for (route, checks), names in sorted(groups.items()):
            label = ".".join(map(str, route))
            for index in range(0, len(names), 6):
                inputs = ", ".join(f"`{name}`" for name in sorted(names)[index:index+6])
                paths = ", ".join(f"`{name}`" for name in checks)
                lines.append(f"| [{target}](../../fuzz/{report['source']}.cpp) | {label} | "
                             f"{report['max_bytes']} | {paths} | {inputs} |")
    return "\n".join(lines) + "\n"


def fuzz_stats(path):
    log = path.read_text(encoding="utf-8", errors="replace")
    runs = re.findall(r"^stat::number_of_executed_units:\s*(\d+)", log, re.M)
    coverage = re.findall(r"\bcov: (\d+)", log)
    require(len(runs) == 1 and coverage and int(runs[0]) > 0 and int(coverage[-1]) > 0,
            f"missing libFuzzer results in {path}")
    require(not re.search(r"ERROR: (?:Address|Leak|UndefinedBehavior)Sanitizer|runtime error:", log),
            f"sanitizer finding in {path}")
    return {"executions": int(runs[0]), "coverage": int(coverage[-1])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--mode", choices=["native", "coverage", "asan", "fuzz"], default="native")
    parser.add_argument("--write", action="store_true", help="refresh the reviewed Markdown table")
    args = parser.parse_args()
    build = args.build_dir
    reports, events = {}, set()
    sha = revision()
    if args.mode in ("asan", "fuzz"):
        cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
        flags = re.findall(r"^CMAKE_CXX_FLAGS(?:_DEBUG)?:STRING=(.*)$", cache, re.M)
        engine = "fuzzer-no-link," if args.mode == "fuzz" else ""
        require(any("-fsanitize=" + engine + "address,undefined" in line and
                    "-fno-sanitize-recover=all" in line for line in flags),
                "missing sanitizer instrumentation")
    for target, (source, limit) in inventory(build).items():
        report = json.loads((build / "fuzz-replay" / (target + ".json")).read_bytes())
        events.update(verify_replay(report, target, limit, [
            build / "fuzz-seeds" / target, ROOT / "fuzz/regressions" / target]))
        report["source"] = source
        if args.mode == "fuzz":
            report["libFuzzer"] = fuzz_stats(build / "fuzz-logs" / (target + ".log"))
        reports[target] = report
    verify_contract(reports, events)
    table = render(reports)
    if args.write:
        require(not os.environ.get("CI"), "CI cannot rewrite the reference")
        TABLE.write_text(table, encoding="utf-8", newline="\n")
    require(TABLE.read_text(encoding="utf-8") == table,
            "decoder coverage changed, review reports and regenerate with --write")
    if args.output:
        evidence = {"commit": sha, "mode": args.mode, "targets": reports}
        args.output.write_text(json.dumps(evidence, sort_keys=True) + "\n", encoding="utf-8")
    count = sum(len(r["inputs"]) for r in reports.values())
    print(f"{sha} {args.mode} verified {count} inputs in {len(reports)} targets")


if __name__ == "__main__":
    main()
