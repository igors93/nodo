#!/usr/bin/env python3
"""Run the pinned TLC checker over the bounded V1 models and retain the evidence."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

from check_dependency_pins import tlc_pin
from prepare_dependencies import sha256, verify

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "docs/spec"
# The witness deliberately refutes one invariant. All other searches must
# exhaust the queue, including the negative control with fairness removed.
CASES = (
    ("NodoProposerTraceV1", "NodoProposerTraceV1", "safety"),
    ("NodoConsensusSafetyV1", "NodoConsensusV1", "safety"),
    ("NodoConsensusV1", "NodoConsensusV1", "temporal"),
    ("NodoConsensusRecoveryV1", "NodoConsensusV1", "temporal"),
    ("NodoConsensusUnfairV1", "NodoConsensusV1", "unfair control"),
    ("NodoConsensusWitnessV1", "NodoConsensusV1", "witness"),
)
FLAGS = ["-workers", "1", "-seed", "115", "-fp", "0", "-coverage", "10", "-noGenerateSpecTE"]
JVM = ["-Duser.language=en", "-Duser.country=US", "-XX:+UseParallelGC", "-Xmx2g"]
TIMEOUT = 480


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def install_jar(source, work, pin):
    # The manifest adds two sibling JARs to the class path. Run only from
    # a private directory containing exactly the verified checker.
    jar = work / "tla2tools.jar"
    if source is None:
        with urlopen(pin["url"], timeout=90) as reply, jar.open("xb") as output:
            require(reply.geturl().startswith("https://"), "Insecure TLC redirect")
            shutil.copyfileobj(reply, output)
    else:
        shutil.copyfile(source, jar)
    verify(jar, pin["sha256"])
    with ZipFile(jar) as archive:
        manifest = archive.read("META-INF/MANIFEST.MF").decode().splitlines()
    require("X-Git-Revision: " + pin["revision"] in manifest, "Wrong TLC revision")
    return jar


def read_trace(path):
    trace = json.loads(path.read_text(encoding="utf-8"))["counterexample"]["state"]
    require([n for n, _ in trace] == list(range(1, len(trace) + 1)), "Truncated trace")
    states = [s for _, s in trace]
    require(states and not states[0]["gst"], "Trace must start before GST")
    require(states[-1]["gst"] and [s["gst"] for s in states] ==
            sorted(s["gst"] for s in states), "Missing stable GST")
    return states


def check_witness(states):
    """Validate the published witness milestones by state, not log text."""
    def when(predicate):
        for i, state in enumerate(states, 1):
            if predicate(state):
                return i
        raise ValueError("Decision witness skips a required transition")

    value = {"creation": 0, "creator": 4, "parent": "P", "payload": "A"}
    old_commit = {"round": 0, "voter": 2, "target": value}
    crash = when(lambda s: 2 in s["offline"] and old_commit not in s["precommits"]
                 and s["persistedPrecommit"][1]["0"] == value)
    skew = when(lambda s: 2 in s["offline"] and s["round"][:2] == [1, 0])
    restored = when(lambda s: 2 not in s["offline"] and old_commit in s["precommits"])
    delayed = when(lambda s: s["round"][0] == 1
                   and s["valid"][0] == {"round": 0, "block": value})
    gst = when(lambda s: s["gst"])
    proposal = {"round": 1, "proposer": 1, "block": value, "validRound": 0}
    prepared = when(lambda s: proposal in s["prepared"])
    sent = when(lambda s: proposal in s["proposals"])
    require(crash < skew < restored < delayed < gst < prepared < sent,
            "Invalid recovery or proposal persistence order")
    require(all(s["round"] == [1, 1, 1] and not s["offline"] for s in states[gst - 1:]),
            "Recovery witness left the stable round")
    require(all(v["voter"] in (1, 2, 3) for s in states
                for v in s["prevotes"] + s["precommits"]),
            "Recovery witness relies on a Byzantine vote")
    milestones = dict(crash=crash, skew=skew, restored_and_sent=restored, delayed_qc=delayed,
                      gst=gst, prepared=prepared, reproposal=sent)
    actual = {"round": 1, "block": value}

    def received_quorum(before, voter):
        # Own exposed vote counts locally. Neither a global quorum nor a
        # subsequent relay can supply the first decision in this fixture.
        require(set(before["inbox"][voter - 1]) == {1, 2, 3} - {voter},
                "Missing recipient-specific votes before lock or decision")

    # W=9, Q=7. Each of the three honest votes (3+2+2) is indispensable.
    previous = sent
    for step, durable in (("prevotes", "persistedPrevote"), ("precommits", "persistedPrecommit")):
        exposed = []
        for voter in (1, 2, 3):
            vote = {"round": 1, "voter": voter, "target": value}
            write = when(lambda s: s[durable][voter - 1]["1"] == value)
            send = when(lambda s: vote in s[step])
            require(previous < write < send, f"Wrong {step} write or send order")
            if step == "precommits":
                received_quorum(states[write - 2], voter)
                require(states[write - 1]["locked"][voter - 1] == actual,
                        "Missing durable lock at PRECOMMIT")
            exposed.append(send)
        previous = milestones[step] = max(exposed)
    decision = when(lambda s: actual in s["decided"])
    require(previous < decision and states[-1]["decided"] == [actual] * 3,
            "Expected a PRECOMMIT quorum followed by decisions on the same value")
    first = states[decision - 1]["decided"].index(actual) + 1
    received_quorum(states[decision - 2], first)
    return dict(milestones, first_decision=decision, all_decided=len(states))


def validate(record, log, trace_path):
    kind = record["kind"]
    errors = re.findall(r"^Error:.*$", log, re.M)
    counts = re.search(
        r"^([\d,]+) states generated, ([\d,]+) distinct states found, "
        r"([\d,]+) states left on queue\.$", log, re.M)
    depth = re.search(r"^The depth of the complete state graph search is (\d+)\.$", log, re.M)
    require(counts and depth and re.search(r"^Finished in .+$", log, re.M),
            "Missing TLC completion statistics")
    generated, distinct, pending = [int(n.replace(",", "")) for n in counts.groups()]
    record.update(generated=generated, distinct=distinct, pending=pending, depth=int(depth[1]))
    require(generated >= distinct > 1 and record["depth"] > 1
            and "Running breadth-first search Model-Checking" in log,
            "Empty or non-exhaustive search mode")
    if kind == "witness":
        require(record["exit"] == 12 and errors == [
            "Error: Invariant NoDecisionWitness is violated.",
            "Error: The behavior up to this point is:",
        ], "Expected only a NoDecisionWitness violation")
        record["witness"] = check_witness(read_trace(trace_path))
    elif kind == "unfair control":
        require(record["exit"] == 13 and pending == 0 and errors == [
            "Error: Temporal property PostGstProgress was violated.",
            "Error: The following behavior constitutes a counter-example:",
        ], "Expected only a PostGstProgress violation without fairness")
        states = read_trace(trace_path)
        require(f"State {len(states)+1}: Stuttering" in log
                and any(d["round"] == -1 and d["block"]["payload"] == "NIL"
                        for d in states[-1]["decided"]),
                "Expected an undecided post-GST stuttering trace")
        record["stutter_after"] = len(states)
    else:
        require(record["exit"] == 0 and not errors and pending == 0
                and "Model checking completed. No error has been found." in log
                and not trace_path.exists(), "TLC did not finish the full state space cleanly")
        if kind == "temporal":
            require("Checking 2 branches of temporal properties for the complete state space" in log
                    and "Finished checking temporal properties" in log,
                    "TLC skipped temporal checking")


def check_coverage(record, log):
    """Use actual TLC evaluation counts to catch omitted safety checks."""
    required = {"TypeOK", "Agreement", "Validity", "LockMonotonicity",
                "HonestVoteExclusivity", "PersistedBeforeExposed",
                "AccountableConflict", "ValueIdentity"}
    if record["module"] == "NodoProposerTraceV1":
        required = {"Normalized", "RoundIndependent", "CorrectSigner"}
    if record["kind"] == "temporal":
        required.add("CanContinue")
    counts = {name: int(n.replace(",", "")) for name, n in re.findall(
        r"^<(\w+) line [^>\n]+>\n  line [^\n]+: ([\d,]+)$", log, re.M)}
    record["invariant_evaluations"] = counts
    for name in sorted(required):
        require(counts.get(name, 0) >= record["distinct"],
                f"Incomplete invariant coverage for {name}")


def run_case(record, hashes, output, jar, java, env):
    name, module = record["config"], record["module"]
    directory = output / name
    directory.mkdir()
    trace = directory / "trace.json"
    path = directory / "tlc.log"
    with tempfile.TemporaryDirectory(dir=jar.parent) as tmp:
        work = Path(tmp)
        for filename, digest in hashes.items():
            shutil.copyfile(output / "inputs" / filename, work / filename)
            verify(work / filename, digest)
        args = [java, *JVM, "-cp", jar, "tlc2.TLC", *FLAGS, "-config", name + ".cfg",
                "-dumpTrace", "json", trace, module]
        with path.open("wb") as stream:
            result = subprocess.run(args, cwd=work, stdout=stream, stderr=subprocess.STDOUT,
                                    timeout=TIMEOUT, env=env)
        record["exit"] = result.returncode
    log = path.read_text(encoding="utf-8", errors="replace")
    validate(record, log, trace)
    check_coverage(record, log)


def report(output, data):
    text = json.dumps(data, indent=2) + "\n"
    (output / "summary.json").write_text(text, encoding="utf-8")
    rows = ["## V1 bounded model checks", "",
            f"TLA+ Tools {data['checker']['version']}, single-worker BFS, "
            f"{TIMEOUT} seconds per configuration.", "",
            "The proposer model covers five scenarios, three finalizations and rounds 0–9.",
            "Consensus covers one height and rounds 0–1. Safety and asynchronous",
            "recovery use three validators with weights 2,1,1. The recovery prefix,",
            "unfair control and decision witness use four with weights 3,2,2,2.",
            "In each case the last validator is Byzantine.", "",
            "| Configuration | Check | Result | Generated | Distinct | Pending | Depth |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: |"]
    for record in data["runs"]:
        fields = ("config", "kind", "status", "generated", "distinct", "pending", "depth")
        rows.append("| " + " | ".join(str(record.get(k, "-")) for k in fields) + " |")
    for record in data["runs"]:
        if "witness" in record:
            rows += ["", "Witness state numbers", ""]
            rows.extend(f"- {key.replace('_', ' ')} {index}"
                        for key, index in record["witness"].items())
    rows += ["", "The witness search must reach a decision. The unfair control must",
             "exhibit post-GST stuttering. These two traces are expected.",
             "See the artifact for bounds, tool identity, logs and traces.", ""]
    (output / "summary.md").write_text("\n".join(rows), encoding="utf-8")


def check(source, output):
    output.mkdir(parents=True, exist_ok=True)
    require(not any(output.iterdir()), "Use a fresh output directory")
    pin = tlc_pin()
    data = {"status": "failed", "revision": os.environ.get("GITHUB_SHA"), "checker": pin,
            "jvm_flags": JVM, "tlc_flags": FLAGS, "timeout_seconds": TIMEOUT, "runs": []}
    try:
        inputs = output / "inputs"
        inputs.mkdir()
        for pattern in ("Nodo*.cfg", "Nodo*.tla"):
            for path in SPEC.glob(pattern):
                shutil.copyfile(path, inputs / path.name)
        data["sha256"] = {p.name: sha256(p) for p in sorted(inputs.iterdir())}
        require({p.stem for p in inputs.glob("*.cfg")} == {name for name, _, _ in CASES},
                "TLC configuration set differs from the reviewed runs")
        env = os.environ.copy()
        for key in ("CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
            env.pop(key, None)
        with tempfile.TemporaryDirectory() as tmp:
            jar = install_jar(source, Path(tmp), pin)
            java = shutil.which("java")
            require(java, "Java runtime missing")
            data["java"] = subprocess.check_output([java, "-version"], env=env,
                                                   stderr=subprocess.STDOUT, text=True)
            data["java_sha256"] = sha256(Path(java))
            for name, module, kind in CASES:
                record = dict(config=name, module=module, kind=kind, status="failed")
                data["runs"].append(record)
                try:
                    run_case(record, data["sha256"], output, jar, java, env)
                    record["status"] = "passed"
                except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
                    record["error"] = str(error)
                print(json.dumps(record), flush=True)
                report(output, data)
        require(all(r["status"] == "passed" for r in data["runs"]), "Failed TLC checks")
        data["status"] = "passed"
    finally:
        report(output, data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--jar", type=Path, help="use this local JAR offline")
    group.add_argument("--download", action="store_true", help="fetch the locked release")
    parser.add_argument("--output", type=Path, required=True, help="fresh report directory")
    args = parser.parse_args()
    try:
        check(args.jar, args.output.resolve())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
