#!/usr/bin/env python3
"""Run the documented CLI walkthrough against a built Nodo in disposable directories."""

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
from string import Template
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
EXAMPLE = re.compile(r"<!-- nodo-example: ([\w-]+) -->\s*\x60{3}bash\n(.*?)\n\x60{3}", re.S)


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def read(path):
    return path.read_text(encoding="utf-8")


def field(output, name, separator=": "):
    match = re.search(rf"^{re.escape(name + separator)}(.+)$", output, re.M)
    require(match, f"Missing {name!r} in {output[:500]}")
    return match[1]


def examples():
    blocks = {}
    for source in (DOCS / "getting-started/verified-commands.md",
                   DOCS / "operations/networks-and-data-directory.md"):
        for name, body in EXAMPLE.findall(read(source)):
            require(name not in blocks, f"Duplicate example {name}")
            blocks[name] = body.splitlines()
    require(set(blocks) == {"local", "storage", "observer", "observer-run",
                            "validator-run", "operator", "genesis", "incompatible"},
            f"Check example markers: {list(blocks)}")
    return blocks


def arguments(line, values):
    # Never interpret shell syntax or execute a program selected by Markdown.
    words = shlex.split(line)
    require(words[0] == "nodo", f"Expected a nodo command: {line}")
    return [Template(word).substitute(values) for word in words[1:]]


def check_module_map():
    modules = read(DOCS / "architecture/module-map.md")
    missing = sorted(directory.name for directory in (ROOT / "src").iterdir()
                     if directory.is_dir() and f"| `{directory.name}` |" not in modules)
    require(not missing, f"Missing modules in architecture/module-map.md: {', '.join(missing)}")


def check_versions(cache):
    release = read(ROOT / "VERSION").strip()
    require(field(read(cache), "CMAKE_PROJECT_VERSION:STATIC", "=") == release,
            "Reconfigure CMake after changing VERSION")
    source = read(ROOT / "include/config/ProtocolVersion.hpp")
    wire = re.search(r'kProtocolVersion\s*=\s*"([^"]+)"', source)[1]
    schema_source = read(ROOT / "src/storage/StorageSchemaVersion.cpp")

    def version(function):
        return int(re.search(rf"::{function}\(\)\s*\{{\s*return (\d+);", schema_source)[1])

    current = version("currentNodeDataDirectoryVersion")
    minimum = version("minimumSupportedNodeDataDirectoryVersion")
    require(minimum == current, "Review the documented storage compatibility range")
    status = read(DOCS / "status.md")
    for label, value in (("Software", release), ("Wire", wire), ("Storage", str(current))):
        require(f"| {label} | `{value}` |" in status,
                f"Update the {label} row in docs/status.md")
    parameters = read(ROOT / "include/config/NetworkParameters.hpp")
    label = re.search(r'storageFormatVersion\s*=\s*"([^"]+)"', parameters)[1]
    guide = read(DOCS / "architecture/storage-and-reload.md")
    require(f"`{label}`" in status and f"`{label}`" in guide, "Stale profile storage label")
    require(f"`{wire}`" in guide and f"`{current} -> {current}`" in guide,
            "Review the storage guide's wire and migration values")
    check_module_map()
    print(f"Software {release}, wire {wire}, storage {minimum} through {current}")
    return wire, current


def files(directory):
    return {p.relative_to(directory): p.read_bytes() for p in directory.rglob("*") if p.is_file()}


def replace_once(path, before, after):
    data = path.read_bytes()
    require(data.count(before) == 1, f"Expected one {before!r} in {path.name}")
    path.write_bytes(data.replace(before, after))


def request(port, path, payload=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("POST" if payload else "GET", path, payload,
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        body = response.read().decode()
        require(response.status == 200, f"{path}: HTTP {response.status}")
        return body if path == "/metrics/prometheus" else json.loads(body)
    finally:
        conn.close()


def daemon_ports():
    # Discovery uses the UDP port immediately above the TCP listener.
    for _ in range(20):
        with socket.socket() as p2p, socket.socket() as rpc, socket.socket(type=socket.SOCK_DGRAM) as udp:
            p2p.bind(("127.0.0.1", 0))
            peer = p2p.getsockname()[1]
            if peer == 65535:
                continue
            try:
                udp.bind(("", peer + 1))
            except OSError:
                continue
            rpc.bind(("127.0.0.1", 0))
            return rpc.getsockname()[1], peer
    raise RuntimeError("No usable TCP/discovery port pair")


class Walkthrough:
    def __init__(self, exe, work, wire, schema):
        self.exe = exe
        self.work = work
        self.wire = wire
        self.schema = schema
        self.blocks = examples()
        self.env = os.environ.copy()
        self.env.pop("NODO_KEY_PASSWORD", None)
        self.calls = 0
        self.daemon_sessions = 0

    def run(self, args, reject=None):
        self.calls += 1
        result = subprocess.run([self.exe, *args], cwd=self.work, env=self.env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=30, text=True, errors="replace")
        out = result.stdout
        if reject is None:
            ok = result.returncode == 0
        else:
            ok = result.returncode == 1 and re.search(reject, out, re.I)
        require(ok, f"{args[:2]} returned {result.returncode}, expected {reject or 'success'}: {out[:500]}")
        return out

    def group(self, name, reject=None, **values):
        print(f"Running {name}", flush=True)
        return [self.run(arguments(line, values), reject) for line in self.blocks[name]]

    def local(self):
        (help_text, init, first, keys, listing, submit, pending, block, reload, audit,
         repeated, status, inspect, diagnostics, validators) = self.group("local")
        require("nodo node run" in help_text and "nodo storage status" in help_text, "CLI help")
        require("Latest height: 0" in init and "Latest height: 0" in first, "Expected a fresh root")
        require("Key count: 2" in listing and "BLS12_381" in keys, "Missing validator keys")
        require("WARNING: this key is deterministically derived" in keys, "Local key warning missing")
        require("Transaction id:" in submit and "Loaded mempool transactions: 1" in pending,
                "Pending transaction did not survive reload")
        require("Transactions finalized: 1" in block and "Loaded finalized blocks: 1" in reload
                and "Loaded mempool transactions: 0" in reload, "Finalization or reload failed")
        require("audit passed" in audit and "already initialized" in repeated, "Audit or repeat init")
        directory = self.work / "validator"
        manifest = read(directory / "manifest.nodo")
        height = field(manifest, "latestBlockHeight", "=")
        tip = field(manifest, "latestBlockHash", "=")
        root = field(manifest, "latestStateRoot", "=")
        require(height == "1" and tip == field(block, "Block hash"), "Manifest tip mismatch")
        for out in (reload, audit, repeated, status):
            require(field(out, "Latest height") == height and field(out, "Latest state root") == root,
                    "Reopening changed the committed state")
        for out in (reload, audit, status):
            require(field(out, "Latest hash") == tip, "Reopening changed the block hash")
        require(f"latestBlockHash={tip}" in inspect and f"protocol={self.wire}" in diagnostics,
                "Inspection or diagnostics mismatch")
        for out in (first, status):
            require(field(out, "Protocol") == self.wire, "CLI wire version differs from source")
        for path in ("manifest.nodo", "genesis.nodo", "peers/local_peer.nodo"):
            require(field(read(directory / path), "protocolVersion", "=") == self.wire, path)
        schema = read(directory / "storage_schema.nodo")
        require(schema == "NODO_STORAGE_SCHEMA_VERSION_V1\nschemaId=NODO_NODE_DATA_DIRECTORY\n"
                f"version={self.schema}\nminimumCompatibleVersion={self.schema}\n", schema)
        guide = read(DOCS / "architecture/storage-and-reload.md")
        require(f"```text\n{schema}```" in guide, "Documented schema file differs from init")
        for path in ("runtime/runtime_snapshot.nodo", "runtime/consensus_round.nodo",
                     "runtime/epoch_monetary_report.nodo", "runtime/epoch_treasury_report.nodo"):
            require(path in guide and (directory / path).is_file(), f"Missing stored or documented {path}")
        artifact = read(directory / "blocks/block_1.nodo")
        require(artifact.startswith("NODO_FINALIZED_BLOCK_ARTIFACT\n") and
                field(artifact, "blockHash", "=") == tip and "quorumCertificate=" in artifact,
                "Missing finalized artifact or embedded QC")
        offered = int(field(submit, "Fee raw units"))
        require(offered > 0 and field(artifact, "feeBurn.reason", "=") == "FULL_FEE_BURN"
                and all(int(field(artifact, label, "=")) == offered for label in (
                    "feeBalance.totalFeeRawUnits", "feeBalance.burnRawUnits",
                    "supplyDelta.burnedAmountRawUnits"))
                and all(field(artifact, label, "=") == "0" for label in (
                    "feeBalance.validatorRewardRawUnits", "feeBalance.treasuryRawUnits",
                    "rewardDistributionCount")), "The transfer fee must be burned in full")
        self.run(["tx", "submit", "--data-dir", "validator", "--timestamp", "1900000040",
                  "--fee", str(offered - 1)], "fee")
        after = self.run(["node", "reload", "--data-dir", "validator"])
        require("Loaded mempool transactions: 0" in after
                and field(after, "Latest state root") == root, "Underpriced transfer changed state")
        signer = field(keys.split("Key id: local-validator")[1], "Address")
        require(signer in validators, "Default validator missing from localnet set")
        return signer

    def storage(self):
        before = files(self.work / "validator")
        status, migrate, checkpoint, listing, backfill, plan, dry_run, archive, segments = self.group("storage")
        for out in (status, checkpoint, archive):
            report = json.loads(out)
            require(report["schemaVersion"] == self.schema and report["historyLayout"]
                    and report["finalizedHeight"] == 1 and report["checkpoints"]["nextHeight"] == 8,
                    "History or schema mismatch")
        require(f"Storage schema: {self.schema} -> {self.schema}" in migrate
                and "already current" in migrate, "Unexpected migration")
        require(json.loads(listing)["checkpoints"] == [] and json.loads(segments)["segments"] == []
                and "Created checkpoints: 0" in backfill, "Unexpected history")
        for out in (plan, dry_run):
            require("Pruning: DRY_RUN" in out and "Block body pruning: BLOCKED" in out, out)
        require(before == files(self.work / "validator"), "Storage checks changed the one-block root")

    def historical_migration(self, directory, genesis, tip, historical, projected):
        original = files(directory)
        pins = ["--trusted-genesis", genesis, "--trusted-tip", tip]
        location = ["--data-dir", directory]
        for command in ("migrate", "verify-migration"):
            base = ["storage", command, *location]
            self.run(["storage", command, *pins], "requires .*--data-dir")
            self.run([*base, *pins[:2]], "requires .*--trusted-tip")
            self.run([*base, *pins[2:]], "requires .*--trusted-genesis")
            self.run([*base, "--trusted-genesis", genesis.upper(), *pins[2:]], "canonical hash")
            self.run([*base, *pins[:2], "--trusted-tip", tip[:-1]], "canonical hash")
            self.run([*base, *pins, *pins[:2]], "canonical hash")
            for extra in (location, ["--network", "localnet"], ["--archive-only", "--archive-only"]):
                self.run([*base, *pins, *extra], "unexpected or repeated migration option")
        migrate = ["storage", "migrate", *location]
        verify = ["storage", "verify-migration", *location]
        self.run([*migrate, "--trusted-genesis", "7" + genesis[1:], *pins[2:]], "pinned network")
        self.run([*migrate, *pins[:2], "--trusted-tip", "2" + tip[1:]], "pinned chain")
        self.run([*verify, *pins], "no installed migration")
        require(files(directory) == original, "Rejected migration commands wrote to the source")

        for version, root, flags in ((4, historical, ["--archive-only"]), (5, projected, [])):
            args = [*pins, *flags, "--json"]
            report = json.loads(self.run([*migrate, *args]))
            require(report["changed"] is True and report["fromVersion"] == 4
                    and report["toVersion"] == version and report["height"] == 1
                    and report["inputRoot"] == historical and report["outputRoot"] == root
                    and report["supplyRaw"] == 999999999980
                    and (report["sourceRules"] == report["targetRules"]) == (version == 4)
                    and "activation is disabled" in report["reason"], report)
            installed = files(directory)
            require(all(installed.get(path) == data for path, data in original.items()),
                    "Offline migration changed historical source bytes")
            require(Path("migrations/pending.nodo") not in installed, "Pending migration after success")
            if version == 4:
                for name in ("1.state", "1.nodo"):
                    path = Path("migrations") / name
                    original[path] = installed[path]
                self.run([*verify, *pins], "installation is incomplete")
            for command in (verify, migrate):
                repeated = json.loads(self.run([*command, *args]))
                require(repeated == {**report, "changed": False}, repeated)
                require(files(directory) == installed, "Checking or repeating migration changed files")

        self.run([*verify, *pins[:2], "--trusted-tip", "2" + tip[1:]], "pinned chain")
        self.run([*migrate, *pins, "--archive-only"], "incompatible")
        self.run(["node", "reload", *location], "migration images cannot authorize")
        require(files(directory) == installed, "Rejected migration or reload changed installed files")

    def compatibility(self):
        # Use an actual pre-upgrade installation, including its original manifest.
        legacy = ROOT / "tests/fixtures/storage/schema-3"
        old = shutil.copytree(legacy, self.work / "legacy")
        require(field(read(old / "manifest.nodo"), "protocolVersion", "=") == "nodo/0.12",
                "Unexpected legacy fixture")
        self.reject_directory(old, "schema version 3 ")

        # A finalized one-block chain generated and audited by 2a6b452.
        legacy = ROOT / "tests/fixtures/storage/schema-4"
        old = shutil.copytree(legacy, self.work / "legacy-finalized")
        manifest = read(old / "manifest.nodo")
        require(field(manifest, "protocolVersion", "=") == "nodo/0.13"
                and field(manifest, "latestBlockHeight", "=") == "1"
                and (old / "blocks/block_1.nodo").is_file(), "Missing schema 4 history")
        self.reject_directory(old, "schema version 4 ")
        missing_manifest = shutil.copytree(legacy, self.work / "legacy-missing-manifest")
        (missing_manifest / "manifest.nodo").unlink()
        before_missing = files(missing_manifest)
        for command in (["init"], ["status"], ["node", "run"], ["node", "reload"], ["chain", "audit"]):
            self.run([*command, "--data-dir", missing_manifest], "manifest\\.nodo")
        require(files(missing_manifest) == before_missing,
                "Missing-manifest installation was modified by rejected commands")
        before = files(old)
        genesis = "68ab3d70b3f42ff514aa3f4ccbebfed8cf4d4b6884872b50b4c079f7e1c265d1"
        tip = "1e296a0e803b29f67330e30f07b3dcbf9a22e40856574523e0406e8c1949c647"
        historical = "3b965a06a8eba34ba913ccd924cbe1c26417836f244ad5aeda252e0b0267e546"
        projected = "1df2255865647b9591090cd2ffea6a957c01f98d5f1f3c31677ac9684f9ebc99"
        replay = self.run(["verify-history", genesis, tip, old])
        require(replay.strip() == (
            "Read-only historical replay height=1 "
            f"state_root={historical} projected_root={projected}"),
            "Unexpected schema 4 history projection: " + replay)
        require(files(old) == before, "Historical verification changed the original directory")
        self.run(["verify-history", genesis, "2" + tip[1:], old], "pinned chain")
        self.run(["verify-history", "7" + genesis[1:], tip, old], "pinned network")
        require(files(old) == before, "Rejected historical verification changed the original directory")
        wrong_root = shutil.copytree(old, self.work / "legacy-bad-root")
        replace_once(wrong_root / "manifest.nodo", b"latestStateRoot=3b96", b"latestStateRoot=4b96")
        before_mismatch = files(wrong_root)
        self.run(["verify-history", genesis, tip, wrong_root], "latestStateRoot does not match")
        require(files(wrong_root) == before_mismatch, "Historical root mismatch modified the files")
        inconsistent = shutil.copytree(old, self.work / "legacy-bad-floor")
        replace_once(inconsistent / "storage_schema.nodo", b"minimumCompatibleVersion=4",
                     b"minimumCompatibleVersion=3")
        before = files(inconsistent)
        self.run(["verify-history", genesis, tip, inconsistent], "intact schema-4")
        require(files(inconsistent) == before, "Historical verification changed a rejected directory")
        migrated = shutil.copytree(legacy, self.work / "legacy-migration")
        self.historical_migration(migrated, genesis, tip, historical, projected)
        require(self.run(["verify-history", genesis, tip, migrated]) == replay,
                "Migration changed the historical replay result")

        # Historical schema files from d4877f1, 0539136, b785d4b and 2a6b452.
        # Keep a populated root behind the gate to detect unintended writes.
        for version, floor in ((1, 1), (2, 1), (3, 3), (4, 4),
                               (self.schema + 1, self.schema + 1),
                               (f"0{self.schema}", self.schema), (None, None)):
            name = f"schema-{version}"
            old = shutil.copytree(self.work / "validator", self.work / name)
            marker = old / "storage_schema.nodo"
            if version is None:
                marker.unlink()
                error = "missing"
            else:
                marker.write_bytes(("NODO_STORAGE_SCHEMA_VERSION_V1\nschemaId=NODO_NODE_DATA_DIRECTORY\n"
                                    f"version={version}\nminimumCompatibleVersion={floor}\n").encode())
                error = ("canonical|invalid" if isinstance(version, str) else
                         "newer" if version > self.schema else f"schema version {version} ")
            self.reject_directory(old, error)

        old = shutil.copytree(self.work / "validator", self.work / "wrong-id")
        replace_once(old / "storage_schema.nodo", b"NODO_NODE_DATA_DIRECTORY", b"OTHER_SCHEMA")
        self.reject_directory(old, "unsupported storage schema id")

        for floor in (0, 1, self.schema - 1, self.schema + 1):
            old = shutil.copytree(self.work / "validator", self.work / f"floor-{floor}")
            replace_once(old / "storage_schema.nodo", f"minimumCompatibleVersion={self.schema}".encode(),
                         f"minimumCompatibleVersion={floor}".encode())
            self.reject_directory(old, "unsupported" if 0 < floor < self.schema else "invalid")

        old = shutil.copytree(self.work / "validator", self.work / "obsolete")
        replace_once(old / "keys/key_local-user.nodo", b"NODO_KEY_FILE_V4", b"NODO_KEY_FILE_V3")
        self.run(["keys", "list", "--data-dir", "obsolete"], "NODO_KEY_FILE_V3")
        self.run(["tx", "submit", "--data-dir", "obsolete"], "NODO_KEY_FILE_V3")
        replace_once(old / "blocks/block_1.nodo", b"NODO_FINALIZED_BLOCK_ARTIFACT\n",
                     b"NODO_FINALIZED_BLOCK_ARTIFACT_V1\n")
        self.run(["node", "reload", "--data-dir", "obsolete"], "artifact|schema|version")
        for wire in ("nodo/0.12", "nodo/0.13", "nodo/0.14"):
            old = shutil.copytree(self.work / "validator", self.work / f"wire-{wire[-2:]}")
            replace_once(old / "manifest.nodo", self.wire.encode(), wire.encode())
            before = files(old)
            for command in (["init"], ["status"], ["node", "run"], ["node", "reload"], ["chain", "audit"]):
                self.run([*command, "--data-dir", old], "protocol|" + re.escape(wire))
            require(files(old) == before, "A protocol mismatch must not rewrite the data directory")
        # R07: mismatched chainId or networkName with identical genesisConfigId
        # must also be rejected by repeated init without any writes.
        for label, needle, repl, pattern in (
            ("chain-id", b"chainId=nodo-localnet-1", b"chainId=nodo-localnet-2", "chainId|chain"),
            ("net-name", b"networkName=localnet", b"networkName=localnet-soak", "networkName|network"),
        ):
            bad = shutil.copytree(self.work / "validator", self.work / f"mismatch-{label}")
            replace_once(bad / "manifest.nodo", needle, repl)
            before = files(bad)
            for command in (["init"], ["status"], ["node", "reload"], ["chain", "audit"]):
                self.run([*command, "--data-dir", bad], pattern)
            require(files(bad) == before, f"A {label} mismatch must not rewrite the data directory")
        old = shutil.copytree(self.work / "validator", self.work / "built-in")
        replace_once(old / "genesis.nodo", self.wire.encode(), b"nodo/0.14")
        self.run(["genesis", "inspect", "--genesis-file", old / "genesis.nodo"], "protocol")
        self.run(["node", "reload", "--data-dir", old])
        for kind in ("monetary", "treasury"):
            copy = shutil.copytree(self.work / "validator", self.work / kind)
            (copy / f"runtime/epoch_{kind}_report.nodo").unlink()
            self.run(["node", "reload", "--data-dir", copy])
            self.run(["chain", "audit", "--data-dir", copy], f"{kind} report")
        self.run(["node", "reload", "--network", "localnet-soak", "--data-dir", "validator"], "genesis")
        bad_proposer = shutil.copytree(self.work / "validator", self.work / "bad-proposer")
        round_file = bad_proposer / "runtime/consensus_round.nodo"
        round_text = read(round_file)
        old_proposer = field(round_text, "proposerAddress", "=")
        replace_once(round_file, f"proposerAddress={old_proposer}".encode(),
                     b"proposerAddress=tampered-proposer")
        for command in (["node", "reload"], ["chain", "audit"]):
            self.run([*command, "--data-dir", bad_proposer], "proposer")
        self.run(["init", "--network", "mainnet", "--data-dir", "blocked"], "mainnet")
        self.run(["init", "--network", "testnet", "--data-dir", "unknown"], "testnet")

    def reject_directory(self, directory, error):
        before = files(directory)
        self.group("incompatible", error, OLD=directory.name)
        self.run(["init", "--data-dir", directory.name], error)
        require(files(directory) == before, f"Rejected operations modified {directory.name}")

    def ceremony(self):
        self.run(["init", "--network", "testnet-candidate", "--data-dir", "candidate"], "genesis")
        self.env["NODO_KEY_PASSWORD"] = secrets.token_hex(24)
        damaged = shutil.copytree(self.work / "validator", self.work / "damaged-manifest")
        (damaged / "manifest.nodo").write_bytes(b"incomplete\n")
        for directory in (damaged, self.work / "legacy-finalized", self.work / "legacy-missing-manifest"):
            before = files(directory)
            self.run(["keys", "create", "--network", "testnet-candidate", "--data-dir", directory,
                      "--type", "user", "--key-id", "peer"], "manifest|schema")
            report = self.run(["testnet", "readiness", "--data-dir", directory])
            require(all(line in report for line in (
                "Finalized height: unavailable", "Readiness: NOT_READY", "[FAIL] chain_initialized",
                "[FAIL] chain_audit_completed", "[FAIL] treasury_report_consistent",
            )), report)
            require(before == files(directory), f"Unexpected changes to {directory.name}")
        allocations = {}
        for i in range(1, 5):
            owner, signer, migrate = self.group("operator", OPERATOR=f"operator {i}")
            require("ALREADY_UP_TO_DATE" in migrate and "argon2id" in migrate, migrate)
            allocations[f"V{i}"] = ":".join((field(signer, "Public key"), field(signer, "Proof of possession"),
                                         field(owner, "Address"), "1000000"))
        create, inspect, init, reload = self.group("genesis", **allocations)
        require(field(create, "Genesis id") == field(inspect, "Genesis id") == field(init, "Genesis id")
                and "Bootstrap validators: 4" in inspect and "Latest height: 0" in reload,
                "Genesis creation, inspection and initialization disagree")
        # An operator initializes in the same directory as the pre-genesis keys.
        for line in self.blocks["genesis"][2:]:
            args = arguments(line, allocations)
            args[args.index("--data-dir") + 1] = "operator 1"
            self.run(args)
        for command in (["diagnostics"], ["testnet", "readiness"]):
            args = [*command, "--network", "testnet-candidate", "--data-dir", "operator 1"]
            self.run(args, "--key-id")
            self.run([*args, "--key-id", "signer"])
        # The ceremony initialized candidate explicitly. Let node run initialize
        # a second observer, then verify that both preserve the same genesis.
        for directory in ("candidate", "candidate-observer"):
            self.candidate_observer(directory, field(create, "Genesis id"))
        del self.env["NODO_KEY_PASSWORD"]
        source = self.work / "candidate.nodo"
        pinned = self.work / "candidate/genesis.nodo"
        require(source.read_bytes() == pinned.read_bytes(), "Pinned genesis differs")
        self.run(arguments(self.blocks["genesis"][0], allocations), "overwrite")
        replace_once(source, self.wire.encode(), b"nodo/0.14")
        self.run(["genesis", "inspect", "--genesis-file", source], "protocol")
        replace_once(pinned, b"NODO_GENESIS_DOCUMENT_V3", b"NODO_GENESIS_DOCUMENT_V1")
        self.run(["node", "reload", "--network", "testnet-candidate", "--data-dir", "candidate"],
                 "genesis")

    def candidate_observer(self, directory, expected_genesis_id):
        self.run(["keys", "create", "--network", "testnet-candidate",
                  "--data-dir", directory, "--type", "user",
                  "--key-id", "local-user"])
        for attempt in range(2):
            print(f"{directory} {'restart' if attempt else 'start'}", flush=True)
            port, peer = daemon_ports()
            cmd = [self.exe, "node", "run", "--network", "testnet-candidate",
                   "--data-dir", directory,
                   "--genesis-file", "candidate.nodo",
                   "--identity-key", "local-user",
                   "--listen", f"127.0.0.1:{peer}",
                   "--rpc-listen", f"127.0.0.1:{port}"]
            with subprocess.Popen(cmd, cwd=self.work, env=self.env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
                try:
                    deadline = time.monotonic() + 15
                    while True:
                        if child.poll() is not None:
                            raise RuntimeError(child.stdout.read().decode(errors="replace"))
                        try:
                            health = request(port, "/health")
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.1)
                    require(health["metrics"]["runtime"]["running"],
                            "testnet-candidate runtime is stopped")
                    require(request(port, "/metrics")["metrics"]["networkName"] == "testnet-candidate",
                            "testnet-candidate metrics network mismatch")
                    payload = json.dumps({"method": "nodo_getChainInfo", "jsonrpc": "2.0",
                                          "params": {}, "id": 1})
                    info = request(port, "/rpc", payload)["result"]
                    require(info["genesisConfigId"] == expected_genesis_id
                            and info["finalizedHeight"] == 0, info)
                finally:
                    if child.poll() is None:
                        child.terminate()
                    try:
                        log = child.communicate(timeout=10)[0]
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.communicate()
                        raise
                require(b"Nodo daemon running" in log,
                        "testnet-candidate daemon startup message missing")
                if os.name != "nt":
                    require(child.returncode == 0 and b"Nodo daemon stopped" in log, "SIGTERM stop failed")
                self.daemon_sessions += 1
        self.run(["node", "reload", "--network", "testnet-candidate",
                  "--data-dir", directory])

    def daemon(self, role, signer=None):
        line, = self.blocks[role + "-run"]
        manifest = read(self.work / role / "manifest.nodo")
        for attempt in range(2):
            print(f"{role} {'restart' if attempt else 'start'}", flush=True)
            port, peer = daemon_ports()
            values = {"RPC": f"127.0.0.1:{port}", "P2P": f"127.0.0.1:{peer}"}
            args = arguments(line, values)
            if signer:
                require("--validator-key" in args and args[args.index("--validator-key")+1] == "local-validator",
                        "Select the localnet signer explicitly")
            with subprocess.Popen([self.exe, *args], cwd=self.work, env=self.env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
                try:
                    deadline = time.monotonic() + 15
                    while True:
                        if child.poll() is not None:
                            raise RuntimeError(child.stdout.read().decode(errors="replace"))
                        try:
                            health = request(port, "/health")
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.1)
                    require(health["metrics"]["runtime"]["running"], "Runtime is stopped")
                    require(request(port, "/status")["latestHash"] == field(manifest, "latestBlockHash", "="),
                            "Daemon did not restore the expected block")
                    require(request(port, "/metrics")["metrics"]["networkName"] == "localnet", "Metrics")
                    require("nodo_" in request(port, "/metrics/prometheus"), "Prometheus metrics")
                    self.check_rpc(port, manifest, signer)
                finally:
                    if child.poll() is None:
                        child.terminate()
                    try:
                        log = child.communicate(timeout=10)[0]
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.communicate()
                        raise
                require(b"Nodo daemon running" in log, "Daemon startup message missing")
                if os.name != "nt":
                    require(child.returncode == 0 and b"Nodo daemon stopped" in log, "SIGTERM stop failed")
                self.daemon_sessions += 1
            self.run(["node", "reload", "--data-dir", role])

    def check_rpc(self, port, manifest, signer):
        def rpc(method):
            payload = json.dumps({"method": method, "jsonrpc": "2.0", "params": {}, "id": 1})
            return request(port, "/rpc", payload)["result"]

        info = rpc("nodo_getChainInfo")
        require(info["genesisConfigId"] == field(manifest, "genesisConfigId", "=")
                and info["finalizedHeight"] == int(field(manifest, "latestBlockHeight", "=")), info)
        if signer:
            require(signer in rpc("nodo_getValidators")["validators"], "Validator is outside active set")
        guide = read(DOCS / "development/json-rpc-public-api.md")
        documented = re.findall(r"^(?:nodo|stake|governance|light|rpc)_\w+$", guide, re.M)
        require(sorted(documented) == sorted(rpc("rpc_methods")["methods"]), "RPC method list drift")
        sample = re.search(r"\x60{3}json\n(.*?)\n\x60{3}", guide, re.S)[1]
        response = request(port, "/rpc", sample)
        require(response["id"] == "1" and response["result"]["latestHash"] == info["latestHash"],
                "Documented RPC example failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=ROOT / "build/cmake")
    options = parser.parse_args()
    cache = options.build_dir.resolve(strict=True) / "CMakeCache.txt"
    wire, schema = check_versions(cache)
    output = Path(field(read(cache), "NODO_CLI_OUTPUT_DIRECTORY:PATH", "="))
    require(output.is_absolute(), "CMake must record an absolute CLI output directory")
    exe = output / ("nodo.exe" if os.name == "nt" else "nodo")
    require(exe.is_file(), f"Build the CLI in {output} before running this check")
    with tempfile.TemporaryDirectory(prefix="nodo docs ") as tmp:
        check = Walkthrough(exe, Path(tmp), wire, schema)
        signer = check.local()
        check.storage()
        check.compatibility()
        check.ceremony()
        init, keys, listing = check.group("observer")
        require("Latest height: 0" in init and "CLASSIC_ED25519" in keys
                and "Key count: 1" in listing and "BLS12_381" not in listing, "Expected only a user key")
        for role, identity in (("observer", "missing"), ("validator", "local-validator")):
            check.run(["node", "run", "--data-dir", role, "--identity-key", identity], "Ed25519")
        check.daemon("observer")
        check.daemon("validator", signer)
        print(f"Passed {check.calls} CLI calls and {check.daemon_sessions} daemon sessions with live RPC queries.")


if __name__ == "__main__":
    main()
