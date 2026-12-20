"""Exercise authenticated V1 admission through separate node processes."""

from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

import v1_replay
import v1_transition as state
from generate_v1_node_vectors import certify, flip_last, genesis, make_vectors
from generate_v1_object_vectors import blob, h, i64, obj, pubkey, signed, u8, u16, u32, u64
from v1_transition_cases import (
    LOCKED, OPERATORS, OWNER, PARAM_BYTES, PARAMS, START, T, VID, WEIGHTS, checkpoint, evidence, keys,
)
from verify_v1_vectors import top_level

raw = bytes.fromhex


def framed(*blocks):
    return b"".join(blob(raw(b["artifact_hex"])) for b in blocks)


def request(op, row):
    if op in ("produce", "vote"):
        return raw(row["proposal_hex"])
    if op == "finalize":
        return blob(raw(row["proposal_hex"])) + blob(raw(row["certificate_hex"]))
    if op in ("import", "sync"):
        return framed(row)
    if op in ("store", "snapshot"):
        return raw(row["artifact_hex" if op == "store" else "snapshot_hex"])
    raise ValueError(op)


class Node:
    """Each invocation must reconstruct the same history from disk."""

    def __init__(self, executable, work, genesis):
        self.executable = executable
        self.work = work
        self.genesis = genesis
        self.origin = work / "genesis.bin"
        self.origin.write_bytes(raw(genesis["genesis_hex"]))
        self.checks = 0

    def run(self, op, tip, payload=None, *, directory="local", reason="", extra=(), **pins):
        network = self.genesis | pins
        cmd = [self.executable, "verify-v1", network["chain"],
               network["genesis_hash"], network["rules"],
               self.origin, self.work / directory, op, *extra]
        if payload is not None:
            source = self.work / "request.bin"
            source.write_bytes(payload)
            cmd.append(source)
        result = subprocess.run(cmd, cwd=self.work, capture_output=True,
                                text=True, errors="replace", timeout=300)
        description = f"{directory}/{op} {reason} (exit {result.returncode})"
        if tip is None:
            # Reject cleanly. Crashes and launch failures are test failures.
            valid = 0 < result.returncode < 128
        else:
            height, root = tip["height"], tip["state_root"]
            valid = (result.returncode == 0
                     and re.search(rf"\bheight={height}\b", result.stdout)
                     and re.search(rf"\bstate_root={root}\b", result.stdout))
            description += f" expected height={height} state_root={root}"
        if not valid:
            raise AssertionError(f"{description}\n{result.stdout}\n{result.stderr}")
        self.checks += 1


def genesis_checks(node):
    initial = node.genesis
    node.run("reload", initial)
    node.run("reload", None, chain="other-network")
    node.run("reload", None, genesis_hash=flip_last(raw(initial["genesis_hash"])).hex())
    node.run("reload", None, rules=flip_last(raw(initial["rules"])).hex())
    node.run("verify-migration", None, directory="uninstalled")
    node.run("unknown", None, b"ignored", directory="uninstalled")
    if (node.work / "uninstalled").exists():
        raise AssertionError("audit or unsupported operation initialized a directory")
    development = node.work / "development"
    development.mkdir()
    (development / "manifest.nodo").write_bytes(b"untrusted development directory")
    node.run("reload", None, directory="development")
    if (development / "writer.v1.lock").exists():
        raise AssertionError("V1 verifier modified another profile")
    for child in ("blocks", "migrations"):
        directory = development / child
        directory.mkdir()
        node.run("reload", None, directory=directory)
        if list(directory.iterdir()):
            raise AssertionError("V1 verifier modified historical storage")
    result = subprocess.run([node.executable, "init", "--network", "localnet",
                             "--data-dir", node.work / "local"],
                            cwd=node.work, capture_output=True, timeout=30)
    if not 0 < result.returncode < 128 or (node.work / "local/manifest.nodo").exists():
        raise AssertionError("development node reused the V1 directory")

    # Underfund a stake by one unit. Pin the altered object's actual hash
    # so the only remaining fault is the lot-to-validator reconciliation.
    data = node.origin.read_bytes()
    key = raw(LOCKED[0])
    prefix = key + h("TEST-ORIGIN", key) + raw(OWNER[0])
    wrong = data.replace(prefix + u64(WEIGHTS[0]), prefix + u64(WEIGHTS[0] - 1))
    if data == wrong:
        raise AssertionError("no matching genesis lot")
    top_level(wrong, 1)
    for name, value in (("backing", wrong), ("version", data[:4] + u16(2) + data[6:])):
        node.origin.write_bytes(value)
        node.run("reload", None, directory=name, genesis_hash=h("GENESIS", value).hex())
    # R02: reject unbonding/jail durations that cannot yield a valid i64 deadline at genesis.
    from struct import pack
    i64_max = 2**63 - 1
    max_duration = i64_max - (START + PARAMS[13] * PARAMS[0] * PARAMS[1])
    for name, unbonding, jail in (
        ("below-min-unbonding", 2419199, PARAMS[20]),
        ("max-i64-duration", i64_max, i64_max),
        ("past-genesis-deadline-bound", max_duration + 1, max_duration + 1),
    ):
        altered_params = list(PARAMS)
        altered_params[14], altered_params[20] = unbonding, jail
        altered_payload = pack(">QQQIIQQQQQQQHQQQQQHHQ", *altered_params)
        altered = data.replace(PARAM_BYTES, altered_payload)
        if altered == data:
            raise AssertionError("no matching genesis parameter block")
        node.origin.write_bytes(altered)
        node.run("reload", None, directory=name, genesis_hash=h("GENESIS", altered).hex())
    node.origin.write_bytes(data)


def admission_checks(node, vectors):
    first, second, third = vectors["blocks"]
    for op in ("produce", "vote"):
        node.run(op, node.genesis, request(op, first))
    node.run("finalize", first, request("finalize", first))
    node.run("reload", first)

    # Every defect is independently signed and certified for this height.
    # The same bytes must be refused before voting and on historical replay.
    for row in vectors["invalid"]:
        for op in ("produce", "vote", "finalize", "store", "import", "sync"):
            node.run(op, None, request(op, row), reason=row["name"])
        node.run("reload", first, reason=row["name"])
    for op in ("produce", "vote", "finalize", "store", "import", "sync"):
        node.run(op, None, request(op, third), reason="skipped height")
        data = request(op, second)
        prefix = 4 if op in ("finalize", "import", "sync") else 0
        start = prefix + 4
        node.run(op, None, data[:start] + u16(2) + data[start + 2:],
                 reason="unsupported wire version")
        # Final QC signatures precede the last three u64 fields.
        broken = flip_last(data) if op in ("produce", "vote") else (
            flip_last(data[:-24]) + data[-24:])
        node.run(op, None, broken, reason="signature")
    node.run("snapshot", None, request("snapshot", second), reason="untrusted header")
    for op in ("produce", "vote"):
        node.run(op, first, raw(second["creation_proposal_hex"]), reason="original value")
        node.run(op, None, raw(second["unauthorized_proposal_hex"]), reason="wrong round signer")
        node.run(op, first, request(op, second))
    node.run("finalize", second, request("finalize", second))
    node.run("snapshot", second, request("snapshot", second))
    forged = next(v for v in vectors["invalid"] if v["name"] == "forged_state")
    # The forged page proves its own root. Its embedded header differs from
    # the node's authenticated history at exactly the same height.
    node.run("snapshot", None, request("snapshot", forged), reason="fork")
    node.run("snapshot", None, flip_last(request("snapshot", second)), reason="bad proof")
    node.run("store", third, request("store", third))
    node.run("reload", third)

    history = node.work / "local/history.v1"
    original = history.read_bytes()
    if original != framed(first, second, third):
        raise AssertionError("persisted history differs from canonical frames")
    node.run("migrate", None, reason="no authorized upgrade at this height")
    node.run("verify-migration", None, reason="no installation")
    migration = history.parent / "migrations"
    if migration.exists() or history.read_bytes() != original:
        raise AssertionError("unannounced migration modified storage")
    migration.mkdir()
    node.run("reload", None, reason="migration outside an authorized boundary")
    migration.rmdir()
    alternate = next(v for v in vectors["invalid"] if v["name"] == "forged_receipt")
    for reason, corrupt in (("truncated QC", original[:-1]),
                            ("certified wrong execution", framed(first, alternate))):
        history.write_bytes(corrupt)
        node.run("reload", None, reason=reason)
        if history.read_bytes() != corrupt:
            raise AssertionError("reload silently modified rejected history")
    history.write_bytes(original)
    node.run("reload", third)

    # Simulate interruption before append, inside a frame, between frames,
    # and after flushing history but before removing the redo file.
    pending = history.with_name("history.v1.pending")
    prefix, batch = framed(first), framed(second, third)
    for n in (0, 1, len(framed(second)), len(batch) - 1, len(batch)):
        history.write_bytes(prefix + batch[:n])
        pending.write_bytes(u64(len(prefix)) + u64(len(batch)) + batch)
        node.run("verify-migration", None, reason="unfinished V1 append")
        if (history.read_bytes() != prefix + batch[:n]
                or pending.read_bytes() != u64(len(prefix)) + u64(len(batch)) + batch):
            raise AssertionError("audit finished an interrupted V1 append")
        node.run("reload", third, reason=f"recover append at byte {n}")
        if history.read_bytes() != original or pending.exists():
            raise AssertionError("V1 recovery must append missing bytes exactly once")

    history.unlink()
    pending.write_bytes(u64(0) + u64(len(original)) + original)
    node.run("reload", third, reason="interrupted first batch")
    if history.read_bytes() != original or pending.exists():
        raise AssertionError("first batch was not recovered")

    bad_batch = framed(alternate, third)
    for reason, existing, offset, declared, data in (
        ("wrong append offset", prefix, len(prefix) - 1, len(batch), batch),
        ("conflicting tail", prefix + flip_last(batch[:40]), len(prefix), len(batch), batch),
        ("truncated journal", prefix, len(prefix), len(batch), framed(second)),
        ("invalid pending execution", prefix, len(prefix), len(bad_batch), bad_batch),
        ("invalid final frame", prefix, len(prefix), len(batch), flip_last(batch)),
    ):
        journal = u64(offset) + u64(declared) + data
        history.write_bytes(existing)
        pending.write_bytes(journal)
        node.run("reload", None, reason=reason)
        if history.read_bytes() != existing or pending.read_bytes() != journal:
            raise AssertionError("rejected V1 recovery modified storage")
    pending.unlink()
    history.write_bytes(original)
    node.run("reload", third)


def peer_capture(initial, row):
    """One captured initiator session with deterministic public test keys."""
    peer, local, first, second = keys(71)[:4]
    network = blob(initial["chain"].encode("ascii")) + raw(initial["genesis_hash"])
    now = START + row["height"] * T

    def envelope(kind, sender, sequence, payload):
        fields = (network + u16(kind) + h("PEER", pubkey(sender)) + u64(sequence)
                  + i64(now) + u32(60) + blob(payload) + h("NET-PAYLOAD", payload))
        encoded = obj(14, signed(14, "SIGN/ENVELOPE", fields, sender)[0])
        top_level(encoded, 14)
        return encoded

    hello = envelope(1, peer, 1, h("PEER", pubkey(peer)) + pubkey(first)
                     + bytes([0xa1]) * 32 + u32(0))
    hello_hash = h("HANDSHAKE-MSG", hello)
    challenge = envelope(2, local, 1, h("PEER", pubkey(local)) + pubkey(second)
                         + bytes([0xa2]) * 32 + hello_hash)
    transcript = (b"NODO/V1/HANDSHAKE\0" + network + blob(hello) + blob(challenge)
                  + h("HANDSHAKE-KEYS", bytes([0xc1]) * 32 + bytes([0xc2]) * 32) + u8(1))
    pin = h("SIGN/HANDSHAKE", transcript)
    auth = envelope(3, peer, 2, hello_hash + h("HANDSHAKE-MSG", challenge) + peer.sign(pin))
    finalized = envelope(11, peer, 3, raw(row["artifact_hex"]))
    # Capture framing wraps complete network frames, including each frame's
    # independent u32 envelope length. HELLO and CHALLENGE are unframed.
    payload = blob(transcript) + blob(blob(auth)) + blob(blob(finalized))
    return (pubkey(local).hex(), pubkey(peer).hex(), pin.hex(), str(now)), payload


def peer_checks(node, vectors):
    first = vectors["blocks"][0]
    pins, payload = peer_capture(node.genesis, first)
    for index, name in enumerate(("local key", "peer key", "transcript hash")):
        wrong = list(pins)
        wrong[index] = flip_last(raw(wrong[index])).hex()
        node.run("peer", None, payload, directory="peer", extra=wrong, reason=name)
    late = (*pins[:3], str(int(pins[3]) + 60))
    node.run("peer", None, payload, directory="peer", extra=late, reason="expired AUTH")
    offset = 0
    for _ in range(2):
        offset += 4 + int.from_bytes(payload[offset:offset + 4], "big")
    malformed = payload[:offset + 4] + u32(0) + payload[offset + 8:]
    node.run("peer", None, malformed, directory="peer", extra=pins, reason="frame length")
    node.run("peer", None, flip_last(payload), directory="peer", extra=pins,
             reason="invalid FINALIZED signature")
    node.run("peer", first, payload, directory="peer", extra=pins)
    forged = next(v for v in vectors["invalid"] if v["name"] == "forged_state")
    pins, payload = peer_capture(node.genesis, forged)
    node.run("peer", None, payload, directory="peer", extra=pins,
             reason="authentic envelope with forged execution")
    node.run("reload", first, directory="peer")


def batch_checks(node, vectors, chain):
    first, second, third = vectors["blocks"]
    for op in ("import", "sync"):
        node.run(op, None, framed(first, second)[:-1], directory=op, reason="truncated tail")
        node.run("reload", node.genesis, directory=op)
        node.run(op, second, framed(first, second), directory=op)
        node.run(op, None, framed(second), directory=op, reason="replayed height")
        node.run(op, third, framed(third), directory=op)
        node.run("reload", third, directory=op)

    # Replay every height from genesis. A bad signature on the last block
    # must roll back the entire two-block batch, including the rotation.
    checkpoint = vectors["checkpoint"][0]
    rotation, after = vectors["epoch"]
    tail = framed(rotation, after)
    if not chain.endswith(tail):
        raise AssertionError("epoch fixtures differ from the replay archive")
    node.run("import", checkpoint, chain[:-len(tail)], directory="epoch")
    stale = framed(rotation) + blob(raw(after["stale_artifact_hex"]))
    node.run("sync", None, stale, directory="epoch", reason="expired key in new QC")
    # The authentic child uses the new key for the QC, the old key for
    # evidence at height 2879 and the old set for its parent certificate.
    node.run("sync", after, tail, directory="epoch")
    if (node.work / "epoch/history.v1").read_bytes() != chain:
        raise AssertionError("epoch replay persisted a different chain")


def proposal_evidence(data, authorized):
    proof = evidence(data, 2)
    if authorized:
        return proof
    # Sign both fixed-size headers with another genuine height-1 member.
    # The execution references take eligibility as input. The node must
    # independently authenticate the historical proposer order.
    pair = []
    for message in top_level(raw(proof["bytes"]), 9)["objects"]:
        unsigned = message[:-64].replace(raw(VID[0]), raw(VID[1]))
        pair.append(unsigned + OPERATORS[1].sign(h("SIGN/PROPOSAL", unsigned)))
    encoded = obj(9, u8(2) + b"".join(map(blob, sorted(pair))))
    return proof | {"id": h("EVIDENCE", encoded).hex(), "bytes": encoded.hex(),
                    "validator": VID[1]}


def evidence_pair(limit, proposer=None):
    """A height-1 conflict included at height 2, exactly 120 seconds old."""
    data = checkpoint()
    params = data["state"]["parameters"]["0"]
    original = state.parameters(params)[8:]
    params[15] = limit
    encoded = raw(data["genesis_bytes"]).replace(original, state.parameters(params)[8:])
    data.update(genesis_bytes=encoded.hex(), genesis=h("GENESIS", encoded).hex())
    initial = genesis(data) | {"height": 0}
    parent = initial | {"header_hex": "", "certificate_hex": ""}
    rows = []
    for height in (1, 2):
        active = data["state"]["active"]
        primary = state.proposer_order(active, data["state"]["priority"])[0]
        rounds = (0, primary, 0, primary)
        if height == 2:
            proof = evidence(data, 1) if proposer is None else proposal_evidence(data, proposer)
            data["block"].update(height=2, time=START + 2 * T, signers=sorted(active),
                                 evidence=[proof])
            if limit < 2 * T:
                for engine in (state, v1_replay):
                    if engine.run(data, proposal=rounds) != {"error": "HEIGHT"}:
                        raise AssertionError("reference admitted expired evidence")
                # Model the result of trusting a falsely recent parent.
                # parent_time is an execution input, absent from the proof.
                # Neither signed vote nor the actual genesis time changes.
                proof["parent_time"] += 2 * T - limit
        step = state.Block(data)
        result = step.apply(proposal=rounds)
        if result != v1_replay.run(data, proposal=rounds):
            raise AssertionError("reference evidence outcomes differ")
        parent = certify(step, result, rounds, parent)
        data["state"] = step.s
        rows.append(parent)
    return initial, *rows


def evidence_checks(executable, work):
    cases = (("age-inclusive", 2 * T, None, True), ("expired", 2 * T - 1, None, False),
             ("authorized", PARAMS[15], True, True), ("unscheduled", PARAMS[15], False, False))
    for name, limit, proposer, valid in cases:
        initial, first, second = evidence_pair(limit, proposer)
        folder = work / name
        folder.mkdir()
        node = Node(executable, folder, initial)
        for op in ("finalize", "store", "import", "sync"):
            node.run("store", first, request("store", first), directory=op)
            if op == "finalize":
                for stage in ("produce", "vote"):
                    node.run(stage, first if valid else None, request(stage, second),
                             directory=op, reason=name)
            node.run(op, second if valid else None, request(op, second),
                     directory=op, reason=name)
            node.run("reload", second if valid else first, directory=op)
        if not valid:
            (folder / "store/history.v1").write_bytes(framed(first, second))
            node.run("reload", None, directory="store", reason=name)
        yield node.checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", required=True, type=Path)
    args = parser.parse_args()
    executable = args.node.resolve(strict=True)
    chain = bytearray()
    vectors = make_vectors(chain)
    with tempfile.TemporaryDirectory(prefix="nodo-v1-") as directory:
        initial = vectors["genesis"][0] | {"height": 0}
        node = Node(executable, Path(directory), initial)
        genesis_checks(node)
        admission_checks(node, vectors)
        peer_checks(node, vectors)
        batch_checks(node, vectors, chain)
        checks = node.checks + sum(evidence_checks(executable, node.work))
    print(f"Verified {checks} V1 node invocations through height "
          f"{vectors['epoch'][-1]['height']}.")


if __name__ == "__main__":
    main()
