"""Cross-check the maximum V1 settlement with native admission and metering."""

import argparse
import subprocess
from pathlib import Path

from generate_v1_object_vectors import (
    blob, h, i64, items, nested, obj, optional, proposal_commitment,
    quorum_certificate, u8, u16, u32, u64,
)
from test_v1_maximum_settlement import run_case
from v1_transition import Block, at, leaves, parameters, set_root, validator_set, vector

raw = bytes.fromhex


def native_inputs(data, keys, result, parent, parent_qc):
    state, block = data["state"], data["block"]
    height = block["height"]
    length = state["parameters"]["0"][0]
    params = parameters(at(state["parameters"], (height - 1) // length))
    network = blob(data["chain"].encode("ascii")) + raw(data["genesis"])
    active, priority = state["active"], state["priority"]
    frozen = set_root(active)
    creator = min(active, key=lambda k: (-(priority[k] + active[k][2]), k))
    body = raw(result["body"])
    if parent[-44:-12] != raw(result["pre_root"]):
        raise ValueError("the parent must authenticate the initial state root")

    def proposal(qc):
        header = b"".join((
            network, u64(height), u16(1), raw(data["rules"]),
            u16(result["next_version"]), raw(result["next_rules"]),
            u64(0), h("BLOCK", parent), i64(block["time"]), raw(creator),
            frozen, raw(result["next_set_root"]), h("PARAMS", params),
            u64(block["price"]), h("QC", qc), raw(result["body_root"]),
            raw(result["tx_root"]), raw(result["receipt_root"]),
            raw(result["evidence_root"]), raw(result["root"]),
            u32(len(body)), u64(result["units"]),
        ))
        unsigned = obj(15, proposal_commitment(header, 0, raw(creator)))
        signature = keys[creator].sign(h("SIGN/PROPOSAL", unsigned))
        return header, obj(7, nested(header) + nested(body[8:]) +
                           u64(0) + raw(creator) + optional(nested(qc[8:])) +
                           optional(None) + optional(None) + signature)

    header, candidate = proposal(parent_qc)
    # The final signature ends just before three trailing u64 weights.
    bad = bytearray(parent_qc)
    bad[-25] ^= 1
    _, tampered = proposal(bytes(bad))

    target = h("BLOCK", obj(3, header))
    votes = []
    total = sum(row[2] for row in active.values())
    for vid in sorted(active):
        unsigned = obj(6, network + u64(height) + u64(0) + u8(2)
                       + optional(target) + raw(vid) + i64(block["time"]))
        votes.append((raw(vid), block["time"], keys[vid].sign(h("SIGN/VOTE", unsigned))))
    final = quorum_certificate(network, height, 0, 2, target, frozen, votes, total, total)
    receipts = items([raw(r)[8:] for r in result["receipts"]], structured=True)
    artifact = obj(12, nested(header) + nested(body[8:]) + receipts
                   + optional(nested(parent_qc[8:])) + nested(final))
    if len(artifact) + 270 > 4194304 or len(final) + 8 != 1039070:
        raise ValueError("unexpected V1 certificate or range size")
    return (raw(data["genesis_bytes"]), parent, validator_set(active),
            vector(active, priority, height - 1, length, False), params,
            candidate, artifact, tampered)


def benchmark_input(case):
    """The native execution starts at the same authenticated parent as both oracles."""
    data = case[0]
    before = leaves(Block(data).tree())
    inputs = native_inputs(*case)
    return ("".join(b.hex() + "\n" for b in inputs)
            + validator_set(data["history"]["1"]).hex() + "\n"
            + str(len(before)) + "\n"
            + "".join(b.hex() + "\n" for b in before))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    args = parser.parse_args()
    case = run_case()
    subprocess.run([str(args.probe.resolve(strict=True)), "--settlement"],
                   input=benchmark_input(case), text=True, check=True)


if __name__ == "__main__":
    main()
