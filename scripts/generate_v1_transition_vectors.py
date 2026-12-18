"""Cross-execute every published V1 transition with two isolated implementations."""

import argparse
import json
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import v1_replay
import v1_transition
from v1_replay.wire import root
from v1_transition_cases import cases

TARGET = Path(__file__).resolve().parents[1] / "docs/spec/v1-transition-vectors.json"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def shuffled(data):
    """Reverse insertion order everywhere except in consensus lists."""
    if isinstance(data, dict):
        return {key: shuffled(data[key]) for key in reversed(data)}
    if isinstance(data, list):
        return [shuffled(x) for x in data]
    return data


def execute(name, inputs, expected):
    copy = deepcopy(inputs)
    before = v1_transition.Block(copy)
    initial = [leaf.hex() for leaf in v1_transition.leaves(before.tree())]
    state_root = before.root().hex()
    independent = v1_replay.pre_leaves(inputs)
    check(initial == independent, f"{name} initial leaf mismatch")
    check(
        state_root == root("state", [bytes.fromhex(x) for x in independent]).hex(),
        f"{name} initial state root mismatch",
    )
    left = v1_transition.run(copy)
    right = v1_replay.run(inputs)
    check(inputs == copy, f"{name} mutated input")
    check(
        left.get("error") == expected,
        f"{name} expected {expected!r}, got {left.get('error')!r}",
    )
    for key in sorted(left.keys() | right.keys()):
        check(left.get(key) == right.get(key), f"{name} engines disagree on {key}")
    reverse = shuffled(inputs)
    check(
        left == v1_transition.run(reverse) == v1_replay.run(reverse),
        f"{name} depends on insertion order",
    )
    if expected:
        check(left == {"error": expected}, f"{name} leaked partial effects")
    else:
        check(
            left["pre_root"] == state_root
            and left["receipts"][-1].endswith(left["root"]),
            f"{name} missing or inconsistent root",
        )
    return initial, state_root, left


def generate():
    contexts, examples = {}, []
    names, records, errors = set(), set(), set()
    tags = {True: set(), False: set()}
    for example in cases():
        name, data, expected = example["name"], example["input"], example["error"]
        check(name not in names, f"duplicate example {name}")
        names.add(name)
        pre, state_root, result = execute(name, data, expected)
        context = dict(data, pre_leaves=pre, pre_root=state_root)
        block = context.pop("block")
        key = sha256(
            json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        contexts[key] = context
        examples.append(
            {"name": name, "context": key, "block": block, "result": result}
        )
        if expected:
            errors.add(expected)
        else:
            records.update(int(r[:2], 16) for r in result["records"])
        if block["transactions"]:
            # Last transaction is either accepted or the one designed to fail.
            wire = bytes.fromhex(block["transactions"][-1])
            tags[bool(expected)].add(wire[44 + int.from_bytes(wire[8:12], "big")])
    check(
        all(set(range(1, 14)) <= group for group in tags.values()),
        "missing transaction direction",
    )
    check(records == set(range(1, 11)), "missing system record")
    check(
        errors
        == {
            "ENCODING",
            "SIZE",
            "NETWORK",
            "TYPE",
            "AUTH",
            "DUPLICATE",
            "HEIGHT",
            "NONCE",
            "FEE",
            "LOT",
            "BALANCE",
            "STAKE_OWNER",
            "STAKE_STATE",
            "VALIDATOR_KEY",
            "VALIDATOR_STATE",
            "PROPOSAL",
            "VOTE",
            "DECISION",
            "TREASURY",
            "SUPPLY",
        },
        "incomplete rejection registry",
    )
    return {"format": "nodo-v1-transitions", "contexts": contexts, "cases": examples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="verify without rewriting fixtures"
    )
    args = parser.parse_args()
    data = generate()
    text = json.dumps(data, sort_keys=True, indent=2) + "\n"
    if args.check:
        check(TARGET.read_text(encoding="utf-8") == text, "V1 transition fixture drift")
    else:
        TARGET.write_text(text, encoding="utf-8", newline="\n")
    valid = sum(not c["result"]["error"] for c in data["cases"])
    print(
        f"Two engines agree on {valid} valid and {len(data['cases']) - valid} invalid blocks, "
        f"{len(data['contexts'])} initial contexts, 13 transaction types and 10 record tags."
    )


if __name__ == "__main__":
    main()
