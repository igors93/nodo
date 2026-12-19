"""Publish ADR 0012 vectors and replay all accepted V1 transition schedules."""

import argparse
import json
import subprocess
from pathlib import Path

import v1_replay
import v1_transition as transition
import verify_v1_vectors as wire
from generate_v1_proposal_vectors import LENGTH, Member
from v1_replay import settlement, state

SPEC = Path(__file__).resolve().parents[1] / "docs" / "spec"
TARGET = SPEC / "v1-proposer-vectors.json"
TLA = SPEC / "NodoProposerVectorsV1.tla"
ZERO = bytes(32)
raw = bytes.fromhex


def check(condition, name, rule):
    if not condition:
        raise ValueError(f"{name}: {rule}")


def encode(name, active, priority, last, length, sets):
    """Match both binary encoders and the independent canonical reader."""
    members = state.decode_set(active)
    native = {raw(k): p for k, p in priority.items()}
    validators = transition.validator_set(active)
    wire.top_level(validators, 10)
    root = wire.h("VALSET", validators).hex()
    check(validators == state.set_bytes(members), name, "kind 10")
    sets[root] = validators.hex()
    value = transition.vector(active, priority, last, length, False)
    wire.state_value(12, ZERO, value)
    check(value == state.schedule(members, last, native), name, "domain 12")
    check(value[:32].hex() == root, name, "schedule set commitment")
    return value


def evaluate(name, height, length, active, priority, following, sets):
    check(active == following or height % length == 0, name, "mid-epoch set change")
    before = encode(name, active, priority, height - 1, length, sets)
    members = state.decode_set(active)
    native = {raw(k): p for k, p in priority.items()}
    order = transition.proposer_order(active, priority)
    ranked = settlement.proposer_order(members, native)
    check(order == [v.hex() for v in ranked], name, "ranking")
    n = len(order)
    for r in (*range(2 * n + 2), wire.U64_MAX):
        check(transition.proposer_at(active, priority, r) == order[r % n]
              == settlement.proposer_at(members, native, r).hex(), name, f"round {r}")
    updated = transition.advance_priorities(active, priority, following)
    replayed = settlement.advance_priorities(members, native, state.decode_set(following))
    check(updated == {k.hex(): v for k, v in replayed.items()}, name, "priorities")
    after = encode(name, following, updated, height, length, sets)
    record = (b"\x09" + wire.h("PROPOSER-SCHEDULE", b"")
              + wire.h("STATE-VALUE", before) + b"\x00\x00\x00\x20"
              + wire.h("STATE-VALUE", after))
    wire.system_record(record)
    return {
        "name": name, "height": height, "epoch_length": length,
        "set_root": before[:32].hex(), "next_set_root": after[:32].hex(),
        "pre_schedule_hex": before.hex(), "post_schedule_hex": after.hex(),
        "order": order, "proposer_at_round": {
            str(r): order[r % n] for r in (n - 1, n, 2 * n + 1, wire.U64_MAX)
        },
        "record_hex": record.hex(),
    }, updated


def examples(sets):
    """Isolate scheduler arithmetic. Membership policy is tested by full blocks."""
    ids = sorted(range(1, 10), key=lambda i: Member(i, 1).id)

    def group(weights, rotate=None):
        result = {}
        for i, weight in enumerate(weights):
            if weight:
                m = Member(ids[i], weight, consensus=20 if i == rotate else None)
                result[m.id.hex()] = [m.owner.hex(), m.public.hex(), weight]
        return result

    # Seven finalized heights. Each unique ID earns its stake in primaries.
    active = group([3, 2, 1, 1])
    vector = dict.fromkeys(active, 0)
    winners = []
    for h in range(1, 8):
        case, vector = evaluate(f"weighted_cycle_{h}", h, LENGTH,
                                active, vector, active, sets)
        winners.append(case["order"][0])
        yield case
    check(not any(vector.values()) and
          [winners.count(k) for k in active] == [3, 2, 1, 1], "cycle", "primary counts")

    def example(name, weights, initial, expected, *, new=None, rotate=None):
        active, following = group(weights), group(new or weights, rotate)
        priority = dict(zip(active, initial, strict=True))
        case, result = evaluate(name, LENGTH, LENGTH, active, priority, following, sets)
        check(result == dict(zip(following, expected, strict=True)), name, "known result")
        return case

    # Scores all equal four. The lowest ID wins even with the smallest stake.
    yield example("unequal_stake_tie", [1, 3, 5, 7], [3, 1, -1, -3], [-12, 4, 4, 4])
    yield example("rotate_preserving_id", [5, 3, 2, 1], [-3, 1, 1, 1],
                  [2, -7, 3, 2], rotate=1)
    yield example("shrink_negative_residual", [1, 1, 1, 100], [2, 2, 2, -6],
                  [2, 1, 1, -4], new=[1, 1, 1, 1])
    yield example("primary_exits_positive_residual", [5, 3, 2, 1, 1], [0] * 5,
                  [1, 0, -1, 0], new=[0, 3, 2, 1, 1])
    yield example("leave_and_join", [5, 3, 2, 1], [0] * 4,
                  [-1, 8, 6, -13], new=[5, 3, 2, 0, 1])
    yield example("no_survivors", [3, 2, 1, 1], [0] * 4,
                  [0] * 4, new=[0] * 4 + [2, 3, 1, 1])
    w = wire.U64_MAX
    yield example("u64_total_i128_score", [w - 3, 1, 1, 1], [w, -w, 0, 0],
                  [w - 3, 1 - w, 1, 1])


def model_vectors(cases, sets):
    """Export the small wire fixtures to the actual TLA+ arithmetic model."""
    def weights(root):
        return {k.hex(): w for k, w, _, _ in wire.top_level(raw(sets[root]), 10)}

    def priorities(value):
        reader = wire.Reader(raw(value))
        reader.take(48)
        entries = reader.items(wire.MAX_SET, lambda: reader.blob(48))
        reader.end()
        return {e[:32].hex(): int.from_bytes(e[32:], "big", signed=True)
                for e in entries}

    def function(values):
        return " @@ ".join(f"({i} :> {v})" for i, v in values)

    lines = [
        "------------------------ MODULE NodoProposerVectorsV1 ------------------------",
        "EXTENDS NodoProposerV1, TLC",
        r"\* Generated by scripts/check_v1_proposers.py from the canonical bytes.",
        r"\* IDs are ordered over the union of both sets. Round ranks start at zero.",
        r"\* TLC uses bounded integers. The u64-total case runs in Python and C++.",
        "",
        "Matches(w,p,nextW,order,post) ==",
        r"    /\ CanonicalPriority(w,p)",
        r"    /\ Ranking(w,p) = order",
        r"    /\ AdvancePriority(w,p,nextW) = post",
        r"    /\ CanonicalPriority(nextW,post)",
    ]
    for case in cases:
        if case["name"] == "u64_total_i128_score":
            continue
        old, new = weights(case["set_root"]), weights(case["next_set_root"])
        ids = {k: i for i, k in enumerate(sorted(old.keys() | new.keys()), 1)}

        def table(entries):
            return function((ids[k], value) for k, value in entries.items())

        rows = [table(old), table(priorities(case["pre_schedule_hex"])),
                table(new), function(enumerate(ids[k] for k in case["order"])),
                table(priorities(case["post_schedule_hex"]))]
        lines.extend(["", r"\* " + case["name"], "ASSUME Matches(",
                      "    " + ",\n    ".join(rows) + ")"])
    return "\n".join(lines + ["=" * 78, ""])


def authenticated_state(encoded, root):
    """Recover the frozen set from domains 4 and 13, including rotated keys."""
    fields = wire.validate_leaves(list(map(raw, encoded)), raw(root))
    window = wire.Reader(fields[13, ZERO])
    commitment = window.id()
    window.take(32)
    active = {}
    for row in window.items(wire.MAX_SET, lambda: window.blob(48)):
        vid = row[:32]
        entry = fields[4, vid]
        active[vid.hex()] = [entry[:32].hex(), entry[32:64].hex(),
                             int.from_bytes(row[32:40], "big")]
    window.end()
    wire.need(commitment == transition.set_root(active), "liveness set root")
    return fields, active


def transitions(sets):
    fixture = json.loads((SPEC / "v1-transition-vectors.json").read_text("utf-8"))
    for case in fixture["cases"]:
        result, name = case["result"], case["name"]
        if result["error"]:
            continue
        ctx, block = fixture["contexts"][case["context"]], case["block"]
        check(ctx["pre_root"] == result["pre_root"]
              and wire.top_level(raw(result["receipts"][-1]), 5)["root"].hex()
              == result["root"], name, "state root commitments")
        before, active = authenticated_state(ctx["pre_leaves"], ctx["pre_root"])
        after, following = authenticated_state(result["leaves"], result["root"])
        length = int.from_bytes(before[9, bytes(8)][8:16], "big")
        schedule, _ = evaluate(name, block["height"], length, active,
                               ctx["state"]["priority"], following, sets)
        check(schedule["pre_schedule_hex"] == before[12, ZERO].hex()
              and schedule["post_schedule_hex"] == after[12, ZERO].hex()
              and schedule["next_set_root"] == result["next_set_root"], name, "leaves")
        check([r for r in result["records"] if r.startswith("09")]
              == [schedule["record_hex"]] == result["records"][-1:], name, "tag 9")
        order = schedule["order"]
        first = (0, order[0], 0, order[0])
        late = (0, order[0], wire.U64_MAX, order[wire.U64_MAX % len(order)])
        data = dict(ctx, block=block)
        check(transition.run(data, proposal=first) == result
              == v1_replay.run(data, proposal=late), name, "full replay or state root")
        yield dict(schedule, leaves=result["leaves"], root=result["root"])


def compare_native(probe, cases, sets):
    lines = [
        f"{c['epoch_length']} {sets[c['set_root']]} {c['pre_schedule_hex']} "
        f"{sets[c['next_set_root']]} {len(c.get('leaves', []))} "
        + " ".join(c.get("leaves", [])) + "\n" for c in cases
    ]
    result = subprocess.run([str(probe.resolve(strict=True)), "--schedule"],
                            input="".join(lines), text=True, stdout=subprocess.PIPE,
                            check=True)
    for case, line in zip(cases, result.stdout.splitlines(), strict=True):
        expected = ",".join(case["order"]) + " " + case["post_schedule_hex"]
        if "root" in case:
            expected += " " + case["root"]
        check(line == expected, case["name"], "native ranking or post-state")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check without rewriting")
    parser.add_argument("--probe", type=Path, help="native V1 conformance executable")
    args = parser.parse_args()
    sets = {}
    cases = list(examples(sets))
    published = {"format": "nodo-v1-proposers", "sets": sets, "cases": cases}
    text = json.dumps(published, indent=2, sort_keys=True) + "\n"
    model = model_vectors(cases, sets)
    blocks = list(transitions(sets))
    check(bool(blocks), "transitions", "no accepted blocks")
    if args.probe:
        compare_native(args.probe, cases + blocks, sets)
    for path, content in ((TARGET, text), (TLA, model)):
        if args.check:
            check(path.read_text("utf-8") == content, path.name, "fixture drift")
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
    print(f"Verified {len(cases)} proposer schedules and {len(blocks)} finalized blocks"
          + (" including native ranking, priorities and roots." if args.probe else "."))


if __name__ == "__main__":
    main()
