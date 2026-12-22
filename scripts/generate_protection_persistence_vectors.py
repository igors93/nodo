#!/usr/bin/env python3
"""Generate the roadmap 3.21 multi-hour protection fixture; requires `cryptography`.

The records come from the 2.14 writer's own encoders, so this file adds no
protocol encoding. It chains four renewed hours of AUDIT work for one worker,
a shared hour with a second worker that leaves fractional carry, and three
time jumps that let the committed state retire settled slots, ended sessions,
expired requests and enrollments, and needs past their window. Every
decision is stated by hand. The C++ store tests replay the fixture through
genesis replay, checkpoints, batches, restarts and injected interruptions.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import generate_protection_evidence_vectors as pe

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/spec/protection-persistence-vectors.json"
HOUR = 3600
DAY = 86_400


def make():
    rule = pe.Rule("p1", 1, 0)
    # Profile 2 takes over after the last jump, so rounds can name an old trigger.
    rule2 = pe.Rule("p2", 2, 3_350)
    # Work ends near height 2,960. The jumps then move time far enough for
    # every retention rule to fire while only a few heights pass.
    jumps = [(3_000, pe.O + 20_000), (3_100, pe.O + 32 * DAY), (3_300, pe.O + 95 * DAY)]
    cx = pe.Context(chain="nodo-persistence-test", rules=[rule, rule2], jumps=jumps)
    sc = pe.Scenario("persistence-hours", cx, "Four renewed AUDIT hours, a shared hour with "
                     "fractional carry, combined credits, idle retirement and jumps of two "
                     "hours, 32 days and 95 days.")
    a_ben, a_work = pe.Key("persist-a-beneficiary"), pe.Key("persist-a-worker")
    b_ben, b_work = pe.Key("persist-b-beneficiary"), pe.Key("persist-b-worker")
    expiry = pe.O + DAY

    enroll_a = sc.add(59, pe.enrollment(cx, rule, a_ben, a_work, 1, expiry, 58))
    first = sc.add(60, pe.request(cx, rule, enroll_a, a_work, a_ben, 1, 59))
    sc.add(62, pe.session_start(cx, rule, first, a_ben, a_work, 0, pe.start(6)))
    session_a = first.id

    def jobs(beneficiary, worker, session, cycle, first_slot, admit, heights, lane=0):
        trigger_of = lambda height: pe.slot_of(cx.time(height))  # noqa: E731
        out = {}
        for index, height in enumerate(heights):
            slot = first_slot + index
            out[slot] = sc.add(admit, pe.assignment(
                cx, rule, pe.need_transition(height), pe.AUDIT, pe.inputs_replay(cx, height),
                beneficiary, worker, session, cycle, slot, trigger_of(height), lane=lane))
        return out

    def renew(cycle, end, sequence):
        window = cx.height_at(end - 60)
        req = sc.add(window, pe.request(cx, rule, enroll_a, a_work, a_ben, sequence, window - 1,
                                        kind=2, session=session_a, cycle=cycle))
        begin = cx.height_at(end) - 2
        sc.add(begin, pe.session_start(cx, rule, req, a_ben, a_work, cycle, end, session=session_a))
        return begin + 1

    a_jobs = [jobs(a_ben, a_work, session_a, 0, 6, 62, range(1, 61))]
    heights = [range(100, 160), range(800, 860), range(1520, 1580)]
    for cycle in (1, 2, 3):
        end = pe.start(6 + 60 * cycle)
        admit = renew(cycle, end, cycle + 1)
        a_jobs.append(jobs(a_ben, a_work, session_a, cycle, 6 + 60 * cycle, admit,
                           heights[cycle - 1]))

    # B shares A's second hour on lane 1 from the same boundary.
    boundary = pe.start(66)
    enroll_b = sc.add(784, pe.enrollment(cx, rule, b_ben, b_work, 1, expiry, 783))
    req_b = sc.add(785, pe.request(cx, rule, enroll_b, b_work, b_ben, 1, 784))
    start_b = cx.height_at(boundary) - 2
    sc.add(start_b, pe.session_start(cx, rule, req_b, b_ben, b_work, 0, boundary))
    b_jobs = jobs(b_ben, b_work, req_b.id, 0, 66, start_b + 1, range(160, 220), lane=1)

    done = {}
    for cycle_jobs in a_jobs:
        for slot, job in cycle_jobs.items():
            done[(slot, 0)] = pe.full_slot(sc, cx, rule, job)
    for slot, job in b_jobs.items():
        done[(slot, 1)] = pe.full_slot(sc, cx, rule, job)

    credits = {}
    for cycle in range(4):
        first_slot = 6 + 60 * cycle
        ready = cx.height_at(pe.start(first_slot + 60) + pe.G)
        for slot in range(first_slot, first_slot + 60):
            outs = [done[(slot, 0)]["outcome"]]
            shared = (slot, 1) in done
            if shared:
                outs.append(done[(slot, 1)]["outcome"])
            accepted = 5 * len(outs)
            final = sc.add(ready, pe.summary(cx, rule, slot, accepted, accepted, outs))
            released = final.meta["released"]
            share = released * pe.D * 5 // accepted
            credits[(slot, 0)] = sc.add(ready, pe.credit(cx, rule, slot, a_ben, session_a, cycle, 3,
                                                         ready, share, 0))
            if shared:
                credits[(slot, 1)] = sc.add(ready, pe.credit(cx, rule, slot, b_ben, req_b.id, 0,
                                                             3, ready, share, 0))
    last_ready = cx.height_at(pe.start(246) + pe.G)
    assert last_ready < jumps[0][0]

    # After two idle hours every slot has settled and retired.
    after = jumps[0][0] + 1
    sc.add(after, credits[(6, 0)].bytes, "UNKNOWN_REFERENCE",
           "the settled slot and its paid identities were retired")
    sc.add(after, done[(6, 0)]["outcome"].bytes, "UNKNOWN_REFERENCE", "the assignment was retired")

    # 32 days later the enrollments and their sequences are gone.
    later = jumps[1][0] + 60
    c_ben, c_work = pe.Key("persist-c-beneficiary"), pe.Key("persist-c-worker")
    sc.add(later, pe.request(cx, rule, enroll_a, a_work, a_ben, 9, later - 1),
           "UNKNOWN_REFERENCE", "the enrollment retired 30 days after its expiry")
    sc.add(later, pe.enrollment(cx, rule, a_ben, a_work, 1, cx.time(later) + DAY, later - 1),
           "ACCEPTED", "sequence 1 again once the old enrollment and its sequence retired")

    # 95 days in, an assignment for a need consumed and retired long ago.
    final_height = jumps[2][0] + 100
    enroll_c = sc.add(final_height - 2, pe.enrollment(
        cx, rule2, c_ben, c_work, 1, cx.time(final_height) + DAY, final_height - 3))
    req_c = sc.add(final_height, pe.request(cx, rule2, enroll_c, c_work, c_ben, 1,
                                            final_height - 1))
    first_c = -(-(cx.time(final_height + 1) - pe.O) // pe.Q)
    sc.add(final_height + 1, pe.session_start(cx, rule2, req_c, c_ben, c_work, 0,
                                              pe.start(first_c)))
    old = pe.assignment(cx, rule, pe.need_transition(30), pe.AUDIT, pe.inputs_replay(cx, 30),
                        c_ben, c_work, req_c.id, 0, first_c + 1, pe.slot_of(cx.time(30)))
    sc.add(final_height + 2, old, "MALFORMED",
           "a profile 1 slot follows its trigger within 120 slots, so a retired need stays closed")
    round_trigger = pe.slot_of(cx.time(final_height + 1))
    sc.add(final_height + 2, pe.assignment(
        cx, rule2, pe.need_transition(30), pe.AUDIT, pe.inputs_replay(cx, 30), c_ben, c_work,
        req_c.id, 0, first_c + 1, round_trigger, round_=1, original=pe.slot_of(cx.time(30))),
        "OUTSIDE_WINDOW", "a later round naming an original trigger 95 days old")
    recent = final_height - 10
    sc.add(final_height + 2, pe.assignment(
        cx, rule2, pe.need_transition(recent), pe.AUDIT, pe.inputs_replay(cx, recent), c_ben,
        c_work, req_c.id, 0, first_c + 1, pe.slot_of(cx.time(recent))))
    data = sc.json()
    data["checkpoints"] = {
        "mid_hour": cx.height_at(pe.start(96)),
        "between_credits": cx.height_at(pe.start(126) + pe.G) + 1,
        "last_work": last_ready,
        "jumps": [j[0] for j in jumps],
        "final": final_height + 2,
    }
    return {"description": "Roadmap 3.21 multi-hour fixture built with the 2.14 encoders. "
                           "Synthetic keys and chain only. No payment.",
            "scenario": data}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare regenerated vectors with the committed file")
    args = parser.parse_args()
    output = json.dumps(make(), indent=1, sort_keys=True) + "\n"
    if args.check:
        if OUTPUT.read_text(encoding="utf-8") != output:
            raise SystemExit(f"{OUTPUT.relative_to(ROOT)} differs from the generator output")
        print(f"{OUTPUT.relative_to(ROOT)} is reproducible")
        return
    OUTPUT.write_text(output, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
