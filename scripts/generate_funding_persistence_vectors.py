#!/usr/bin/env python3
"""Generate the roadmap 3.22 funding persistence fixture; requires `cryptography`.

The writer builds two height-ordered fixtures with the 2.15 record encoders
and states every expected decision by hand:

* from-genesis: the funding books start at the verified genesis and share
  heights 1-1700 with the 3.21 protection fixture, which the tests read from
  its own file, so protection credits, carry and receipts publish together
  with reservations, debits and burns;
* lock-end: the books continue an authenticated 2.15 checkpoint 600
  heights before the four-year lock ends and cross the year 4 to 5
  boundary, the depletion of both service reserves, a rule upgrade, the
  first creator installment and a failed coverage test.

Before writing, it replays both fixtures through the independent 2.15
checker in scripts/verify_funding_evidence_vectors.py, extended here only by
the 3.22 height binding, rule schedule and supply totals, and refuses to
write when a decision or total differs. The C++ store tests decide the same
inputs independently.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import generate_funding_evidence_vectors as fe  # noqa: E402
import verify_funding_evidence_vectors as fv  # noqa: E402

OUTPUT = ROOT / "docs/spec/funding-persistence-vectors.json"
PROTECTION = ROOT / "docs/spec/protection-persistence-vectors.json"
G, GRANT = fe.G, fe.REFERENCE["creator_grant"]
Y, T, L, O = fe.Y, fe.T, fe.L, fe.O
H4 = fe.LOCK // T                 # year 5 begins and the four-year lock ends
B1, B2 = H4 + L, H4 + 2 * L       # first and second day boundaries
STAKE = fe.REFERENCE["stake_per_operator"]
FULL = 24 * STAKE
PROTECTION_LAST = 1700            # protection heights shared with the from-genesis books


class Fixture:
    def __init__(self, name, description):
        self.name, self.description, self.steps = name, description, []

    def add(self, height, data, expect="ACCEPTED", note=""):
        assert not self.steps or self.steps[-1]["height"] <= height, "heights ascend"
        assert expect in fe.CODES
        step = {"height": height, "ledger": "funding", "hex": data.hex(), "expect": expect}
        if note:
            step["note"] = note
        self.steps.append(step)
        return data


class BoundBooks(fv.Books):
    """The 2.15 checker with the 3.22 height binding, rule schedule and totals."""

    def __init__(self, context, upgrades, minted):
        super().__init__(context)
        self.upgrades = upgrades
        self.minted = minted
        self.supply += minted
        self.receipts = self.lots_created = 0

    def rule_at(self, height):
        rule = self.rule
        for activation, upgrade in self.upgrades:
            if activation <= height:
                rule = upgrade
        return rule

    def apply_at(self, height, data):
        try:
            r = fv.decode(data)
            code = self.decide_at(r, height)
            ident = r.id
        except fv.Malformed:
            code, ident = "MALFORMED", fv.H("FUND/REJECTED", data)
        if code == "ACCEPTED":
            self.accepted.add(ident)
            if r.kind in (7, 9, 10):
                self.receipts += 1
            if r.kind in (7, 9):
                self.lots_created += 1
            if r.kind == 9:
                self.minted += r.mint
        self.transcript = fv.H("FUND/TRANSCRIPT", self.transcript
                               + fv.be(fv.CODES.index(code), 1) + ident)
        return code

    def decide_at(self, r, height):
        if r.kind <= 4:
            return "CONFLICT"
        if (r.chain, r.genesis, r.rule) != (self.chain, self.genesis, self.rule_at(height)):
            return "WRONG_NETWORK"
        if r.id in self.accepted:
            return "DUPLICATE"
        if r.height != height:
            return "INCONSISTENT"
        return getattr(self, "kind_" + fv.NAMES[r.kind].lower())(r)

    def totals(self, founding, operating):
        burned = sum(state[1] for state in self.lots.values())
        withdrawn = sum(state[0] for state in self.lots.values())
        released = limit(self.paid)
        restricted = (sum(self.reserves) + GRANT - released
                      + sum(founding[lot] - s[0] - s[1] for lot, s in self.lots.items()))
        liquid = (operating + fe.REFERENCE["protection_reserve"] - self.reserves[0]
                  + fe.REFERENCE["validator_reserve"] - self.reserves[1] + released + withdrawn
                  + self.minted)
        assert self.supply == G + self.minted - burned == restricted + liquid
        return {"supply": self.supply, "restricted": restricted, "liquid": liquid,
                "minted": self.minted, "burned": burned}


def limit(n):
    return fe.limit(GRANT, n)


def replay(fixture, context, upgrades, minted):
    books = BoundBooks(context, [(h, bytes.fromhex(r)) for h, r in upgrades], minted)
    for step in fixture.steps:
        code = books.apply_at(step["height"], bytes.fromhex(step["hex"]))
        if code != step["expect"]:
            raise SystemExit(f"{fixture.name} height {step['height']}: the 2.15 checker says "
                             f"{code}, the fixture states {step['expect']} ({step.get('note')})")
    founding = {lot: books.founding[lot].amount for lot in books.founding}
    final = {"transcript": books.transcript.hex(), "accepted": len(books.accepted),
             "paid": books.paid, "clock_height": books.clock.height,
             "last_day": books.clock.last_day, "reserves": list(books.reserves),
             "receipts": books.receipts, "lots": books.lots_created,
             "founding": {lot.hex(): list(state) for lot, state in sorted(books.lots.items())}}
    final.update(books.totals(founding, 24 * fe.REFERENCE["liquid_per_operator"]))
    return fixture.steps, final


def make():
    base = fe.Build()
    manifest_bytes = base.manifest()
    genesis = fe.genesis(manifest_bytes, base.creator)
    pins = base.pins(manifest_bytes, fe.TEST_KEYS)
    g, net1 = fe.record_id(genesis), base.net
    net2 = fe.Network(rule=fe.label("successor-rules-2"))
    lot_ids = [lt[:32] for lt in fe.derived_lots(net1, base.creator.public, base.operators)]
    creator_lot, creator_account = lot_ids[2], fe.account(base.creator.public)
    ops = sorted(base.operators, key=lambda o: o.vid)
    stake0, stake1 = lot_ids[3], lot_ids[5]
    owner0, owner1 = fe.account(ops[0].owner.public), fe.account(ops[1].owner.public)
    protection = json.loads(PROTECTION.read_text(encoding="utf-8"))["scenario"]

    # --- from genesis, beside the 3.21 protection fixture ---------------------------
    a = Fixture("from-genesis", "The verified genesis, then reservations, burns and debits in "
                "the heights of the 3.21 protection fixture, including its credit heights.")
    clock_a = a.add(1, fe.clock(g, net1, 1, 0))
    res_a, auth_a = fe.reservation(g, net1, 1, 2, 1, 0, 3600)
    res_b, auth_b = fe.reservation(g, net1, 1, 2, 1, 3600, 7200)
    a.add(2, res_a, note="the first hour of protection minutes")
    a.add(2, res_b)
    a.add(3, fe.reservation(g, net1, 2, 3, 1, 15, 20)[0], note="the duty of height 3")
    a.add(3, fe.reservation(g, net1, 3, 3, 1, 15, 20)[0], note="treasury room of height 3")
    a.add(4, fe.slash(g, net1, 4, stake0, 1_000_000_000, fe.label("evidence-a")),
          note="burns founding principal during the lock")
    a.add(4, fe.slash(g, net1, 4, stake0, 1, fe.label("evidence-a")), "REPLAYED",
          "the evidence burns once")
    a.add(5, fe.release(g, net1, 2, 5, stake0, 1, 1, owner0, fe.record_id(clock_a)),
          "PREMATURE", "day zero of the lock")
    a.add(6, genesis, "CONFLICT", "a rebuilt genesis allocates nothing")
    credits = sorted({s["height"] for s in protection["steps"]
                      if s["expect"] == "ACCEPTED" and int(s["hex"][12:16], 16) == 13
                      and s["height"] <= PROTECTION_LAST})
    duty = fe.window(2, 1, 15, 20)
    room = fe.window(3, 1, 15, 20)
    remaining = fe.REFERENCE["protection_reserve"]
    agg2, agg3 = fe.aggregate(g, net1, 2, 0, 1), fe.aggregate(g, net1, 3, 0, 1)
    between = protection["checkpoints"]["between_credits"]
    assert credits == [816, 1536] and between == 1537
    for index in range(6):
        height = credits[index // 3]
        if index == 3:
            a.add(1000, fe.debit(g, net1, 2, fe.label("duty-credit-a"), 1000, duty,
                                 fe.REFERENCE["validator_reserve"], [(agg2, duty)]),
                  note="the epoch 0 duty from the validator reserve")
            a.add(1001, fe.debit(g, net1, 3, fe.label("milestone-a"), 1001, room, 0,
                                 [(agg3, room)]), note="treasury mints")
            a.add(1002, fe.clock(g, net1, 1002, 0))
            a.add(1003, fe.clock(g, net1, 1004, 0), "INCONSISTENT",
                  "carried at another height than its own")
        payment = 1_000 + index
        source = auth_a if index % 2 == 0 else auth_b
        a.add(height, fe.debit(g, net1, 1, fe.label(f"protection-credit-{index}"), height,
                               payment, remaining, [(source, payment)]),
              note="a protection debit beside protection credits")
        remaining -= payment
    a.add(between, fe.debit(g, net1, 1, fe.label("protection-credit-0"), between, 5, remaining,
                            [(auth_a, 5)]), "REPLAYED", "the credit was already debited")
    a.add(between, fe.debit(g, net1, 1, fe.label("protection-credit-9"), between, 5,
                            remaining + 1, [(auth_a, 5)]), "INCONSISTENT",
          "a stale protection reserve")
    a.add(between, fe.debit(g, net1, 1, fe.label("protection-credit-9"), between, 5, remaining,
                            [(auth_a, 5)]))
    context_a = {"genesis": genesis.hex(), "pins": pins, "origin": O, "spacing": T,
                 "checkpoint": None, "epochs": {}}
    steps_a, final_a = replay(a, context_a, [], 0)

    # --- across the end of the lock -------------------------------------------------
    c0, upgrade = H4 - 600, H4 + 120
    b = Fixture("lock-end", "An authenticated 2.15 checkpoint 600 heights before the lock "
                "ends, with 5,000 and 3,000 raw units left in the service reserves.")
    roots = {e: fe.label(f"set-root-{e}") for e in (1459, 1460, 1461)}
    weights = {1459: FULL, 1460: FULL, 1461: 4 * limit(2) - 1}

    def wr(h):
        e = (h - 1) // L
        return [weights[e - 1], weights[e]], [roots[e - 1], roots[e]]

    clock_b = b.add(c0 + 1, fe.clock(g, net1, c0 + 1, 0))
    res4, auth_p4 = fe.reservation(g, net1, 1, c0 + 1, 4, Y - 600, Y)
    res5, auth_p5 = fe.reservation(g, net1, 1, c0 + 1, 5, 0, 600)
    b.add(c0 + 1, res4, note="the last ten minutes of year 4")
    b.add(c0 + 1, res5, note="an advance booking of the first ten minutes of year 5")
    b.add(c0 + 1, fe.reservation(g, net1, 1, c0 + 1, 4, Y - 120, Y - 60)[0], "CONFLICT",
          "inside the reserved end of year 4")
    b.add(c0 + 2, fe.release(g, net1, 2, c0 + 2, stake0, 1, 1, owner0, fe.record_id(clock_b)),
          "PREMATURE", "the lock has not ended")
    b.add(c0 + 2, fe.clock(g, net1, c0 + 3, 0), "INCONSISTENT",
          "a later clock carried early")
    b.add(c0 + 3, fe.slash(g, net1, c0 + 3, stake1, 500_000_000, fe.label("evidence-b")),
          note="a second slash of the checkpointed lot")
    b.add(c0 + 3, fe.slash(g, net1, c0 + 3, creator_lot, 1, fe.label("evidence-c")),
          "UNKNOWN_REFERENCE", "the grant is not a founding stake")
    b.add(c0 + 10, fe.debit(g, net1, 1, fe.label("credit-b1"), c0 + 10, 3_000, 5_000,
                            [(auth_p4, 3_000)]))
    b.add(c0 + 11, fe.debit(g, net1, 1, fe.label("credit-b2"), c0 + 11, 4_000, 2_000,
                            [(auth_p4, 4_000)]),
          note="depletes the protection reserve and mints the uncovered 2,000")
    b.add(c0 + 11, fe.debit(g, net1, 1, fe.label("credit-b3"), c0 + 11, 1_000, 2_000,
                            [(auth_p4, 1_000)]), "INCONSISTENT", "the reserve is depleted")
    b.add(c0 + 11, fe.debit(g, net1, 1, fe.label("credit-b3"), c0 + 11, 1_000, 0,
                            [(auth_p4, 1_000)]), note="fully minted")
    b.add(c0 + 11, fe.debit(g, net1, 1, fe.label("credit-b3"), c0 + 11, 1, 0,
                            [(auth_p4, 1)]), "REPLAYED", "the credit was already debited")
    w4, w5a, w5b = fe.window(2, 4, Y - 5, Y), fe.window(2, 5, 0, 5), fe.window(2, 5, 5, 10)
    t4, t5 = fe.window(3, 4, Y - 5, Y), fe.window(3, 5, 0, 5)
    b.add(H4 - 1, fe.reservation(g, net1, 2, H4 - 1, 4, Y - 5, Y)[0],
          note="the last duty of year 4")
    b.add(H4 - 1, fe.reservation(g, net1, 3, H4 - 1, 4, Y - 5, Y)[0])
    b.add(H4, fe.reservation(g, net1, 2, H4, 5, 0, 5)[0], note="the first duty of year 5")
    b.add(H4, fe.reservation(g, net1, 3, H4, 5, 0, 5)[0])
    b.add(H4, fe.debit(g, net1, 2, fe.label("duty-b1"), H4, w4, 3_000,
                       [(fe.aggregate(g, net1, 2, 1459, 4), w4)]),
          note="depletes the validator reserve at the year boundary")
    b.add(H4 + 1, fe.reservation(g, net1, 2, H4 + 1, 5, 5, 10)[0], note="a duty of epoch 1460")
    b.add(H4 + 1, fe.debit(g, net1, 2, fe.label("duty-b2"), H4 + 1, w5a + 1, 0,
                           [(fe.aggregate(g, net1, 2, 1459, 5), w5a + 1)]), "INCONSISTENT",
          "one raw unit beyond the year 5 duty of epoch 1459")
    b.add(H4 + 1, fe.debit(g, net1, 2, fe.label("duty-b2"), H4 + 1, w5a, 0,
                           [(fe.aggregate(g, net1, 2, 1459, 5), w5a)]))
    b.add(H4 + 2, fe.debit(g, net1, 3, fe.label("milestone-b"), H4 + 2, t4 + t5, 0,
                           [(fe.aggregate(g, net1, 3, 0, 4), t4),
                            (fe.aggregate(g, net1, 3, 0, 5), t5)]),
          note="treasury charges each source year")
    b.add(upgrade, fe.clock(g, net1, upgrade, 0), "WRONG_NETWORK",
          "the previous rules after the activation")
    b.add(upgrade, fe.clock(g, net2, upgrade, 0))
    b.add(upgrade, fe.reservation(g, net2, 1, upgrade, 5, 300, 900)[0], "CONFLICT",
          "overlaps minutes reserved under the previous rules")
    res5b, auth_p5b = fe.reservation(g, net2, 1, upgrade, 5, 600, 1200)
    b.add(upgrade, res5b)
    b.add(upgrade, fe.debit(g, net2, 1, fe.label("credit-b4"), upgrade, 10, 0,
                            [(auth_p5, 6), (auth_p5b, 4)]),
          note="the original authorization survives the upgrade")
    b.add(upgrade + 1, genesis, "CONFLICT", "an upgrade executes no fresh allocation")
    cov1 = b.add(B1, fe.coverage(g, net2, B1, 1, *wr(B1)))
    b.add(B1, fe.release(g, net2, 1, B1, creator_lot, 1, limit(1), creator_account,
                         fe.record_id(cov1)), note="the first creator installment")
    clock_1 = b.add(B1, fe.clock(g, net2, B1, 1))
    b.add(B1 + 1, fe.release(g, net2, 2, B1 + 1, stake0, 1, 683_561_643, owner0,
                             fe.record_id(clock_1)))
    b.add(B1 + 1, fe.release(g, net2, 2, B1 + 1, stake1, 1, 683_561_643, owner1,
                             fe.record_id(clock_1)))
    b.add(B1 + 2, fe.slash(g, net2, B1 + 2, stake0, STAKE - 683_561_643 + 1,
                           fe.label("evidence-d")), "INCONSISTENT",
          "one raw unit beyond the restricted remainder")
    b.add(B1 + 2, fe.slash(g, net2, B1 + 2, stake0, 1_000_000_000, fe.label("evidence-d")))
    b.add(B1 + 2, fe.slash(g, net2, B1 + 2, stake0, 1, fe.label("evidence-d")), "REPLAYED",
          "the evidence burns once")
    cov2 = b.add(B2, fe.coverage(g, net2, B2, 2, *wr(B2)),
                 note="the frozen weight of epoch 1461 is one raw unit short")
    b.add(B2, fe.release(g, net2, 1, B2, creator_lot, 2, limit(2) - limit(1), creator_account,
                         fe.record_id(cov2)), "PREMATURE", "the failed test pays nothing")
    clock_2 = b.add(B2, fe.clock(g, net2, B2, 1))
    b.add(B2 + 1, fe.release(g, net2, 2, B2 + 1, stake0, 2, 683_561_644, owner0,
                             fe.record_id(clock_2)))
    checkpoint = {"clock": fe.clock(g, net1, c0, 0).hex(), "reserves": [5_000, 3_000],
                  "lots": {stake1.hex(): [0, 2_000_000_000, 0]}, "minted": 7_000_000}
    epochs = {str(e): [weights[e], roots[e].hex()] for e in roots}
    context_b = {"genesis": genesis.hex(), "pins": pins, "origin": O, "spacing": T,
                 "checkpoint": checkpoint, "epochs": epochs}
    upgrades = [[upgrade, net2.rule.hex()]]
    steps_b, final_b = replay(b, context_b, upgrades, checkpoint["minted"])

    protection_context = protection["context"]
    return {
        "description": "Roadmap 3.22 funding persistence. Synthetic test keys, chains and "
                       "amounts only. No allocation or payment authority.",
        "codes": fe.CODES,
        "protection_fixture": PROTECTION.name,
        "genesis": genesis.hex(),
        "pins": pins,
        "fixtures": [
            {"name": a.name, "description": a.description, "first": 1,
             "last": PROTECTION_LAST,
             "protection_through": PROTECTION_LAST,
             "context": {"checkpoint": None, "epochs": {}, "upgrades": [], "origin": O,
                         "spacing": T, "jumps": protection_context["jumps"]},
             "targets": {"credits": credits[-1], "between_credits": between},
             "steps": steps_a, "final": final_a},
            {"name": b.name, "description": b.description, "first": c0 + 1, "last": B2 + 3,
             "protection_through": 0,
             "context": {"checkpoint": checkpoint, "epochs": epochs, "upgrades": upgrades,
                         "origin": O, "spacing": T, "jumps": []},
             "targets": {"depletion": c0 + 11, "year": H4, "upgrade": upgrade, "grant": B1,
                         "failed": B2},
             "steps": steps_b, "final": final_b},
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare the regenerated fixture with the committed file")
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
