"""Independent decision checks for the isolated ADR 0020 reference profile.

Use only Python integers and committed expectations. Signatures, finality,
milestone evidence and independence approvals are preverified fixture facts.
No block production, network calls, live authorization or fixture generation.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


SPEC = Path(__file__).resolve().parents[1] / "docs" / "spec"
COIN = 10**8
G = 24_000_000 * COIN
PROTECTION, VALIDATORS, GRANT, STAKE, LIQUID = (
    G * bps // 10_000 for bps in (5000, 4000, 500, 499, 1)
)
DAY, T, L = 86400, 5, 17280
YEAR = 365 * DAY
DAYS = 20 * 365
TREASURY = 72_000 * COIN
MEMBERS, MIN_STAKE = 9619, 10_000 * COIN
MAX_AMOUNT = 2**63 - 1
CAP = min(MAX_AMOUNT, (MEMBERS + 1) * MIN_STAKE - 1)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fixture key")
    return result


def load(name):
    return json.loads((SPEC / name).read_text(encoding="utf-8"), object_pairs_hook=unique)


def split(operators):
    if operators <= 0 or STAKE % operators or LIQUID % operators:
        return None
    return [PROTECTION, VALIDATORS, GRANT, STAKE // operators, LIQUID // operators, 0]


def operator_case(change):
    count = 25 if change == "twenty-five" else 24
    stake, liquid = split(count)[3:5]
    rows = [dict(id=i, control=i, owner=i, address=i, credential=i,
                 stake_id=2*i, liquid_id=2*i+1, stake=stake, liquid=liquid,
                 approved=True) for i in range(count)]
    creator = "pinned"
    if change == "related":
        rows[0]["control"] = creator
    elif change == "same-owner":
        rows[0]["owner"] = rows[1]["owner"]
    elif change == "same-lot":
        rows[0]["stake_id"] = rows[1]["stake_id"]
    elif change == "unapproved":
        rows[0]["approved"] = False
    elif change == "repinned-creator":
        creator = "other"
    elif change == "stake-to-liquid":
        rows[0]["stake"] -= 1
        rows[0]["liquid"] += 1
    elif change not in ("none", "twenty-five"):
        raise ValueError(change)
    lots = {r[k] for r in rows for k in ("stake_id", "liquid_id")}
    return (creator == "pinned" and count == 24 and len(lots) == 2 * count
            and all(len({r[k] for r in rows}) == count
                    for k in ("id", "control", "owner", "address", "credential"))
            and all(r["approved"] and r["control"] != creator and
                    r["stake"] == stake >= MIN_STAKE and r["liquid"] == liquid
                    for r in rows))


def vest(v, dt, paid, previous, current):
    prior_day = max(0, v // DAY - 4 * 365)
    if (not 0 <= v <= MAX_AMOUNT - T or v % T or not T <= dt <= MAX_AMOUNT
            or not 0 <= paid <= min(prior_day, DAYS)):
        return None
    after = v + T
    day = max(0, after // DAY - 4 * 365)
    credit = 0
    if day > prior_day and paid < DAYS:
        if any(x is None or not 0 < x <= CAP for x in (previous, current)):
            return None
        proposed = GRANT * (paid + 1) // DAYS
        if proposed <= min(previous, current) // 4:
            credit = proposed - GRANT * paid // DAYS
            paid += 1
    return [after, day, paid, credit]


def withdraw(day, principal, slashed, withdrawn, hold):
    ceiling = min(principal, principal * day // DAYS, principal - slashed)
    if min(day, slashed, withdrawn) < 0 or not 0 < principal <= CAP or withdrawn > ceiling:
        raise ValueError("invalid founding lot")
    return 0 if hold else ceiling - withdrawn


def annual(year):
    # The first ten rows fall by 60,000 NODO each year.
    if not 1 <= year <= 1 + MAX_AMOUNT // YEAR:
        raise ValueError("year")
    total = max(120_000, 720_000 - (year - 1) * 60_000) * COIN
    return [total // 2, total * 2 // 5, total // 10]


def window(year, start, end):
    if not 0 <= start <= end <= YEAR:
        raise ValueError("interval")
    return [c * end // YEAR - c * start // YEAR for c in annual(year)]


def duty(height, start, dt):
    if (height < 0 or start < height*T or dt < T or start + dt >= MAX_AMOUNT
            or (height == 0 and (start != 0 or dt != T))):
        raise ValueError("clock")
    # Only a single nominal interval can accrue, even across a long jump.
    closing_year = (start + dt - 1) // YEAR
    parts, treasury = [], 0
    for y in range(start // YEAR, (start + T - 1) // YEAR + 1):
        a, b = max(0, start - y*YEAR), min(YEAR, start + T - y*YEAR)
        _, amount, elapsed = window(y + 1, a, b)
        if height % L:
            parts.append(amount)
        if y == closing_year:
            treasury += elapsed
    return [parts, sum(p // 24 for p in parts), treasury]


def treasury(ceiling, issued, pending, balance, request, *, older=0):
    return (min(ceiling, issued, pending, older, balance) >= 0 and request > 0
            and ceiling <= TREASURY and request <= ceiling - issued - pending
            and request <= TREASURY - balance - pending - older)


def approval(decision, current, expiry, *, milestone=True, frozen=False, used=False):
    return (0 <= decision and decision + 2 <= current < expiry
            and milestone and not frozen and not used)


def assign_sources(fragments, reserve):
    """Fragments arrive in readiness order. Keep the source of every subdivision."""
    total = sum(value for _, value in fragments)
    whole, carry = divmod(total, 100)
    debit = min(reserve, whole)
    left = [debit * 100, (whole - debit) * 100, carry]
    sources = [[], [], []]
    for identity, value in fragments:
        if value <= 0:
            raise ValueError("nonpositive fragment")
        for i, room in enumerate(left):
            take = min(value, room)
            if take:
                sources[i].append((identity, take))
                left[i] -= take
                value -= take
    return sources


def credits(reserve, room, rows):
    # Stage a complete ordered batch. Never return a partial prefix on failure.
    ordered = sorted(rows)
    ids = {(auth, phase, who) for _, _, auth, phase, who, _ in rows}
    if (len(ids) != len(rows) or min(reserve, room) < 0
            or sum(r[-1] for r in rows) > reserve + room):
        return None
    paid = []
    for _, _, auth, phase, who, amount in ordered:
        if phase not in (0, 1) or amount <= 0:
            return None
        debit = min(reserve, amount)
        reserve -= debit
        paid.append([auth, phase, who, debit, amount - debit])
    return paid


def uncovered(held, principal):
    # Apply existing principal in subdivisions before rounding up the deficit.
    return (max(0, held - principal * 100) + 99) // 100


def capacity(supply, reserves, held, pending, legacy, add):
    if (min(supply, *reserves, *held, pending, legacy, *add) < 0
            or sum(reserves) > supply or len(add) != 3 or len(reserves) != 2
            or len(held) != 2 or held[1] % 100 or add[1] % 100):
        raise ValueError("invalid capacity inputs")
    mint = [uncovered(held[i] + add[i], reserves[i]) for i in range(2)]
    return [*mint, sum(mint) + legacy + pending + add[2] <= CAP - supply]


class GenesisFunding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load("genesis-funding-vectors.json")

    def test_fixed_decisions(self):
        functions = {
            "genesis": (5, split), "operators": (8, operator_case),
            "vesting": (23, vest), "bootstrap": (10, withdraw),
            "years": (12, annual), "windows": (13, window),
            "duty": (6, duty), "treasury": (8, treasury),
            "credits": (7, credits), "capacity": (8, capacity),
        }
        self.assertEqual(set(self.data), set(functions))
        for group, (count, check) in functions.items():
            cases = self.data[group]
            self.assertEqual(len(cases), count, group)
            self.assertEqual(len({case["name"] for case in cases}), count, group)
            for case in cases:
                with self.subTest(group=group, name=case["name"]):
                    args = {k: v for k, v in case.items() if k not in ("name", "expected")}
                    # Exact JSON types matter, including boolean versus integer.
                    self.assertEqual(json.dumps(check(**args)), json.dumps(case["expected"]))

    def test_published_genesis(self):
        text = (SPEC / "genesis-funding.md").read_text(encoding="utf-8")
        matches = re.findall(r"^\| ([^|]+) \| (\d+) \| (\d+) \| (\d+) \|$", text, re.M)
        expected = [("Protection reserve", 1, PROTECTION), ("Validator reserve", 1, VALIDATORS),
                    ("Creator lock", 1, GRANT), ("Founding stake", 24, STAKE),
                    ("Operating balance", 24, LIQUID)]
        self.assertEqual([(k, int(n), int(total)) for k, n, _, total in matches], expected)
        for _, n, each, total in matches:
            self.assertEqual(int(n) * int(each), int(total))
        self.assertEqual(sum(t for _, _, t in expected), G)
        self.assertEqual(sum(n for _, n, _ in expected), 51)
        self.assertEqual(2 * STAKE // 3 // (STAKE // 24) + 1, 17)
        self.assertEqual((STAKE - 1) // 3 // (STAKE // 24), 7)
        self.assertIn(f"m = {MIN_STAKE}", text)
        self.assertIn(f"= {CAP}", text)

    def test_all_installments(self):
        total = 0
        for i in range(1, DAYS+1):
            v = 4 * YEAR + i * DAY - T
            after, day, paid, amount = vest(v, T, i-1, 4*GRANT, 4*GRANT)
            total += amount
            self.assertEqual((after, day, paid), (v + T, i, i))
            self.assertIn(amount, (16_438_356_164, 16_438_356_165))
            self.assertEqual(total, GRANT * i // DAYS)
            if i % 365 == 0:
                self.assertEqual(total, i // 365 * 60_000 * COIN)
        self.assertEqual(total, GRANT)
        self.assertIsNone(vest(4*YEAR + DAY - T, T, 0, STAKE, None))
        with self.assertRaises(ValueError):
            withdraw(10, STAKE // 24, 1, STAKE // 24, False)

    def test_budget_partitions_and_protection(self):
        for year in range(1, 13):
            left = window(year, 0, 1)
            middle = window(year, 1, YEAR-1)
            right = window(year, YEAR-1, YEAR)
            self.assertEqual(list(map(sum, zip(left, middle, right))), annual(year))
        self.assertEqual(annual(11), annual(1 + MAX_AMOUNT // YEAR))
        for case in load("protection-vectors.json")["budgets"]:
            start = case["slot"] * 60
            self.assertEqual(window(case["year"], start, start+60), case["expected"])
        with self.assertRaises(ValueError):
            window(1, YEAR, YEAR+1)

    def test_treasury_cutoffs_and_mint_delay(self):
        self.assertFalse(approval(5, 6, 9))
        self.assertTrue(approval(5, 7, 9))
        self.assertTrue(approval(5, 8, 9))
        self.assertFalse(approval(5, 9, 9))
        for failure in [dict(frozen=True), dict(used=True), dict(milestone=False)]:
            self.assertFalse(approval(5, 7, 9, **failure))
        # Same parent, two possible child times. The old room expires after equality.
        prior = window(1, 0, YEAR-T)[2]
        closing = duty(7, YEAR-T, T)[2]
        self.assertEqual(duty(7, YEAR-T, T+1)[2], 0)
        self.assertTrue(treasury(prior+closing, prior, 0, prior, closing))
        next_elapsed = duty(8, YEAR, T)[2]
        self.assertFalse(treasury(next_elapsed, 0, 0, prior, 1, older=closing))
        self.assertFalse(treasury(next_elapsed, 0, 0, prior+closing, 1))
        self.assertTrue(treasury(next_elapsed, 0, 0, prior+closing-1, 1))

    def test_validator_credits_have_no_redistribution(self):
        amount = duty(1, 5, T)[0][0]
        per_signer = amount * (STAKE // 24) // STAKE
        self.assertEqual(17 * per_signer, 3_234_386)
        self.assertLessEqual(24 * per_signer, amount)
        self.assertEqual(duty(L-1, (L-1)*T, T)[1], per_signer)
        self.assertEqual(duty(L, L*T, T)[1], 0)
        self.assertEqual(duty(L+1, (L+1)*T, T)[1], per_signer)

    def test_fractional_source_order(self):
        self.assertEqual(assign_sources([("y1", 99)], 0), [[], [], [("y1", 99)]])
        inputs = [("y1", 99), ("y2", 1)]
        self.assertEqual(assign_sources(inputs, 0), [[], inputs, []])
        self.assertEqual(assign_sources(inputs + [("next", 125)], 1),
                         [inputs, [("next", 100)], [("next", 25)]])
        hundred = [(i, 1) for i in range(100)]
        self.assertEqual(assign_sources(hundred, 1), [hundred, [], []])

    def test_cumulative_upper_envelope(self):
        # Hypothetical complete use of all allowances, without burns.
        def full(years):
            budget = sum(sum(annual(y)) for y in range(1, years+1))
            services, funded = budget * 9 // 10, budget // 10
            remaining = PROTECTION + VALIDATORS - services
            return G + funded + max(0, -remaining), max(0, remaining)

        self.assertEqual(full(1), (24_072_000 * COIN, 20_952_000 * COIN))
        self.assertEqual(full(10), (24_450_000 * COIN, 17_550_000 * COIN))
        self.assertEqual(full(172), (26_394_000 * COIN, 54_000 * COIN))
        self.assertEqual(full(173), (26_460_000 * COIN, 0))
        self.assertEqual(full(754)[0], 96_180_000 * COIN)
        self.assertLess(full(754)[0], CAP)
        self.assertGreater(full(755)[0], CAP)

    def test_set_and_amount_limits(self):
        self.assertEqual((G // MIN_STAKE, CAP // MIN_STAKE), (2400, MEMBERS))
        self.assertEqual((CAP+1) // MIN_STAKE, MEMBERS+1)
        self.assertEqual(12 + 109*MEMBERS, 1_048_483)
        self.assertGreater(12 + 109*(MEMBERS+1), 1 << 20)
        self.assertEqual(218 + 108*MEMBERS, 1_039_070)
        self.assertEqual((52 + 52*MEMBERS, 68 + 52*MEMBERS), (500240, 500256))
        self.assertLess(MEMBERS, L)
        total = (1 + MAX_AMOUNT // YEAR) * sum(annual(1))
        self.assertGreater(total, 2**64 - 1)
        self.assertLess((G + total) * 100, 2**128)

    def test_payment_cannot_consume_prior_headroom(self):
        for principal in range(11):
            for held in range(1201):
                for paid in range(held // 100 + 1):
                    debit = min(principal, paid)
                    before = uncovered(held, principal)
                    after = uncovered(held - paid * 100, principal - debit)
                    self.assertEqual(before - after, paid - debit)
        self.assertFalse(treasury(10, 0, 0, TREASURY-1, 1, older=1))
        self.assertFalse(treasury(10, 0, 0, 0, 0))
        self.assertFalse(capacity(MAX_AMOUNT+1, [0, 0], [0, 0], 0, 0, [0, 0, 0])[-1])

    def test_payment_order_and_replay(self):
        case = self.data["credits"][-1]
        rows = sorted(case["rows"])
        first = credits(10, 5, rows[:3])
        self.assertEqual(first + credits(2, 5, rows[3:]), case["expected"])
        self.assertIsNone(credits(100, 100, rows + [rows[0]]))
        self.assertIsNone(credits(10, 4, rows))

    def test_v1_treasury_anchor(self):
        archive = load("v1-transition-vectors.json")
        case = next(c for c in archive["cases"] if c["name"] == "issuance_unlock_and_rotation")
        self.assertEqual(archive["contexts"][case["context"]]["issuance"], [[1, 2, 37]])
        self.assertEqual(case["block"]["height"], 2880)
        self.assertEqual(case["result"]["records"][0][:2], "06")
        self.assertEqual(case["result"]["root"],
                         "293b6377d9def722c26fddc467ecc82cb59f6f03a0666b9cc7032666bbf89c65")


if __name__ == "__main__":
    unittest.main()
