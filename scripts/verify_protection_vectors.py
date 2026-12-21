"""Independent arithmetic and eligibility checks for roadmap 1.18.

This standard-library reference reads fixed answers. It never writes fixtures,
validates cryptographic evidence, runs a node or authorizes payments.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from fractions import Fraction
import json
from pathlib import Path
import re
import unittest


SPEC = Path(__file__).resolve().parents[1] / "docs" / "spec"
PROFILE = {
    "T": 5, "L": 17280, "q": 60, "H": 3600, "open_until": 20,
    "seal_from": 40, "delivery": 60, "G": 120, "M": 100, "D": 100,
    "CUSTODY": 10, "REPAIR": 20, "AUDIT": 5, "EXECUTION": 15, "SAMPLE": 2,
    "age": 60, "lifetime": 120, "period": 1440, "attempts": 3,
    "demand": 1024, "lanes": 8, "per_worker": 2,
    "cycles": 32, "batch": 64,
}
Q, H, D = PROFILE["q"], PROFILE["H"], PROFILE["D"]
YEAR = 365 * 24 * H
I64_MAX = (1 << 63) - 1
SERVICES = ("CUSTODY", "REPAIR", "AUDIT", "EXECUTION", "SAMPLE")


def no_duplicates(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate JSON key")
    return data


def first_slot(origin: int, admitted: int) -> int:
    if not 0 < origin <= admitted <= I64_MAX:
        raise ValueError("invalid finalized admission time")
    number = (admitted - origin + Q - 1) // Q
    # Even the last slice's latest overlapping cycle must have a cutoff.
    if origin + number * Q + 2 * H - Q + PROFILE["G"] > I64_MAX:
        raise OverflowError("unrepresentable settlement deadline")
    return number


def evidence(events, refutes):
    """Classify one atom. Times are relative to its assigned slice start."""
    opening, seal, reveal, dispute, observed = events
    if observed < Q + PROFILE["G"]:
        return "PENDING"
    if opening is None or not 0 <= opening < PROFILE["open_until"]:
        return "NO_OPEN"
    if seal is None or not PROFILE["seal_from"] <= seal < Q:
        return "NO_SEAL"
    if reveal is None or not seal < reveal <= Q + PROFILE["delivery"]:
        return "NO_DELIVERY"
    if refutes and dispute is not None and reveal < dispute <= Q + PROFILE["G"]:
        return "REFUTED"
    return "ACCEPT"


def coverage(jobs, stopped):
    """Weight and first irreversible gap time for one slot, in relative seconds.

    jobs contains (weight, events, refutes) for distinct, assigned results.
    All observations are at closure. Missing openings model a network gap.
    """
    if not 1 <= len(jobs) <= PROFILE["per_worker"]:
        raise ValueError("invalid number of assignments")
    weight, failures = 0, []
    for value, events, refutes in jobs:
        status = evidence(events, refutes)
        if value <= 0 or status == "PENDING":
            raise ValueError("expected a qualified service at closure")
        if status == "ACCEPT":
            weight += value
        else:
            failures.append({
                "NO_OPEN": PROFILE["open_until"],
                "NO_SEAL": Q,
                "NO_DELIVERY": Q + PROFILE["delivery"],
                "REFUTED": events[3],
            }[status])
    if stopped < Q:
        return 0, min(stopped, max(failures)) if not weight else stopped
    return (weight, None) if weight else (0, max(failures))


def budget(year, slot):
    """Check a slice using annual category fractions, without rounded day rates."""
    if year < 1 or not 0 <= slot < YEAR // Q:
        raise ValueError("window")
    annual = 24_000_000 * 100_000_000 * max(50, 325 - 25 * year) // 10_000
    per_slot = Fraction(annual * Q, YEAR)
    result = []
    for share in (50, 40, 10):
        rate = per_slot * share / 100
        result.append(int((slot + 1) * rate) - int(slot * rate))
    return result


def shares(cap, target, rows):
    """rows maps beneficiary to (accepted weight, full-cycle eligibility)."""
    if not 0 <= cap < 2**64 or target <= 0:
        raise ValueError("invalid budget or target")
    if any(weight <= 0 for weight, _ in rows.values()):
        raise ValueError("only positive work belongs in the pool")
    total = sum(weight for weight, _ in rows.values())
    eligible = sum(weight for weight, ok in rows.values() if ok)
    pool = min(cap, cap * total // target)
    credits = {}
    for who, (weight, ok) in rows.items():
        if ok:
            basic = pool * D * weight // total
            final = pool * D * weight // eligible
            credits[who] = (basic, final - basic)
    return pool, credits


def cycles(entries, cap=100):
    """Rebuild the covered slots first. Determine overlaps independently."""
    attendance = defaultdict(dict)
    results = {}
    for row in entries:
        who = row["id"]
        if who in results or not 0 <= row["admit"] <= row["stop"]:
            raise ValueError("duplicate beneficiary or reversed times")
        # The ledger fixtures translate the origin to zero for presentation.
        first = first_slot(1, 1 + row["admit"])
        full = set(range(first, row["stop"] // Q))
        gaps = set(row["gaps"])
        if not gaps <= full:
            raise ValueError("gap outside cycle")
        covered = full - gaps
        hours = defaultdict(list)
        for slot in sorted(covered):
            hours[(slot - first) // (H // Q)].append(slot)
        qualified = 0
        for slots in hours.values():
            complete = len(slots) == H // Q
            qualified += int(complete)
            for slot in slots:
                attendance[slot][who] = (row["weight"], complete)
        results[who] = [qualified, 0, 0, 0, 0]

    authorized = released = unused = 0
    for slot, rows in sorted(attendance.items()):
        amount = cap(slot) if callable(cap) else cap
        pool, credits = shares(amount, PROFILE["M"], rows)
        charged = sum(base + extra for base, extra in credits.values())
        if not 0 <= charged <= pool * D <= amount * D:
            raise ArithmeticError("unbacked credit")
        authorized += amount
        released += pool
        unused += amount * D - charged
        for who, (base, extra) in credits.items():
            _, _, _, whole, carry = results[who]
            results[who][1] += base
            results[who][2] += extra
            paid, carry = divmod(carry + base + extra, D)
            results[who][3:] = [whole + paid, carry]
    return results, [authorized, released, unused]


def audit_terms(reserved, assigned, trigger):
    # A governed change at the first height of epoch 5. Nominal clock fixture.
    activation = 5 * PROFILE["L"] + 1
    if not 0 < reserved <= assigned:
        raise ValueError("reservation order")
    age = assigned * PROFILE["T"] // Q - trigger
    if age < 0:
        raise ValueError("future demand")
    base, target = (PROFILE["AUDIT"], PROFILE["M"]) if reserved < activation else (7, 80)
    weight = base * (2 if age >= PROFILE["age"] else 1)
    pool, _ = shares(100, target, {"A": (weight, True)})
    return [weight, target, pool]


@dataclass(frozen=True)
class Job:
    """A preverified, open demand candidate for one network in scheduler tests."""
    service: str
    source: int
    trigger: int
    generation: int = 0
    position: int = 0
    attempts: int = 0

    @property
    def key(self):
        if self.service in ("AUDIT", "EXECUTION"):
            return "transition", self.source, self.generation
        if self.service == "SAMPLE":
            return "publication", self.source
        # For REPAIR, generation is the height of the original deficit.
        return self.service, self.source, self.position, self.generation


def reserve(jobs, start, allowed, *, consumed=(), full=(), cursor=0, count=60):
    """Plan an hour or a replacement. Publish the returned plan only on success."""
    if count not in (1, H // Q):
        raise ValueError("partial cycle")
    if len(jobs) > PROFILE["demand"]:
        raise ValueError("live demand limit")
    pending = {job.key: job for job in jobs}
    if len(pending) != len(jobs):
        raise ValueError("repeated underlying demand")
    for key in consumed:
        pending.pop(key, None)
    selected = []
    for slot in range(start, start + count):
        if slot in full:
            return None
        candidates = [
            ((SERVICES.index(j.service) - cursor) % len(SERVICES), j.trigger, j.key)
            for j in pending.values()
            if j.service in allowed and j.trigger < slot <= j.trigger + PROFILE["lifetime"]
            and j.attempts < PROFILE["attempts"]
        ]
        if not candidates:
            return None
        job = pending.pop(min(candidates)[2])
        selected.append(job.key)
        cursor = (SERVICES.index(job.service) + 1) % len(SERVICES)
    return selected, cursor


def renewal(request, boundary, now, available):
    if not boundary - Q <= request < boundary or now < request:
        raise ValueError("renewal outside the last slice")
    if now > boundary:
        return "END"
    if available:
        return "RESERVED"
    return "WAIT" if now < boundary else "END"


def pay(credit, carry, reserve_raw, mint_room):
    """Return whole payment, new carry, reserve debit and actual issuance."""
    if min(credit, carry, reserve_raw, mint_room) < 0 or carry >= D:
        raise ValueError("invalid backing")
    whole, remaining = divmod(credit + carry, D)
    principal = min(whole, reserve_raw)
    minted = whole - principal
    if minted > mint_room:
        raise ValueError("exceeds authorization")
    return whole, remaining, principal, minted


class ProtectionVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = (SPEC / "protection-vectors.json").read_text(encoding="utf-8")
        cls.vectors = json.loads(data, object_pairs_hook=no_duplicates)

    def test_profile_and_inventory(self):
        text = (SPEC / "cooperative-protection.md").read_text(encoding="utf-8")
        pairs = re.findall(r"^\| `(\w+)` \| (\d+) \|", text, re.M)
        self.assertEqual(no_duplicates([(k, int(v)) for k, v in pairs]), PROFILE)
        counts = {"cycles": 21, "budgets": 12, "timing": 17, "policies": 5}
        self.assertEqual({k: len(v) for k, v in self.vectors.items()}, counts)
        for key, rows in self.vectors.items():
            ids = [(r["year"], r["slot"]) if key == "budgets" else r["name"] for r in rows]
            self.assertEqual(len(ids), len(set(ids)), key)

    def test_individual_hours(self):
        for row in self.vectors["cycles"]:
            with self.subTest(case=row["name"]):
                actual, pools = cycles(row["entries"])
                self.assertEqual(actual, row["expected"])
                self.assertEqual(pools, row["pools"])
                self.assertEqual(pools[0] * D, pools[2] + sum(
                    r[3] * D + r[4] for r in actual.values()))

    def test_cutoffs(self):
        for row in self.vectors["timing"]:
            with self.subTest(case=row["name"]):
                self.assertEqual(evidence(row["events"], row["refutes"]), row["expected"])

    def test_coverage_at_departure_and_failure(self):
        valid = (5, (0, 40, 120, None, 180), False)
        missing = (5, (0, 40, None, None, 180), False)
        refuted = (15, (0, 40, 120, 180, 180), True)
        skipped = (5, (None, None, None, None, 180), False)
        self.assertEqual(coverage([valid], 59), (0, 59))
        self.assertEqual(coverage([valid], 60), (5, None))
        self.assertEqual(coverage([valid, refuted], 60), (5, None))
        self.assertEqual(coverage([missing, refuted], 60), (0, 180))
        self.assertEqual(coverage([missing], 60), (0, 120))
        with self.assertRaises(ValueError):
            coverage([valid, missing, refuted], 60)
        # An early gap stops the cycle. It leaves only the earlier slots in W.
        _, gap = coverage([skipped], 60)
        stop = 20 * Q + gap
        self.assertEqual(stop, 1220)
        solo = dict(id="A", admit=0, stop=stop, weight=40, gaps=[])
        self.assertEqual(cycles([solo]), ({"A": [0, 0, 0, 0, 0]}, [2000, 800, 200000]))
        # If the slot opened but only A lost demand, B can keep working.
        workers = [dict(id="A", admit=0, stop=20 * Q, weight=40, gaps=[]),
                   dict(id="B", admit=0, stop=H, weight=60, gaps=[])]
        result, pools = cycles(workers)
        self.assertEqual(result["A"], [0, 0, 0, 0, 0])
        self.assertEqual(result["B"], [1, 360000, 80000, 4400, 0])
        self.assertEqual(pools, [6000, 4400, 160000])

    def test_historical_terms(self):
        for row in self.vectors["policies"]:
            with self.subTest(case=row["name"]):
                actual = audit_terms(row["reserved"], row["assigned"], row["trigger"])
                self.assertEqual(actual, row["expected"])

    def test_budget_boundaries(self):
        for row in self.vectors["budgets"]:
            with self.subTest(year=row["year"], slot=row["slot"]):
                self.assertEqual(budget(row["year"], row["slot"]), row["expected"])
        for year, slot in [(0, 0), (1, -1), (1, 525600)]:
            with self.assertRaises(ValueError):
                budget(year, slot)

    def test_clock_and_overflow(self):
        self.assertEqual(first_slot(1_700_000_003, 1_700_000_003), 0)
        self.assertEqual(first_slot(1_700_000_003, 1_700_000_004), 1)
        with self.assertRaises(ValueError):
            first_slot(100, 99)
        with self.assertRaises(OverflowError):
            first_slot(1, I64_MAX - H)

    def test_cpu_hour_with_actual_budget(self):
        # One accepted, ordinary AUDIT per minute in slots 60..119.
        jobs = [Job("AUDIT", h, h * 5 // Q) for h in range(658, 718)]
        plan, _ = reserve(jobs, 60, {"AUDIT"})
        self.assertEqual(plan, [("transition", h, 0) for h in range(658, 718)])
        self.assertIsNone(reserve(jobs[:-1], 60, {"AUDIT"}))
        self.assertIsNone(reserve(jobs, 60, {"AUDIT"}, full={119}))
        self.assertIsNone(reserve(jobs, 60, set()))
        self.assertIsNone(reserve(jobs, 120, {"AUDIT"}, consumed=plan))
        worker = dict(id="CPU", admit=3600, stop=7200, weight=5, gaps=[])
        result, pools = cycles([worker], lambda slot: budget(1, slot)[0])
        self.assertEqual(result["CPU"], [1, 20_547_942_000, 0, 205_479_420, 0])
        self.assertEqual(pools[1], 205_479_420)

    def test_renewal_and_replacement(self):
        self.assertEqual(renewal(3540, 3600, 3599, False), "WAIT")
        self.assertEqual(renewal(3540, 3600, 3600, True), "RESERVED")
        self.assertEqual(renewal(3540, 3600, 3600, False), "END")
        self.assertEqual(renewal(3599, 3600, 3601, True), "END")
        lost = Job("AUDIT", 480, 40)
        spare = Job("AUDIT", 481, 40)
        jobs = [lost, spare, Job("CUSTODY", 3, 40)]
        repl, _ = reserve(jobs, 41, {"AUDIT"}, consumed=[lost.key], count=1)
        self.assertEqual(repl, [spare.key])
        self.assertIsNone(reserve(jobs, 41, {"AUDIT"}, consumed=[lost.key, spare.key], count=1))

    def test_task_identity_and_lifetime(self):
        claim = Job("EXECUTION", 480, 40)
        relabel = Job("AUDIT", 480, 40)
        with self.assertRaises(ValueError):
            reserve([claim, relabel], 41, SERVICES, count=1)
        self.assertIsNone(reserve([relabel], 41, SERVICES, consumed=[claim.key], count=1))
        for slot, eligible in [(40, False), (41, True), (160, True), (161, False)]:
            self.assertEqual(bool(reserve([claim], slot, SERVICES, count=1)), eligible)
        origin, observed = 40, 1490
        generation = (observed - origin) // PROFILE["period"]
        later = Job("AUDIT", 480, origin + generation * PROFILE["period"], generation)
        self.assertEqual((generation, later.trigger), (1, 1480))
        self.assertTrue(reserve([later], 1600, SERVICES, consumed=[claim.key], count=1))
        for attempts in [2, 3]:
            repair = Job("REPAIR", 2, 40, generation=800, attempts=attempts)
            self.assertEqual(bool(reserve([repair], 41, SERVICES, count=1)), attempts == 2)
        self.assertNotEqual(Job("REPAIR", 2, 40, 800).key, Job("REPAIR", 2, 40, 820).key)

    def test_demand_capacity_and_rotation(self):
        jobs = [Job("AUDIT", i, 1) for i in range(1, 1025)]
        self.assertEqual(reserve(jobs, 2, SERVICES, count=1), ([jobs[0].key], 3))
        with self.assertRaises(ValueError):
            reserve(jobs + [Job("AUDIT", 1025, 1)], 2, SERVICES, count=1)
        # Start after AUDIT. Wrap past SAMPLE to the oldest CUSTODY job.
        mixed = [Job("CUSTODY", 3, 2), Job("CUSTODY", 4, 1), Job("SAMPLE", 5, 1)]
        first, cursor = reserve(mixed, 3, SERVICES, cursor=3, count=1)
        second, _ = reserve(mixed, 3, SERVICES, consumed=first, cursor=cursor, count=1)
        self.assertEqual(first + second, [mixed[2].key, mixed[1].key])

    def test_reserve_and_fractional_carry(self):
        self.assertEqual(pay(1000, 0, 7, 3), (10, 0, 7, 3))
        with self.assertRaises(ValueError):
            pay(1000, 0, 7, 2)
        self.assertEqual(pay(99, 0, 7, 0), (0, 99, 0, 0))
        self.assertEqual(pay(1, 99, 7, 0), (1, 0, 1, 0))
        self.assertEqual(pay(300, 0, 0, 3), (3, 0, 0, 3))

    def test_conservation_and_empty_denominators(self):
        self.assertEqual(shares(100, 100, {}), (0, {}))
        self.assertEqual(shares(100, 100, {"A": (1, False)}), (1, {}))
        with self.assertRaises(ValueError):
            shares(100, 0, {})
        # Exhaust every possible pair (W,S) for the eight-lane profile.
        max_total = PROFILE["lanes"] * 2 * PROFILE["REPAIR"]
        for total in range(1, max_total + 1):
            for eligible in range(1, total + 1):
                rows = {"A": (eligible, True)}
                if eligible < total:
                    rows["B"] = (total - eligible, False)
                pool, credits = shares(68_493_151, 100, rows)
                base, extra = credits["A"]
                self.assertGreaterEqual(extra, 0)
                self.assertEqual(base + extra, pool * D)

    def test_settlement_and_joint_capacity(self):
        capacity = PROFILE["cycles"] * (H // Q) * 2
        self.assertEqual(divmod(capacity, PROFILE["batch"]), (60, 0))
        # Even constant new arrivals at the back cannot delay the first cohort.
        queue = list(range(capacity))
        settled = []
        for i in range(60):
            settled.extend(queue[:64])
            del queue[:64]
            queue.extend(range(capacity + i * 64, capacity + (i + 1) * 64))
        self.assertEqual(settled, list(range(capacity)))
        text = (SPEC / "cooperative-protection.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| [^|]+ \| (\d+) \| (\d+) \| (\d+) \|$", text, re.M)
        limits = [(int(n), int(size), int(total)) for n, size, total in rows]
        self.assertEqual([(n, size) for n, size, _ in limits], [
            (16, 512), (8, 512), (16, 32768), (24, 1024),
            (PROFILE["batch"], 256), (1, 16384)
        ])
        for n, size, total in limits:
            self.assertEqual(n * size, total)
        extra = sum(total for _, _, total in limits)
        body = 262144 + 64034 + extra
        units = 4194304 + 1577278 + 40 * 65536 + 64 * 8192 + 2097152
        self.assertEqual((extra, body, body + 28080 + 65536, units),
                         (593920, 920098, 1013714, 11014462))
        self.assertLessEqual(body, 1048576)
        self.assertLessEqual(body + 28080 + 65536, 2096313)
        self.assertLessEqual(units, 16777216)


if __name__ == "__main__":
    unittest.main()
