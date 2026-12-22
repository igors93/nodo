"""Independent decision checks for the roadmap 1.21 hybrid archival profile.

This standard-library reference follows docs/spec/hybrid-archival.md. It reads
the committed expectations and recomputes each decision from the frozen rules.
It never writes fixtures, verifies signatures, runs a node or authorizes
custody, pauses or payments.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


SPEC = Path(__file__).resolve().parents[1] / "docs" / "spec"
ATTEMPTS, LIFETIME, COOLDOWN = 3, 120, 120
RECORD, PAGE = 128, 64
BATCH, PAUSE_BYTES, UNIT_PER_APPROVAL = 128, 16384, 4096
MIN_WINDOW, MAX_WINDOW = 2, 128
WINDOW, BUILDS, HORIZON = 129600, 2, 4
LANES, MAX_INPUT = 8, 8 * 1024 * 1024
MEMBERS = 9619
UNITS = {"repair": 20, "audit": 5, "custody": 10}
FAILURE = {"REPAIR": "REVIEW", "EXECUTION": "REVIEW", "CUSTODY": "NEXT_GENERATION",
           "AUDIT": "NEXT_GENERATION", "SAMPLE": "GAP"}
REQUIRED_KINDS = {"RULES", "VERIFIER", "REPRODUCTION", "VECTORS"}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fixture key")
    return result


VECTORS = json.loads((SPEC / "hybrid-archival-vectors.json").read_text(encoding="utf-8"),
                     object_pairs_hook=unique)


# --- persistent needs and rounds ------------------------------------------------

def close_round(trigger, reservations, dispositions):
    """Admission closure, close slot and earliest review, or None while open."""
    if len(reservations) > ATTEMPTS or len(reservations) != len(dispositions):
        raise ValueError("invalid round")
    for slot in reservations:
        # A reservation precedes its assigned slot inside the round window.
        if not trigger <= slot < trigger + LIFETIME:
            raise ValueError("reservation outside the round")
    if any(d is None for d in dispositions):
        return None
    closure = reservations[2] if len(reservations) == ATTEMPTS else trigger + LIFETIME + 1
    close = max([closure] + dispositions)
    return closure, close, close + COOLDOWN


def admit_review(review, fact, admission):
    if admission < review or admission < fact or fact < review:
        return None
    return admission + 1, admission + LIFETIME


def need_key(need):
    if need["class"] == "transition":
        return ("transition", need["height"], need["generation"])
    return (need["class"], need["object"], need["position"], need["index"])


def race(events):
    decisive = sorted((h, p, kind) for h, p, kind in events if kind in ("accept", "restore"))
    winner = decisive[0][2]
    return winner, winner == "accept"


def forfeiture(result, hour):
    consumed = result == "ACCEPTED"
    return consumed, UNITS["repair"] if consumed and hour else 0, not consumed


def independent(case):
    groups = case["groups"]
    group = lambda operator: groups.get(operator, operator)  # noqa: E731
    checker = case["checker"]
    parties = [case["worker"], case["destination"], case["provider"]]
    return all(checker != party and group(checker) != group(party) for party in parties)


def check_outcome(results):
    if 1 in results:
        return "ACCEPTED", 1, False
    return "NO_CHECK", 1, True


def review_heights(per_slot, entries):
    pending = {key: [due, blocks] for key, due, blocks in entries}
    admitted, height = {}, 0
    while pending:
        slot = height // per_slot
        due = sorted((d, key) for key, (d, _) in pending.items() if d <= slot)
        if due:
            key = due[0][1]
            if pending[key][1] > 0:
                pending[key] = [slot + 1, pending[key][1] - 1]
            else:
                admitted[key] = height
                del pending[key]
        height += 1
        if height > 10_000_000:
            raise RuntimeError("review simulation did not finish")
    return admitted


# --- pause decisions ------------------------------------------------------------

class PauseRegistry:
    def __init__(self, validators, registry):
        self.validators = {v: (weight, operator) for v, weight, operator in validators}
        self.total = sum(weight for weight, _ in self.validators.values())
        self.registry = registry
        self.decisions = {}
        self.paused = set()
        self.heights = set()
        self.last_height = 0

    def status(self, label):
        d = self.decisions[label]
        if d["approved"] is not None:
            return ["EFFECTIVE", d["approved"], d["effective"]]
        if self.last_height >= d["effective"]:
            return ["LAPSED", None, d["effective"]]
        return ["PENDING", None, d["effective"]]

    def batch(self, height, label, binding, parent, effective, registry, approvers):
        self.last_height = max(self.last_height, height)
        if not MIN_WINDOW <= effective - parent <= MAX_WINDOW:
            return "MALFORMED"
        if not 1 <= len(approvers) <= BATCH or len(set(approvers)) != len(approvers):
            return "MALFORMED"
        if any(v not in self.validators for v in approvers):
            return "UNKNOWN_REFERENCE"
        decision = self.decisions.get(label)
        if parent >= height:
            return "STALE"
        if binding in self.paused or (decision and decision["approved"] is not None):
            return "STALE"
        if registry <= self.registry:
            return "STALE"
        if height >= effective:
            return "OUTSIDE_WINDOW"
        if decision and set(approvers) & decision["counted"]:
            return "CONFLICT"
        if decision is None and any(
                d["binding"] == binding and d["approved"] is None and height < d["effective"]
                for d in self.decisions.values()):
            return "CONFLICT"
        if height in self.heights:
            return "LIMIT"
        if registry > self.registry + 1:
            return "INCONSISTENT"
        if decision is None:
            decision = self.decisions[label] = {"binding": binding, "effective": effective,
                                                "counted": set(), "approved": None}
        decision["counted"].update(approvers)
        self.heights.add(height)
        weight = sum(self.validators[v][0] for v in decision["counted"])
        operators = {self.validators[v][1] for v in decision["counted"]}
        if weight * 3 > self.total * 2 and len(operators) >= 2:
            decision["approved"] = height
            self.registry += 1
            self.paused.add(binding)
        return "ACCEPTED"


def stage_treatment(stage, fallback):
    if stage == "waiting":
        return "NO_ADMISSION"
    if stage == "reserved":
        return "REPLACE_OR_SHORTFALL"
    if stage in ("provisional", "disputed"):
        return "FALLBACK" if fallback else "SUSPENDED"
    return {"closed": "STANDS", "credit": "SETTLE_ONCE", "custody": "CONTINUE"}[stage]


def jump_outcome(case):
    if case["closed_before"]:
        return "STANDS"
    if not case["fallback"]:
        return "SUSPENDED"
    return "ACCEPTED" if case["fallback_confirmed"] else "NO_CHECK"


def resumed_path(activation, reserved):
    if activation is not None and reserved >= activation:
        return "REPLACEMENT"
    return "SUSPENDED"


# --- packages, recovery and activation ------------------------------------------

def inventory_complete(case):
    required = set(REQUIRED_KINDS)
    if case["migration"]:
        required.add("MIGRATION")
    return required <= set(case["kinds"])


def dependencies_closed(packages, roots):
    seen, stack = set(), list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        if name not in packages:
            return False
        seen.add(name)
        stack.extend(packages[name])
    return True


def window(start, slot):
    return None if slot < start else (slot - start) // WINDOW


def counted_positions(target, copies):
    groups = {group for _, group, complete, state in copies if complete and state == "online"}
    return len(groups), len(groups) >= max(3, target)


def drill_qualifies(boundary, checks):
    common = (checks["manifest"] and checks["rule_hash"] and checks["builds"] >= BUILDS
              and checks["vectors"] and checks["boundary_replay"] and checks["range_replay"])
    specific = {"genesis": ("from_height_zero",), "upgrade": ("old_parent_qc", "migration_once"),
                "canceled": ("old_rules_continue",)}[boundary]
    return common and all(checks.get(name, False) for name in specific)


def activation_allowed(case):
    if not case["measured"] or case["positions"] < max(3, case["target"]):
        return False
    if len(case["costs"]) != HORIZON or len(case["funding"]) != HORIZON:
        raise ValueError("custody evidence must cover the horizon")
    funded = spent = 0
    for cost, funding in zip(case["costs"], case["funding"]):
        funded, spent = funded + funding, spent + cost
        if funded < spent:
            return False
    return True


class HybridArchivalVectors(unittest.TestCase):
    def test_rounds_and_reviews(self):
        for case in VECTORS["rounds"]:
            result = close_round(case["trigger"], case["reservations"], case["dispositions"])
            expected = case["expected"]
            self.assertEqual(None if expected == "PENDING" else tuple(expected), result,
                             case["name"])
        for case in VECTORS["reviews"]:
            window_ = admit_review(case["review"], case["fact"], case["admission"])
            self.assertEqual(None if case["expected"] is None else tuple(case["expected"]),
                             window_, case["name"])

    def test_repeated_rounds(self):
        for case in VECTORS["repeated"]:
            reviews, attempts, review, failed = [], 0, None, False
            for index, round_ in enumerate(case["rounds"]):
                if index == 0:
                    trigger = round_["trigger"]
                else:
                    admitted = admit_review(review, review, round_["admission"])
                    if admitted is None:
                        failed = True
                        break
                    trigger = round_["admission"]
                closed = close_round(trigger, round_["reservations"], round_["dispositions"])
                attempts += len(round_["reservations"])
                review = closed[2]
                reviews.append(review)
            result = None if failed else {"reviews": reviews, "attempts": attempts}
            self.assertEqual(case["expected"], result, case["name"])

    def test_consumption_and_races(self):
        for case in VECTORS["after_failure"]:
            self.assertEqual(case["expected"], FAILURE[case["service"]])
        for case in VECTORS["races"]:
            self.assertEqual(tuple(case["expected"]), race(case["events"]), case["name"])
        for case in VECTORS["needs"]:
            self.assertEqual(case["expected"],
                             need_key(case["first"]) == need_key(case["second"]), case["name"])
        for case in VECTORS["forfeiture"]:
            self.assertEqual(tuple(case["expected"]), forfeiture(case["result"], case["hour"]),
                             case["name"])

    def test_helpers_and_checkers(self):
        for case in VECTORS["units"]:
            self.assertEqual(case["expected"], sum(UNITS.get(i, 0) for i in case["items"]),
                             case["name"])
        for case in VECTORS["independence"]:
            self.assertEqual(case["expected"], independent(case), case["name"])
        for case in VECTORS["checks"]:
            # A destination receipt never substitutes for the checker.
            self.assertEqual(tuple(case["expected"]), check_outcome(case["results"]),
                             case["name"])

    def test_review_latency(self):
        for case in VECTORS["latency"]:
            self.assertEqual(case["expected"], review_heights(case["per_slot"], case["entries"]),
                             case["name"])
        bounds = VECTORS["bounds"]
        entries = [(f"n{i:05d}", 0, 0) for i in range(bounds["due"])]
        heights = review_heights(12, entries)
        self.assertEqual(bounds["last_height"], max(heights.values()))
        self.assertEqual(sorted(heights.values()), list(range(bounds["due"])))

    def test_capacity_storage_and_overhead(self):
        bounds = VECTORS["bounds"]
        self.assertEqual(bounds["storage"], RECORD * bounds["obligations"])
        self.assertEqual(bounds["checker_bytes_per_slot"], LANES * MAX_INPUT)
        header = 8 + (4 + 64) + 32 + 32 + 1 + (4 + 72) + 32 + 1 + 8 + 32 + 8 + 8
        record = header + 4 + BATCH * (4 + 32 + 64)
        self.assertEqual(bounds["pause_record_max"], record)
        self.assertLessEqual(record, PAUSE_BYTES)
        needed = 2 * MEMBERS // 3 + 1
        self.assertEqual(bounds["approvals_needed"], needed)
        # The heaviest `needed` members of any weight distribution exceed two thirds.
        self.assertGreater(needed * 3, 2 * MEMBERS)
        self.assertLessEqual((needed - 1) * 3, 2 * MEMBERS)
        self.assertEqual(bounds["batches_needed"], -(-needed // BATCH))
        self.assertEqual(bounds["collection_heights"], MAX_WINDOW - 1)
        self.assertLessEqual(bounds["batches_needed"], bounds["collection_heights"])
        body = 262144 + 64034 + 593920 + PAUSE_BYTES
        self.assertEqual(bounds["body"], body)
        self.assertEqual(bounds["receipts"], body + 28080 + 65536)
        self.assertEqual(bounds["units"], 11014462 + BATCH * UNIT_PER_APPROVAL)
        self.assertLessEqual(body, 1048576)
        self.assertLessEqual(bounds["receipts"], 2096313)
        self.assertLessEqual(bounds["units"], 16777216)

    def test_pause_decisions(self):
        for case in VECTORS["pauses"]:
            registry = PauseRegistry(VECTORS["validators"][case["set"]], case["registry"])
            codes = [registry.batch(*batch) for batch in case["batches"]]
            self.assertEqual(case["expected"]["codes"], codes, case["name"])
            decisions = {label: registry.status(label) for label in registry.decisions}
            self.assertEqual(case["expected"]["decisions"], decisions, case["name"])
        for case in VECTORS["stages"]:
            self.assertEqual(case["expected"], stage_treatment(case["stage"], case["fallback"]))
        for case in VECTORS["jumps"]:
            self.assertEqual(case["expected"], jump_outcome(case), case["name"])
        for case in VECTORS["resumption"]:
            self.assertEqual(case["expected"], resumed_path(case["activation"], case["reserved"]),
                             case["name"])

    def test_packages_and_recovery(self):
        for case in VECTORS["inventories"]:
            self.assertEqual(case["expected"], inventory_complete(case), case["name"])
        for case in VECTORS["dependencies"]:
            self.assertEqual(case["expected"],
                             dependencies_closed(case["packages"], case["roots"]), case["name"])
        for case in VECTORS["windows"]:
            self.assertEqual(case["expected"], window(case["start"], case["slot"]))
        for case in VECTORS["positions"]:
            self.assertEqual(tuple(case["expected"]),
                             counted_positions(case["target"], case["copies"]), case["name"])
        for case in VECTORS["drills"]:
            self.assertEqual(case["expected"], drill_qualifies(case["boundary"], case["checks"]),
                             case["name"])
        for case in VECTORS["cancellations"]:
            self.assertEqual(case["expected"], case["finalized"] <= case["activation"] - 2)

    def test_activation(self):
        for case in VECTORS["activation"]:
            self.assertEqual(case["expected"], activation_allowed(case), case["name"])

    def test_published_parameters(self):
        text = (SPEC / "hybrid-archival.md").read_text(encoding="utf-8")
        rows = dict(re.findall(r"^\| `([a-z_]+)` \| ([0-9–]+) \|", text, re.M))
        self.assertEqual(rows, {
            "attempts": "3", "lifetime": "120", "cooldown": "120", "reviews": "1",
            "record": str(RECORD), "page": str(PAGE), "batch": str(BATCH),
            "pause_bytes": str(PAUSE_BYTES), "pause_units": str(BATCH * UNIT_PER_APPROVAL),
            "pause_window": f"{MIN_WINDOW}–{MAX_WINDOW}", "window": str(WINDOW),
            "builds": str(BUILDS), "horizon": str(HORIZON)})
        bounds = VECTORS["bounds"]
        for value in (bounds["body"], bounds["receipts"], bounds["units"]):
            self.assertIn(f"{value:,}", text)
        # The 1.18 joint capacity table keeps its six published rows.
        base = (SPEC / "cooperative-protection.md").read_text(encoding="utf-8")
        published = re.findall(r"^\| [^|]+ \| (\d+) \| (\d+) \| (\d+) \|$", base, re.M)
        self.assertEqual(len(published), 6)

    def test_inventory(self):
        counts = {name: len(VECTORS[name]) for name in VECTORS
                  if isinstance(VECTORS[name], list)}
        self.assertEqual(sum(counts.values()), 132, counts)


if __name__ == "__main__":
    unittest.main()
