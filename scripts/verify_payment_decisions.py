"""Roadmap 1.20 decision checks over synthetic, preverified facts.

No network, cryptographic verifier, production client or fixture generator.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import unittest

SPEC = Path(__file__).resolve().parents[1] / "docs" / "spec"
MAX_RAW = 2**63 - 1
MAX_HEIGHT = 2**64 - 1
LIMITS = {
    "request_bytes": 2048, "random_id_bytes": 16, "eligible_heights": 120,
    "requests_per_order": 8, "fresh_seconds": 30, "input_lots": 128,
    "attempts_per_debit": 8,
}
TTL = {
    "till_cache": 900, "peer_quota": 60, "request_logs": 86400,
    "support_copy": 86400, "metric_rollup": 604800, "customer_detail": 2592000,
    "wallet_label": 31536000, "optional_backup": 604800,
}


def unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate key")
    return values


def raw(text):
    if len(text) > 20 or not re.fullmatch(r"(0|[1-9][0-9]*)(\.[0-9]{1,8})?", text):
        raise ValueError("invalid decimal")
    whole, _, fraction = text.partition(".")
    result = int(whole + fraction.ljust(8, "0"))
    if not 1 <= result <= MAX_RAW:
        raise ValueError("amount outside range")
    return result


def window(opening, last):
    return 0 <= opening < last <= MAX_HEIGHT and last-opening <= LIMITS["eligible_heights"]


def signing(base, tip=105, expiry=110, online=True, age=0, skew=0, available=250010000,
            fee=10000, inputs=1, attempts=0):
    opening, last, amount = (base[k] for k in ("opening", "last", "amount"))
    if not window(opening, last) or not 1 <= amount <= MAX_RAW:
        return "REFUSE"
    if (not online or not 0 <= age <= LIMITS["fresh_seconds"]
            or abs(skew) > LIMITS["fresh_seconds"] or tip < opening):
        return "DEFER"
    if tip >= last:
        return "EXPIRED"
    if not (tip < expiry <= last and 0 <= fee <= MAX_RAW - amount
            and amount + fee <= available <= MAX_RAW and 1 <= inputs <= LIMITS["input_lots"]
            and 0 <= attempts < LIMITS["attempts_per_debit"]):
        return "REFUSE"
    return "CONFIRM"


def classify(base, *, conflict=False, invalid=(), missing=(), source="replay",
             order="open", included=None, observed=None, credited=None,
             allegation=False, matched=False):
    # An allegation alone cannot change independently established facts.
    at = base["included"] if included is None else included
    tip = base["observed"] if observed is None else observed
    amount = base["amount"] if credited is None else credited
    if conflict:
        return "CONFLICT"
    if invalid:
        return "REJECTED"
    if missing or tip < at:
        return "UNRESOLVED"
    if source in ("broadcast", "mempool", "replacement", "screenshot"):
        return "PENDING"
    if source not in ("replay", "light"):
        raise ValueError("unknown verification method")
    if matched or order == "same-credit":
        return "RECORDED"
    if order != "open" or amount != base["amount"] or not base["opening"] < at <= base["last"]:
        return "REVIEW"
    return "PAID"


def delivery(events):
    # One previously committed instruction, including across restarts.
    transitions = {
        ("ready", "claim"): ("uncertain", "DISPATCH"),
        ("uncertain", "claim"): ("uncertain", "RECONCILE"),
        ("uncertain", "confirmed"): ("done", "DELIVERED"),
        ("uncertain", "absent"): ("ready", "RETRYABLE"),
        ("done", "claim"): ("done", "RECORDED"),
        ("done", "confirmed"): ("done", "RECORDED"),
        ("uncertain", "reserve"): ("uncertain", "RECONCILE"),
        ("ready", "reserve"): ("held", "HELD"),
        ("held", "claim"): ("held", "DEFER"),
        ("held", "full"): ("retired", "RETIRED"),
        ("retired", "claim"): ("retired", "DENY"),
        ("held", "partial"): ("review", "REVIEW"),
        ("review", "claim"): ("review", "DEFER"),
        ("review", "release"): ("ready", "RELEASED"),
    }
    unchanged = {"offline": "DEFER", "unauthenticated": "DENY", "restart": "RESTORED"}
    state, actions = "ready", []
    for event in events:
        if event in unchanged:
            action = unchanged[event]
        else:
            state, action = transitions[state, event]
        actions.append(action)
    return actions


def refund(base, requested, *, paid=0, pending=0, destination_verified=True, session=True,
           repeat=False, other_receipts=0, other_refunds=0):
    if not session or not destination_verified:
        return "REFUSE"
    if repeat:
        return "RECORDED"
    remaining_credit = base["amount"] - paid - pending
    remaining_order = remaining_credit + other_receipts - other_refunds
    if (min(paid, pending, other_receipts, other_refunds) < 0
            or not 0 < requested <= min(remaining_credit, remaining_order)):
        return "REFUSE"
    return "RESERVE"


def query(*, endpoint="chosen", account="selected", purpose="balance",
          fields=("account", "anchor"), now=0, revoked=False, disclosed=True,
          transport_verified=True, network="selected", genesis="pinned"):
    return (disclosed and not revoked and transport_verified and 0 <= now < 600
            and (network, genesis, endpoint, account, purpose)
            == ("selected", "pinned", "chosen", "selected", "balance")
            and tuple(fields) == ("account", "anchor"))


def readable(store, age, *, source_remaining=None, reconciled=True,
             withdrawn=False, deleted=False):
    deadline = TTL.get(store, 0)
    if source_remaining is not None:
        deadline = min(deadline, source_remaining)
    return reconciled and not (withdrawn or deleted) and 0 <= age < deadline


class PaymentDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((SPEC / "payment-decisions.json").read_text(encoding="utf-8"),
                              object_pairs_hook=unique)
        cls.base = cls.data["base"]

    def test_profile_and_inventory(self):
        self.assertEqual(self.base, dict(opening=100, last=110, included=105,
                                         observed=110, amount=250000000))
        for name, expected in [("everyday-payments", LIMITS), ("payment-privacy", TTL)]:
            text = (SPEC / (name + ".md")).read_text(encoding="utf-8")
            rows = re.findall(r"^\| `(\w+)` \| (\d+) \|", text, re.M)
            self.assertEqual(unique([(k, int(v)) for k, v in rows]), expected)
        counts = dict(cases=62, delivery=10, signing=8, refunds=8, queries=8, retention=8)
        self.assertEqual(set(self.data), set(counts) | {"base"})
        names = set()
        for key, count in counts.items():
            self.assertEqual(len(self.data[key]), count)
            for row in self.data[key]:
                self.assertNotIn(row["name"], names)
                names.add(row["name"])

    def test_decisions(self):
        for case in self.data["cases"]:
            with self.subTest(name=case["name"]):
                result = classify(self.base, **case["facts"])
                self.assertEqual([result, int(result == "PAID")], case["expected"])
        for key, check in [("signing", signing), ("refunds", refund), ("queries", query)]:
            for row in self.data[key]:
                with self.subTest(name=row["name"]):
                    args = () if key == "queries" else (self.base,)
                    self.assertEqual(check(*args, **row["facts"]), row["expected"])
        for row in self.data["delivery"]:
            with self.subTest(name=row["name"]):
                self.assertEqual(delivery(row["events"]), row["expected"])
        for row in self.data["retention"]:
            with self.subTest(name=row["name"]):
                fields = {k: v for k, v in row.items() if k not in ("name", "expected")}
                self.assertIs(readable(**fields), row["expected"])

    def test_exact_decimal_and_debit(self):
        self.assertEqual(raw("0.00000001"), 1)
        self.assertEqual(raw("2.50"), self.base["amount"])
        self.assertEqual(raw("2.5") + raw("0.0001"), raw("2.5001"))
        self.assertEqual(raw("92233720368.54775807"), MAX_RAW)
        for bad in ("0", "00.1", "+1", "-1", " 1", "1\n", "1e2", ".5", "5.",
                    "5,00", "0.000000001", "92233720368.54775808", "１"):
            with self.assertRaises(ValueError):
                raw(bad)
        self.assertEqual(signing(dict(self.base, amount=MAX_RAW), fee=1,
                                 available=MAX_RAW), "REFUSE")

    def test_signing_bounds(self):
        self.assertFalse(window(100, 100))
        self.assertTrue(window(100, 101))
        self.assertTrue(window(100, 220))
        self.assertFalse(window(100, 221))
        self.assertFalse(window(MAX_HEIGHT, MAX_HEIGHT + 1))
        self.assertEqual(signing(self.base, tip=99), "DEFER")
        self.assertEqual(signing(self.base, expiry=105), "REFUSE")
        self.assertEqual(signing(self.base, inputs=128, attempts=7), "CONFIRM")
        self.assertEqual(signing(self.base, inputs=129), "REFUSE")
        self.assertEqual(signing(self.base, attempts=8), "REFUSE")

    def test_evidence_linkage(self):
        # One synthetic transfer and matching authenticated post-step output.
        tx = dict(block="b105", txid="tx", position=3, recipient="merchant",
                  amount=raw("2.50"), asset="native", output="lot0")
        receipt = dict(block="b105", txid="tx", position=3, kind="user", root="step3")
        effect = dict(root="step3", txid="tx", output="lot0", recipient="merchant",
                      amount=raw("2.50"), asset="native")

        def verify(r, e):
            checks = [r[k] == tx[k] for k in ("block", "txid", "position")]
            checks.append(r["kind"] == "user")
            if e is not None:
                checks.extend(e[k] == tx[k] for k in ("txid", "output", "recipient",
                                                      "amount", "asset"))
                checks.append(r["root"] == e["root"])
            return classify(self.base, invalid=not all(checks), missing=e is None)

        self.assertEqual(verify(receipt, effect), "PAID")
        self.assertEqual(verify(receipt, None), "UNRESOLVED")
        for field in receipt:
            self.assertEqual(verify(dict(receipt, **{field: "other"}), effect), "REJECTED")
        for field in effect:
            self.assertEqual(verify(receipt, dict(effect, **{field: "other"})), "REJECTED")

    def test_complete_absence(self):
        def can_close(tip, checked_empty, outstanding=False):
            return (tip >= self.base["last"] and not outstanding
                    and all(h in checked_empty for h in range(self.base["opening"] + 1,
                                                              self.base["last"] + 1)))
        heights = set(range(101, 111))
        self.assertTrue(can_close(110, heights))
        self.assertFalse(can_close(109, heights))
        self.assertFalse(can_close(110, heights, outstanding=True))
        for omitted in heights:
            self.assertFalse(can_close(200, heights - {omitted}))

    def test_order_and_output_uniqueness(self):
        # Evaluate both serialized outcomes without relying on which till wins.
        by_order, by_output = {}, {}

        def match(order, output):
            binding = "open"
            if order in by_order:
                binding = "same-credit" if by_order[order] == output else "other-credit"
            elif output in by_output:
                binding = "credit-used-elsewhere"
            decision = classify(self.base, order=binding)
            if decision == "PAID":
                by_order[order], by_output[output] = output, order
            return decision

        for first, second in (("a", "b"), ("b", "a")):
            by_order.clear()
            by_output.clear()
            self.assertEqual(match(first, "lot"), "PAID")
            self.assertEqual(match(first, "lot"), "RECORDED")
            self.assertEqual(match(second, "lot"), "REVIEW")
            self.assertEqual(match(first, "extra"), "REVIEW")
            self.assertEqual((by_order, by_output), ({first: "lot"}, {"lot": first}))

    def test_refund_reservations(self):
        amount = self.base["amount"]
        self.assertEqual(refund(self.base, 0), "REFUSE")
        self.assertEqual(refund(self.base, amount, other_refunds=1), "REFUSE")
        for paid in (0, 1, amount//2, amount-1):
            pending = amount - paid - 1
            self.assertEqual(refund(self.base, 1, paid=paid, pending=pending), "RESERVE")
            self.assertEqual(refund(self.base, 2, paid=paid, pending=pending), "REFUSE")

    def test_remote_and_local_boundaries(self):
        for changes in (dict(genesis="other"), dict(network="other"),
                        dict(transport_verified=False), dict(fields=["signed-bytes"])):
            self.assertFalse(query(**changes))
        self.assertTrue(query(now=599))
        for store, lifetime in TTL.items():
            self.assertTrue(readable(store, lifetime - 1))
            self.assertFalse(readable(store, lifetime))
            self.assertFalse(readable(store, lifetime + 1))
            self.assertFalse(readable(store, 0, reconciled=False))
            self.assertFalse(readable(store, -1))


if __name__ == "__main__":
    unittest.main()
