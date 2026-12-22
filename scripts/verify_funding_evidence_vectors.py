#!/usr/bin/env python3
"""Independent check of the roadmap 2.15 genesis and funding evidence vectors.

This standard-library implementation follows docs/spec/funding-evidence.md.
It shares no code with the vector writer or the C++ node. It contains its
own strict decoder and encoder, its own Ed25519 verifier (RFC 8032, slow and
not constant time, for public test vectors only), its own genesis verifier
and its own books. It reads the committed expectations and never rewrites
them. With --probe it also compares decoding and record IDs with the C++
codec on deterministic mutations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "docs" / "spec" / "funding-evidence-vectors.json"
MAGIC, VERSION = b"NODO", 0x5101
NAMES = ["", "TERMS", "OPERATOR", "MANIFEST", "GENESIS", "CLOCK", "COVERAGE", "RELEASE",
         "RESERVATION", "DEBIT", "SLASH"]
CAP = [0, 512, 512, 65536, 65536, 512, 512, 512, 512, 8192, 512]
CODES = ["ACCEPTED", "DUPLICATE", "MALFORMED", "WRONG_NETWORK", "SUBSTITUTED", "UNPINNED",
         "BAD_SIGNATURE", "UNBOUND", "UNAPPROVED", "TEST_KEY", "ALIASED", "UNKNOWN_REFERENCE",
         "PREMATURE", "REPLAYED", "CONFLICT", "INCONSISTENT"]
AMOUNT = 2 ** 63 - 1
ZERO = bytes(32)
TERMS_ORDER = [("protocol_version", 2, 1), ("cadence", 4, 5), ("epoch_length", 8, 17280),
               ("minimum_stake", 8, 10 ** 12), ("operators", 2, 24),
               ("stake_per_operator", 8, 4990 * 10 ** 9),
               ("liquid_per_operator", 8, 10 ** 10),
               ("protection_reserve", 8, 12 * 10 ** 14),
               ("validator_reserve", 8, 96 * 10 ** 13), ("creator_grant", 8, 12 * 10 ** 13),
               ("lock_seconds", 8, 4 * 365 * 86400), ("installments", 2, 7300),
               ("day_seconds", 4, 86400), ("year_seconds", 4, 365 * 86400),
               ("treasury_cap", 8, 72 * 10 ** 11)]
GRANT = 12 * 10 ** 13
YEAR, DAY, LOCK, CADENCE, EPOCH = 365 * 86400, 86400, 4 * 365 * 86400, 5, 17280


class Malformed(Exception):
    pass


def check(condition, rule="malformed"):
    if not condition:
        raise Malformed(rule)


def H(domain, data=b""):
    return hashlib.sha256(b"NODO/V1/" + domain.encode() + b"\x00" + data).digest()


def be(value, width):
    return value.to_bytes(width, "big")


def text(value):
    return be(len(value), 4) + value


def day(progress):
    return max(0, progress - LOCK) // DAY


def limit(principal, n):
    return principal * min(n, 7300) // 7300


def annual_ceiling(category, year):
    bps = 300 - 25 * (year - 1) if year <= 10 else 50
    annual = 2_400_000_000_000_000 * bps // 10_000
    return annual * (50, 40, 10)[category - 1] // 100


def window(category, year, first, last):
    c = annual_ceiling(category, year)
    return c * last // YEAR - c * first // YEAR


# --- Ed25519 (RFC 8032 section 5.1.7) ------------------------------------------

FIELD = 2 ** 255 - 19
ORDER = 2 ** 252 + 27742317777372353535851937790883648493
CURVE_D = (-121665 * pow(121666, FIELD - 2, FIELD)) % FIELD
ROOT_MINUS_ONE = pow(2, (FIELD - 1) // 4, FIELD)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % FIELD
    b = (y1 + x1) * (y2 + x2) % FIELD
    c = 2 * t1 * t2 * CURVE_D % FIELD
    d = 2 * z1 * z2 % FIELD
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % FIELD, g * h % FIELD, f * g % FIELD, e * h % FIELD


def _multiply(scalar, point):
    result = (0, 1, 1, 0)
    for bit in bin(scalar)[2:]:
        result = _add(result, result)
        if bit == "1":
            result = _add(result, point)
    return result


def _decode_point(raw):
    number = int.from_bytes(raw, "little")
    y, sign = number & ((1 << 255) - 1), number >> 255
    if y >= FIELD:
        return None
    u, v = (y * y - 1) % FIELD, (CURVE_D * y * y + 1) % FIELD
    x = u * pow(v, 3, FIELD) * pow(u * pow(v, 7, FIELD), (FIELD - 5) // 8, FIELD) % FIELD
    if (v * x * x - u) % FIELD:
        x = x * ROOT_MINUS_ONE % FIELD
        if (v * x * x - u) % FIELD:
            return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = FIELD - x
    return x, y, 1, x * y % FIELD


def _encode_point(point):
    x, y, z, _ = point
    inverse = pow(z, FIELD - 2, FIELD)
    x, y = x * inverse % FIELD, y * inverse % FIELD
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


BASE = _decode_point((4 * pow(5, FIELD - 2, FIELD) % FIELD).to_bytes(32, "little"))
_MEMO = {}


def ed25519_verify(key, message, signature):
    memo = (key, message, signature)
    if memo not in _MEMO:
        result = False
        point = _decode_point(key)
        s = int.from_bytes(signature[32:], "little")
        if point is not None and s < ORDER:
            k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little")
            negated = ((FIELD - point[0]) % FIELD, point[1], 1, (FIELD - point[3]) % FIELD)
            result = _encode_point(_add(_multiply(s, BASE),
                                        _multiply(k % ORDER, negated))) == signature[:32]
        _MEMO[memo] = result
    return _MEMO[memo]


# --- strict decoding ------------------------------------------------------------

class Cursor:
    def __init__(self, data):
        self.data, self.at = data, 0

    def raw(self, size):
        check(0 <= size <= len(self.data) - self.at, "truncated")
        self.at += size
        return self.data[self.at - size:self.at]

    def uint(self, width):
        return int.from_bytes(self.raw(width), "big")

    def time(self):
        value = int.from_bytes(self.raw(8), "big", signed=True)
        check(value > 0, "time")
        return value

    def hash(self, nonzero=True):
        value = self.raw(32)
        check(not nonzero or value != ZERO, "zero hash")
        return value

    key = hash

    def amount(self):
        value = self.uint(8)
        check(value <= AMOUNT, "amount")
        return value

    def chain(self):
        value = self.raw(self.uint(4))
        check(1 <= len(value) <= 64 and all(c in b"abcdefghijklmnopqrstuvwxyz0123456789-_"
                                            for c in value), "chain ID")
        return value

    def items(self):
        count = self.uint(4)
        check(count * 4 <= len(self.data) - self.at, "count")
        return [self.raw(self.uint(4)) for _ in range(count)]

    def end(self):
        check(self.at == len(self.data), "trailing bytes")


class Obj:
    def __init__(self, **fields):
        self.__dict__.update(fields)


def account(key):
    return H("ACCOUNT", key)


def validator(key):
    return H("VALIDATOR", key)


def aggregate(chain, genesis, rule, category, epoch, year):
    return H("FUND/AGGREGATE", text(chain) + genesis + rule + be(category, 1) + be(epoch, 8)
             + be(year, 4))


def header(data, expected=None):
    check(len(data) >= 8 and data[:4] == MAGIC, "magic")
    check(int.from_bytes(data[4:6], "big") == VERSION, "version")
    kind = int.from_bytes(data[6:8], "big")
    check(1 <= kind <= 10, "kind")
    check(expected is None or kind == expected, "unexpected kind")
    check(len(data) <= CAP[kind], "cap")
    return kind


def decode(data, expected=None):
    kind = header(data, expected)
    c = Cursor(data)
    c.raw(8)
    r = Obj(kind=kind, data=data, id=H("FUND/ID/" + NAMES[kind], data))
    if kind <= 4 and kind != 4:
        r.chain, r.time, r.rule = c.chain(), c.time(), c.hash()
    elif kind >= 5:
        r.chain, r.genesis, r.rule = c.chain(), c.hash(), c.hash()
    if kind == 1:
        r.values = {name: c.uint(width) for name, width, _ in TERMS_ORDER}
        r.creator_key, r.beneficiary, r.review_root = c.key(), c.hash(), c.hash()
        c.end()
        check(all(r.values[name] == value for name, _, value in TERMS_ORDER), "reference values")
        check(sum(r.values[n] for n in ("protection_reserve", "validator_reserve",
                                        "creator_grant"))
              + r.values["operators"] * (r.values["stake_per_operator"]
                                         + r.values["liquid_per_operator"])
              == 2_400_000_000_000_000, "supply")
        check(r.beneficiary == account(r.creator_key), "beneficiary")
    elif kind == 2:
        r.terms_digest, r.owner, r.consensus = c.hash(), c.key(), c.key()
        r.operating, r.payout, r.control = c.hash(), c.hash(), c.hash()
        r.owner_signature, r.possession = c.raw(64), c.raw(64)
        c.end()
        check(r.owner != r.consensus, "one key for two roles")
        r.preimage = data[:-128]
    elif kind == 3:
        terms_bytes = c.raw(c.uint(4))
        operator_items, lot_items = c.items(), c.items()
        c.end()
        r.terms_bytes = terms_bytes
        r.terms = decode(terms_bytes, 1)
        check((r.terms.chain, r.terms.time, r.terms.rule) == (r.chain, r.time, r.rule), "terms")
        r.operators = [decode(item, 2) for item in operator_items]
        for op in r.operators:
            check((op.chain, op.time, op.rule) == (r.chain, r.time, r.rule), "operator context")
        check(len(r.operators) == 24, "operator count")
        ids = [validator(op.owner) for op in r.operators]
        check(all(a < b for a, b in zip(ids, ids[1:])), "operator order")
        r.lots = [decode_lot(item) for item in lot_items]
        check([lot.raw for lot in r.lots] == derive_lots(r), "lots")
    elif kind == 4:
        r.manifest_bytes = c.raw(c.uint(4))
        r.signature = c.raw(64)
        c.end()
        r.manifest = decode(r.manifest_bytes, 3)
    elif kind == 5:
        r.height, r.clock_time, r.progress = c.uint(8), c.time(), c.uint(8)
        r.last_day, r.paid, r.released = c.uint(8), c.uint(2), c.uint(8)
        c.end()
        check(r.progress == CADENCE * r.height, "progress")
        check(r.last_day == day(r.progress), "last day")
        check(r.paid <= min(r.last_day, 7300), "paid")
        check(r.released == limit(GRANT, r.paid), "released")
    elif kind == 6:
        r.height, r.day, r.installment, r.next_total = c.uint(8), c.uint(8), c.uint(2), c.amount()
        r.previous_epoch, r.previous_weight = c.uint(8), c.uint(8)
        r.current_epoch, r.current_weight = c.uint(8), c.uint(8)
        r.previous_root, r.current_root, r.covered = c.hash(), c.hash(), c.uint(1)
        c.end()
        check(1 <= r.installment <= 7300, "installment")
        check(r.current_epoch == r.previous_epoch + 1, "epochs")
        check(r.covered == int(4 * r.next_total <= min(r.previous_weight, r.current_weight)),
              "covered flag")
    elif kind == 7:
        r.release_kind, r.height, r.source = c.uint(1), c.uint(8), c.hash()
        r.index, r.amount, r.beneficiary = c.uint(8), c.amount(), c.hash()
        r.new_lot, r.evidence = c.hash(), c.hash()
        c.end()
        check(r.release_kind in (1, 2), "release kind")
        check(r.index >= 1 and r.amount >= 1, "index and amount")
        check(r.release_kind == 2 or r.index <= 7300, "creator index")
        check(r.new_lot == H("FUND/RELEASE-LOT", r.genesis + r.source + be(r.release_kind, 1)
                             + be(r.index, 8)), "new lot")
    elif kind == 8:
        r.category, r.height, r.year = c.uint(1), c.uint(8), c.uint(4)
        r.first, r.last, r.amount, r.authorization = c.uint(4), c.uint(4), c.uint(8), c.hash()
        c.end()
        check(1 <= r.category <= 3 and r.year >= 1 and r.height >= 1, "category, year or height")
        check(r.first < r.last <= YEAR, "interval")
        if r.category == 1:
            check(r.first % 60 == 0 and r.last % 60 == 0, "whole minutes")
        else:
            check(r.last - r.first <= CADENCE, "one transition")
        check(r.amount == window(r.category, r.year, r.first, r.last), "window")
        check(r.authorization == H("FUND/AUTHORIZATION", text(r.chain) + r.genesis + r.rule
                                   + be(r.category, 1) + be(r.year, 4) + be(r.first, 4)
                                   + be(r.last, 4)), "authorization")
    elif kind == 9:
        r.category, r.credit, r.height = c.uint(1), c.hash(), c.uint(8)
        r.payment, r.remaining, r.reserve_debit, r.mint = (c.amount(), c.amount(), c.uint(8),
                                                           c.uint(8))
        items = c.items()
        r.lot = c.hash()
        c.end()
        check(1 <= r.category <= 3, "category")
        check(r.reserve_debit == min(r.payment, r.remaining), "reserve debit")
        check(r.mint == r.payment - r.reserve_debit, "mint")
        check(r.category != 3 or r.remaining == 0, "treasury reserve")
        check(1 <= len(items) <= 100, "source count")
        r.sources = []
        for item in items:
            s = Cursor(item)
            pair = (s.hash(), s.amount())
            s.end()
            check(pair[1] >= 1, "source amount")
            r.sources.append(pair)
        check(len({a for a, _ in r.sources}) == len(r.sources), "duplicate source")
        check(sum(v for _, v in r.sources) == r.payment, "source sum")
        check(r.lot == H("FUND/PAYMENT-LOT", r.genesis + r.credit + be(r.category, 1)
                         + be(r.height, 8)), "payment lot")
    elif kind == 10:
        r.height, r.lot, r.amount, r.evidence = c.uint(8), c.hash(), c.amount(), c.hash()
        c.end()
        check(r.height >= 1 and r.amount >= 1, "height and amount")
    return r


def decode_lot(raw):
    c = Cursor(raw)
    lot = Obj(raw=raw, id=c.hash(), origin=c.uint(1), amount=c.amount(), owner=c.hash(False),
              validator=c.hash(False), restriction=c.uint(1))
    c.end()
    return lot


def encode_lot(m, origin, owner, validator_id, amount):
    lot_id = H("FUND/LOT", text(m.chain) + be(m.time, 8) + m.rule + be(origin, 1) + owner
               + validator_id)
    restriction = (0, 1, 1, 2, 3, 4)[origin]
    return lot_id + be(origin, 1) + be(amount, 8) + owner + validator_id + be(restriction, 1)


def derive_lots(m):
    t = m.terms.values
    lots = [encode_lot(m, 1, ZERO, ZERO, t["protection_reserve"]),
            encode_lot(m, 2, ZERO, ZERO, t["validator_reserve"]),
            encode_lot(m, 3, m.terms.beneficiary, ZERO, t["creator_grant"])]
    for op in m.operators:
        lots.append(encode_lot(m, 4, account(op.owner), validator(op.owner),
                               t["stake_per_operator"]))
        lots.append(encode_lot(m, 5, op.operating, ZERO, t["liquid_per_operator"]))
    return lots


# --- genesis verification -----------------------------------------------------------

def review_root(review, creator_control):
    entries = sorted((bytes.fromhex(k), bytes.fromhex(c)) for k, c in review)
    return H("FUND/REVIEW", be(len(entries), 4) + b"".join(k + c for k, c in entries)
             + bytes.fromhex(creator_control))


def verify_genesis(data, pins):
    try:
        g = decode(data, 4)
    except Malformed:
        return "MALFORMED", None
    m, t = g.manifest, g.manifest.terms
    if (m.chain.decode(), m.time, m.rule.hex()) != (pins["chain_id"], pins["genesis_time"],
                                                    pins["rule_hash"]):
        return "WRONG_NETWORK", g
    if t.creator_key.hex() != pins["creator_key"]:
        return "SUBSTITUTED", g
    if H("FUND/MANIFEST", g.manifest_bytes).hex() != pins["manifest_digest"]:
        return "UNPINNED", g
    if not ed25519_verify(t.creator_key, H("FUND/SIGN/GENESIS/CREATOR", g.manifest_bytes),
                          g.signature):
        return "BAD_SIGNATURE", g
    for op in m.operators:
        if not (ed25519_verify(op.owner, H("FUND/SIGN/OPERATOR/OWNER", op.preimage),
                               op.owner_signature)
                and ed25519_verify(op.consensus, H("FUND/SIGN/OPERATOR/POSSESSION", op.preimage),
                                   op.possession)):
            return "BAD_SIGNATURE", g
    terms_digest = H("FUND/TERMS", m.terms_bytes)
    if any(op.terms_digest != terms_digest for op in m.operators):
        return "UNBOUND", g
    reviewed = {bytes.fromhex(k): bytes.fromhex(c) for k, c in pins["review"]}
    if review_root(pins["review"], pins["creator_control"]) != t.review_root or any(
            reviewed.get(op.owner) != op.control for op in m.operators):
        return "UNAPPROVED", g
    test_keys = {bytes.fromhex(k) for k in pins["test_keys"]}
    keys = [t.creator_key] + [op.owner for op in m.operators] + \
        [op.consensus for op in m.operators]
    if any(k in test_keys for k in keys):
        return "TEST_KEY", g
    accounts = [t.beneficiary]
    for op in m.operators:
        accounts += sorted({account(op.owner), op.operating, op.payout})
    controls = [bytes.fromhex(pins["creator_control"])] + [op.control for op in m.operators]
    if (len(set(keys)) != len(keys) or len(set(accounts)) != len(accounts)
            or len(set(controls)) != len(controls)):
        return "ALIASED", g
    return "ACCEPTED", g


# --- books ----------------------------------------------------------------------

class Books:
    def __init__(self, context):
        code, g = verify_genesis(bytes.fromhex(context["genesis"]), context["pins"])
        if code != "ACCEPTED":
            raise SystemExit(f"books context genesis is {code}")
        m = g.manifest
        self.genesis, self.chain, self.rule = g.id, m.chain, m.rule
        self.beneficiary = m.terms.beneficiary
        self.creator_lot = m.lots[2].id
        self.founding = {lot.id: lot for lot in m.lots if lot.origin == 4}
        self.origin, self.spacing = context["origin"], context["spacing"]
        self.epochs = {int(e): (w, bytes.fromhex(r)) for e, (w, r) in context["epochs"].items()}
        self.lots = {lot_id: [0, 0, 0] for lot_id in self.founding}
        point = context["checkpoint"]
        if point is None:
            self.clock = Obj(id=None, height=0, last_day=0, paid=0)
            self.reserves = [12 * 10 ** 14, 96 * 10 ** 13]
        else:
            self.clock = decode(bytes.fromhex(point["clock"]), 5)
            if (self.clock.chain, self.clock.genesis, self.clock.rule) != (
                    self.chain, self.genesis, self.rule):
                raise SystemExit("checkpoint clock of another network")
            self.reserves = list(point["reserves"])
            for lot_hex, state in point["lots"].items():
                lot_id = bytes.fromhex(lot_hex)
                if lot_id not in self.founding or state[0] + state[1] > \
                        self.founding[lot_id].amount:
                    raise SystemExit("checkpoint lot state")
                self.lots[lot_id] = list(state)
        self.supply = 24 * 10 ** 14 - sum(state[1] for state in self.lots.values())
        self.paid = self.clock.paid
        self.tests, self.coverage, self.since = {}, {}, 0
        self.accepted, self.debited, self.slashed = set(), set(), set()
        self.reservations, self.intervals = {}, []
        self.transcript = H("FUND/TRANSCRIPT")

    def apply(self, data):
        try:
            r = decode(data)
            code = self.decide(r)
            ident = r.id
        except Malformed:
            code, ident = "MALFORMED", H("FUND/REJECTED", data)
        if code == "ACCEPTED":
            self.accepted.add(ident)
        self.transcript = H("FUND/TRANSCRIPT", self.transcript + be(CODES.index(code), 1)
                            + ident)
        return code

    def decide(self, r):
        if r.kind <= 4:
            return "CONFLICT"
        if (r.chain, r.genesis, r.rule) != (self.chain, self.genesis, self.rule):
            return "WRONG_NETWORK"
        if r.id in self.accepted:
            return "DUPLICATE"
        return getattr(self, "kind_" + NAMES[r.kind].lower())(r)

    def kind_coverage(self, r):
        h, clock = r.height, self.clock
        if h <= clock.height:
            return "REPLAYED"
        if day(CADENCE * h) != clock.last_day + 1 or day(CADENCE * (h - 1)) != clock.last_day \
                or self.paid >= 7300:
            return "PREMATURE"
        if h in self.coverage:
            return "CONFLICT"
        e = (h - 1) // EPOCH
        k = self.paid
        if (e < 1 or r.installment != k + 1 or r.day != day(CADENCE * h)
                or r.next_total != limit(GRANT, k + 1) or r.previous_epoch != e - 1
                or r.current_epoch != e
                or self.epochs.get(e - 1) != (r.previous_weight, r.previous_root)
                or self.epochs.get(e) != (r.current_weight, r.current_root)):
            return "INCONSISTENT"
        test = Obj(id=r.id, covered=r.covered, installment=r.installment)
        self.tests[h] = self.coverage[h] = test
        return "ACCEPTED"

    def kind_release(self, r):
        if r.release_kind == 1:
            test = self.coverage.get(r.height)
            if test is None or test.id != r.evidence:
                return "UNKNOWN_REFERENCE"
            if r.beneficiary != self.beneficiary or r.source != self.creator_lot:
                return "SUBSTITUTED"
            if not test.covered:
                return "PREMATURE"
            k = self.paid
            if r.index <= k:
                return "REPLAYED"
            if r.index != k + 1 or r.index != test.installment or \
                    r.amount != limit(GRANT, k + 1) - limit(GRANT, k):
                return "INCONSISTENT"
            self.paid += 1
            self.since += 1
            return "ACCEPTED"
        lot = self.founding.get(r.source)
        if lot is None:
            return "UNKNOWN_REFERENCE"
        if r.beneficiary != lot.owner:
            return "SUBSTITUTED"
        if self.clock.id is None or r.evidence != self.clock.id:
            return "UNKNOWN_REFERENCE"
        state = self.lots[r.source]
        if r.index <= state[2]:
            return "REPLAYED"
        if self.clock.last_day == 0:
            return "PREMATURE"
        ceiling = min(limit(lot.amount, self.clock.last_day), lot.amount - state[1])
        if r.index != state[2] + 1 or r.height < self.clock.height or \
                state[0] + r.amount > ceiling:
            return "INCONSISTENT"
        state[0] += r.amount
        state[2] = r.index
        return "ACCEPTED"

    def kind_clock(self, r):
        clock = self.clock
        if r.height <= clock.height or r.clock_time != self.origin + self.spacing * r.height:
            return "INCONSISTENT"
        crossed = r.last_day - clock.last_day
        if crossed > 1 or any(h > r.height for h in self.tests):
            return "INCONSISTENT"
        if crossed == 1 and clock.paid < 7300 and not self.tests:
            return "INCONSISTENT"
        if any(t.covered for t in self.tests.values()) and self.since == 0:
            return "INCONSISTENT"
        if r.paid != clock.paid + self.since:
            return "INCONSISTENT"
        self.clock, self.tests, self.since = r, {}, 0
        return "ACCEPTED"

    def kind_reservation(self, r):
        for category, year, first, last in self.intervals:
            if (category, year) == (r.category, r.year) and r.first < last and first < r.last:
                return "CONFLICT"
        self.intervals.append((r.category, r.year, r.first, r.last))
        if r.category == 1:
            key = r.authorization
        else:
            epoch = (r.height - 1) // EPOCH if r.category == 2 else 0
            key = aggregate(self.chain, self.genesis, self.rule, r.category, epoch, r.year)
        entry = self.reservations.setdefault(key, [r.category, 0])
        entry[1] += r.amount
        return "ACCEPTED"

    def kind_debit(self, r):
        if r.credit in self.debited:
            return "REPLAYED"
        for authorization, _ in r.sources:
            entry = self.reservations.get(authorization)
            if entry is None or entry[0] != r.category:
                return "UNKNOWN_REFERENCE"
        reserve = self.reserves[r.category - 1] if r.category < 3 else 0
        if r.remaining != reserve or any(amount > self.reservations[a][1]
                                         for a, amount in r.sources):
            return "INCONSISTENT"
        if self.supply + r.mint > AMOUNT:
            return "INCONSISTENT"
        self.supply += r.mint
        if r.category < 3:
            self.reserves[r.category - 1] -= r.reserve_debit
        for authorization, amount in r.sources:
            self.reservations[authorization][1] -= amount
        self.debited.add(r.credit)
        return "ACCEPTED"

    def kind_slash(self, r):
        lot = self.founding.get(r.lot)
        if lot is None:
            return "UNKNOWN_REFERENCE"
        if r.evidence in self.slashed:
            return "REPLAYED"
        state = self.lots[r.lot]
        if state[0] + state[1] + r.amount > lot.amount:
            return "INCONSISTENT"
        state[1] += r.amount
        self.supply -= r.amount
        self.slashed.add(r.evidence)
        return "ACCEPTED"


# --- runs -------------------------------------------------------------------------

def run_codec(vectors):
    failures = []
    for v in vectors["codec"]:
        data = bytes.fromhex(v["hex"])
        try:
            r = decode(data)
            ok = True
        except Malformed:
            ok = False
        if ok != v["valid"]:
            failures.append(f"codec {v['name']}: expected valid={v['valid']}")
        elif ok and r.id.hex() != v["id"]:
            failures.append(f"codec {v['name']}: record ID")
    return failures


def run_genesis(vectors):
    failures = []
    for case in vectors["genesis"]:
        pins = dict(vectors["pins"], **case.get("pins", {}))
        code, _ = verify_genesis(bytes.fromhex(case["hex"]), pins)
        if code != case["expected"]:
            failures.append(f"genesis {case['name']}: got {code}, expected {case['expected']}")
    return failures


def run_books(vectors):
    failures, counts = [], {}
    for scenario in vectors["books"]:
        books = Books(scenario["context"])
        for index, step in enumerate(scenario["steps"]):
            code = books.apply(bytes.fromhex(step["hex"]))
            counts[code] = counts.get(code, 0) + 1
            if code != step["expect"]:
                failures.append(f"{scenario['name']} step {index}: got {code}, expected "
                                f"{step['expect']} ({step.get('note', '')})")
        if books.transcript.hex() != scenario["transcript"]:
            failures.append(f"{scenario['name']}: transcript")
    return failures, counts


def encode_terms(f):
    body = MAGIC + be(VERSION, 2) + be(1, 2) + text(f["chain_id"].encode()) + \
        be(f["genesis_time"], 8) + bytes.fromhex(f["rule_hash"])
    body += b"".join(be(f[name], width) for name, width, _ in TERMS_ORDER)
    key = bytes.fromhex(f["creator_key"])
    return body + key + account(key) + bytes.fromhex(f["review_root"])


def run_encoders(vectors):
    """Rebuild the terms, operators and manifest from fields with this encoder."""
    e = vectors["encoders"]
    failures = []
    terms = encode_terms(e["terms"])
    if terms.hex() != e["terms_hex"]:
        failures.append("encoder: terms bytes")
    pre = text(e["terms"]["chain_id"].encode()) + be(e["terms"]["genesis_time"], 8) + \
        bytes.fromhex(e["terms"]["rule_hash"])
    operators = []
    for op in e["operators"]:
        fields = [bytes.fromhex(op[n]) for n in ("owner_key", "consensus_key", "operating_account",
                                                 "payout_account", "control")]
        body = MAGIC + be(VERSION, 2) + be(2, 2) + pre + H("FUND/TERMS", terms) + b"".join(fields)
        if not (ed25519_verify(fields[0], H("FUND/SIGN/OPERATOR/OWNER", body),
                               bytes.fromhex(op["owner_signature"]))
                and ed25519_verify(fields[1], H("FUND/SIGN/OPERATOR/POSSESSION", body),
                                   bytes.fromhex(op["possession_signature"]))):
            failures.append("encoder: operator signature preimage")
        operators.append(body + bytes.fromhex(op["owner_signature"])
                         + bytes.fromhex(op["possession_signature"]))
    shell = Obj(chain=e["terms"]["chain_id"].encode(), time=e["terms"]["genesis_time"],
                rule=bytes.fromhex(e["terms"]["rule_hash"]), terms=decode(terms, 1),
                operators=[decode(o, 2) for o in operators])
    lots = derive_lots(shell)
    manifest = MAGIC + be(VERSION, 2) + be(3, 2) + pre + text(terms) + be(len(operators), 4) + \
        b"".join(text(o) for o in operators) + be(len(lots), 4) + b"".join(text(lt) for lt in lots)
    if manifest.hex() != e["manifest_hex"]:
        failures.append("encoder: manifest bytes")
    return failures


def run_capacity(vectors):
    """Largest encodings and the mandatory funding load beside 1.18 and 1.21."""
    c = vectors["capacity"]
    failures = []
    for name, raw in c["samples"].items():
        data = bytes.fromhex(raw)
        try:
            r = decode(data)
        except Malformed as error:
            failures.append(f"capacity sample {name}: {error}")
            continue
        chain = r.manifest.chain if r.kind == 4 else r.chain
        if NAMES[r.kind] != name or len(chain) != 64 or len(data) != c["sizes"][name]:
            failures.append(f"capacity sample {name}: size or chain")
        if len(data) > CAP[r.kind]:
            failures.append(f"capacity sample {name}: above its cap")
        if r.kind == 9 and len(r.sources) != 100:
            failures.append("capacity debit: not 100 sources")
    records = sum(count for _, _, count in c["per_block"])
    framed = sum(count * c["sizes"][kind] for _, kind, count in c["per_block"]) + 4 * records
    if (records, framed) != (c["records"], c["framed_bytes"]):
        failures.append("capacity totals")
    if c["receipt_bytes_1_21"] + framed > c["receipt_limit"]:
        failures.append("funding receipts do not fit beside 1.18 and 1.21")
    if c["body_bytes_1_21"] + framed <= c["body_limit"]:
        failures.append("the specification claims the body cannot carry funding records")
    if c["units_1_21"] + c["units_per_record"] * records > c["units_limit"]:
        failures.append("funding units do not fit")
    return failures


def run_boundaries(vectors):
    """Fixed-function V1, the runtime and protection profiles stay closed."""
    failures = []
    v1 = (ROOT / "docs" / "spec" / "protocol-v1.md").read_text(encoding="utf-8")
    if "FUND/" in v1:
        failures.append("protocol-v1.md mentions a funding domain")
    for v in vectors["codec"]:
        data = bytes.fromhex(v["hex"])
        if v["valid"] and data[4:6] != be(VERSION, 2):
            failures.append(f"{v['name']}: valid record outside 0x5101")
        if data[4:6] in (b"\x00\x00", b"\x00\x01", b"\x50\x01", b"\x50\x02") and v["valid"]:
            failures.append(f"{v['name']}: accepted under another registry")
    accepted = next(c for c in vectors["genesis"] if c["expected"] == "ACCEPTED")
    g = decode(bytes.fromhex(accepted["hex"]), 4)
    digest = H("FUND/MANIFEST", g.manifest_bytes)
    if g.id in g.manifest_bytes or digest in g.manifest_bytes or digest in g.manifest.terms_bytes:
        failures.append("circular hash: the manifest names its own digest or the genesis")
    if g.id.hex() != vectors["genesis_id"]:
        failures.append("genesis ID")
    return failures


def probe(binary, vectors):
    rng = random.Random(215)
    cases = []
    sources = [bytes.fromhex(v["hex"]) for v in vectors["codec"]]
    sources += [bytes.fromhex(c["hex"]) for c in vectors["genesis"][:3]]
    for scenario in vectors["books"]:
        sources += [bytes.fromhex(s["hex"]) for s in scenario["steps"][:6]]
    for data in sources:
        cases.append(data)
        for _ in range(24 if len(data) < 4096 else 6):
            mutated = bytearray(data)
            choice = rng.randrange(4)
            if choice == 0:
                mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
            elif choice == 1:
                del mutated[rng.randrange(len(mutated)):]
            elif choice == 2:
                mutated.insert(rng.randrange(len(mutated) + 1), rng.randrange(256))
            else:
                at = rng.randrange(8, max(9, len(mutated)))
                mutated[at:at + 4] = rng.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x00",
                                                 b"\x00\x00\x00\x01", b"\x00\x00\x01\x00"])
            cases.append(bytes(mutated))
    payload = "".join(f"F {data.hex() or '-'}\n" for data in cases)
    output = subprocess.run([str(binary)], input=payload, capture_output=True, text=True,
                            check=True).stdout.split("\n")
    failures = []
    for data, line in zip(cases, output):
        try:
            mine = "1 " + decode(data).id.hex()
        except Malformed:
            mine = "0"
        if line.strip() != mine:
            failures.append(f"probe {data.hex()[:48]}...: C++ {line.strip()!r}, Python {mine!r}")
    if len(output) < len(cases):
        failures.append("probe output is incomplete")
    # Lot IDs, authorizations, payment lots and checked totals are derived, so
    # most blind mutations are refused; one case in twenty must still decode.
    decoded = sum(1 for line in output if line.startswith("1"))
    if decoded * 20 < len(cases):
        failures.append("probe mutations rarely reach the decoder's accepting paths")
    return failures, (len(cases), decoded)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, help="C++ nodo_funding_probe executable")
    args = parser.parse_args()
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    if vectors["codes"] != CODES:
        raise SystemExit("decision codes differ from the specification")
    failures = run_codec(vectors) + run_genesis(vectors) + run_encoders(vectors) + \
        run_capacity(vectors) + run_boundaries(vectors)
    book_failures, counts = run_books(vectors)
    failures += book_failures
    probed = 0
    if args.probe:
        probe_failures, probed = probe(args.probe, vectors)
        failures += probe_failures
    for failure in failures[:40]:
        print("FAIL", failure)
    if failures:
        raise SystemExit(f"{len(failures)} failures")
    steps = sum(counts.values())
    print(f"verified {len(vectors['codec'])} records, {len(vectors['genesis'])} genesis cases, "
          f"{len(vectors['books'])} books with {steps} decisions "
          f"({counts.get('ACCEPTED', 0)} accepted)"
          + (f", {probed[0]} probe cases ({probed[1]} decoded)" if probed else ""))


if __name__ == "__main__":
    main()
