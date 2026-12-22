#!/usr/bin/env python3
"""Generate the roadmap 2.15 genesis and funding vectors; requires `cryptography`.

This writer encodes and signs synthetic successor records and states each
expected decision by hand. It contains no verifier. The standard-library
checker scripts/verify_funding_evidence_vectors.py and the C++ tests decide
the same inputs independently.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/spec/funding-evidence-vectors.json"
VERSION = 0x5101
NAMES = {1: "TERMS", 2: "OPERATOR", 3: "MANIFEST", 4: "GENESIS", 5: "CLOCK",
         6: "COVERAGE", 7: "RELEASE", 8: "RESERVATION", 9: "DEBIT", 10: "SLASH"}
CODES = ["ACCEPTED", "DUPLICATE", "MALFORMED", "WRONG_NETWORK", "SUBSTITUTED", "UNPINNED",
         "BAD_SIGNATURE", "UNBOUND", "UNAPPROVED", "TEST_KEY", "ALIASED", "UNKNOWN_REFERENCE",
         "PREMATURE", "REPLAYED", "CONFLICT", "INCONSISTENT"]
G = 2_400_000_000_000_000
REFERENCE = dict(protocol_version=1, cadence=5, epoch_length=17280, minimum_stake=10**12,
                 operators=24, stake_per_operator=4_990_000_000_000,
                 liquid_per_operator=10_000_000_000, protection_reserve=1_200_000_000_000_000,
                 validator_reserve=960_000_000_000_000, creator_grant=120_000_000_000_000,
                 lock_seconds=126_144_000, installments=7300, day_seconds=86_400,
                 year_seconds=31_536_000, treasury_cap=7_200_000_000_000)
Y, DAY, LOCK, T, L = 31_536_000, 86_400, 126_144_000, 5, 17280
O = 1_900_000_000
CHAIN = "nodo-successor-genesis"


def H(domain, data=b""):
    return hashlib.sha256(b"NODO/V1/" + domain.encode() + b"\0" + data).digest()


def u8(v): return v.to_bytes(1, "big")
def u16(v): return v.to_bytes(2, "big")
def u32(v): return v.to_bytes(4, "big")
def u64(v): return v.to_bytes(8, "big")
def i64(v): return v.to_bytes(8, "big", signed=True)
def text(s): return u32(len(s)) + s.encode()
def blob(b): return u32(len(b)) + b
def struct_list(items): return u32(len(items)) + b"".join(blob(i) for i in items)


def label(name):
    return H("FUND/TEST-LABEL", name.encode())


class Key:
    def __init__(self, name):
        self.private = Ed25519PrivateKey.from_private_bytes(H("FUND/TEST-KEY", name.encode()))
        self.public = self.private.public_key().public_bytes(serialization.Encoding.Raw,
                                                             serialization.PublicFormat.Raw)

    def sign(self, domain, preimage):
        return self.private.sign(H(domain, preimage))


def account(key):
    return H("ACCOUNT", key)


def validator_id(owner_key):
    return H("VALIDATOR", owner_key)


def prefix(kind):
    return b"NODO" + u16(VERSION) + u16(kind)


def record_id(data):
    return H("FUND/ID/" + NAMES[int.from_bytes(data[6:8], "big")], data)


def limit(p, n):
    return p * min(n, 7300) // 7300


def day(v):
    return max(0, v - LOCK) // DAY


def ceiling(category, year):
    bps = 300 - 25 * (year - 1) if year <= 10 else 50
    annual = G * bps // 10_000
    return annual * {1: 50, 2: 40, 3: 10}[category] // 100


def window(category, year, first, last):
    c = ceiling(category, year)
    return c * last // Y - c * first // Y


# --- network and genesis --------------------------------------------------------

class Network:
    def __init__(self, chain=CHAIN, time=O, rule=None):
        self.chain, self.time = chain, time
        self.rule = rule or label("successor-rules")

    def pre(self):
        return text(self.chain) + i64(self.time) + self.rule


def review_root(entries, creator_control):
    body = u32(len(entries)) + b"".join(k + c for k, c in sorted(entries))
    return H("FUND/REVIEW", body + creator_control)


def terms(net, creator, review, **override):
    values = dict(REFERENCE, **override)
    body = (prefix(1) + net.pre() + u16(values["protocol_version"]) + u32(values["cadence"])
            + u64(values["epoch_length"]) + u64(values["minimum_stake"])
            + u16(values["operators"]) + u64(values["stake_per_operator"])
            + u64(values["liquid_per_operator"]) + u64(values["protection_reserve"])
            + u64(values["validator_reserve"]) + u64(values["creator_grant"])
            + u64(values["lock_seconds"]) + u16(values["installments"])
            + u32(values["day_seconds"]) + u32(values["year_seconds"])
            + u64(values["treasury_cap"]) + creator
            + override.get("beneficiary", account(creator)) + review)
    return body


class Operator:
    def __init__(self, index, *, owner=None, consensus=None, operating=None, payout=None,
                 control=None):
        self.owner = owner or Key(f"operator-owner-{index}")
        self.consensus = consensus or Key(f"operator-consensus-{index}")
        self.operating = operating or label(f"operating-{index}")
        self.payout = payout or label(f"payout-{index}")
        self.control = control or label(f"control-{index}")

    @property
    def vid(self):
        return validator_id(self.owner.public)

    def record(self, net, terms_bytes, *, digest=None, bad_owner=False, bad_possession=False):
        body = (prefix(2) + net.pre() + (digest or H("FUND/TERMS", terms_bytes))
                + self.owner.public + self.consensus.public + self.operating + self.payout
                + self.control)
        owner_sig = self.owner.sign("FUND/SIGN/OPERATOR/OWNER", body)
        pop = self.consensus.sign("FUND/SIGN/OPERATOR/POSSESSION", body)
        if bad_owner:
            owner_sig = self.consensus.sign("FUND/SIGN/OPERATOR/OWNER", body)
        if bad_possession:
            pop = self.owner.sign("FUND/SIGN/OPERATOR/POSSESSION", body)
        return body + owner_sig + pop


def lot(net, origin, owner, vid, amount):
    lot_id = H("FUND/LOT", net.pre() + u8(origin) + owner + vid)
    restriction = {1: 1, 2: 1, 3: 2, 4: 3, 5: 4}[origin]
    return lot_id + u8(origin) + u64(amount) + owner + vid + u8(restriction)


def derived_lots(net, creator, operators):
    zero = bytes(32)
    lots = [lot(net, 1, zero, zero, REFERENCE["protection_reserve"]),
            lot(net, 2, zero, zero, REFERENCE["validator_reserve"]),
            lot(net, 3, account(creator), zero, REFERENCE["creator_grant"])]
    for op in sorted(operators, key=lambda o: o.vid):
        lots.append(lot(net, 4, account(op.owner.public), op.vid, REFERENCE["stake_per_operator"]))
        lots.append(lot(net, 5, op.operating, zero, REFERENCE["liquid_per_operator"]))
    return lots


def manifest(net, terms_bytes, operator_records, lots):
    return prefix(3) + net.pre() + blob(terms_bytes) + struct_list(operator_records) + \
        struct_list(lots)


def genesis(manifest_bytes, signer):
    return prefix(4) + blob(manifest_bytes) + signer.sign("FUND/SIGN/GENESIS/CREATOR",
                                                          manifest_bytes)


class Build:
    """A consistent genesis with optional changes."""

    def __init__(self, net=None, creator=None, operators=None, review=None, creator_control=None,
                 terms_override=None):
        self.net = net or Network()
        self.creator = creator or Key("creator")
        self.operators = operators or [Operator(i) for i in range(24)]
        self.creator_control = creator_control or label("creator-control")
        self.review = review if review is not None else [
            (op.owner.public, op.control) for op in self.operators]
        self.terms = terms(self.net, self.creator.public,
                           review_root(self.review, self.creator_control), **(terms_override or {}))

    def records(self, changes=None):
        out = []
        for index, op in enumerate(sorted(self.operators, key=lambda o: o.vid)):
            out.append(op.record(self.net, self.terms, **(changes or {}).get(index, {})))
        return out

    def manifest(self, records=None, lots=None):
        records = records if records is not None else self.records()
        lots = lots if lots is not None else derived_lots(self.net, self.creator.public,
                                                         self.operators)
        return manifest(self.net, self.terms, records, lots)

    def pins(self, manifest_bytes, test_keys):
        return {"chain_id": self.net.chain, "genesis_time": self.net.time,
                "rule_hash": self.net.rule.hex(),
                "manifest_digest": H("FUND/MANIFEST", manifest_bytes).hex(),
                "creator_key": self.creator.public.hex(),
                "review": [[k.hex(), c.hex()] for k, c in sorted(self.review)],
                "creator_control": self.creator_control.hex(),
                "test_keys": [k.hex() for k in test_keys]}


TEST_KEYS = [Key(name).public for name in ("development-validator-0", "development-validator-1",
                                          "vector-worker", "localnet-faucet")]


def genesis_cases():
    base = Build()
    base_manifest = base.manifest()
    base_genesis = genesis(base_manifest, base.creator)
    pins = base.pins(base_manifest, TEST_KEYS)
    cases = []

    def case(name, data, expect, note="", **override):
        entry = {"name": name, "hex": data.hex(), "expected": expect}
        if override:
            entry["pins"] = override
        if note:
            entry["note"] = note
        cases.append(entry)

    case("approved", base_genesis, "ACCEPTED")
    case("other-chain-pin", base_genesis, "WRONG_NETWORK", "pinned for another chain",
         chain_id="other-chain")
    case("other-time-pin", base_genesis, "WRONG_NETWORK", "backdated launch time",
         genesis_time=O - 1)
    case("other-rule-pin", base_genesis, "WRONG_NETWORK", "another rule hash",
         rule_hash=label("other-rules").hex())
    # A different creator key signs its own consistent manifest correctly.
    other = Build(creator=Key("substitute-creator"))
    other_manifest = other.manifest()
    case("substituted-creator", genesis(other_manifest, other.creator), "SUBSTITUTED",
         "valid signature under a key other than the pinned one")
    # The author changes an operating address after approval.
    changed_ops = list(base.operators)
    changed_ops[0] = Operator(0, operating=label("operating-replaced"))
    changed = Build(operators=changed_ops)
    changed_manifest = changed.manifest()
    case("changed-after-approval", genesis(changed_manifest, changed.creator), "UNPINNED",
         "every signature is valid but the approved digest differs")
    case("creator-signature-other-key", genesis(base_manifest, Key("substitute-creator")),
         "BAD_SIGNATURE")
    bad_owner = base.manifest(records=base.records({3: {"bad_owner": True}}))
    case("bad-owner-signature", genesis(bad_owner, base.creator), "BAD_SIGNATURE",
         manifest_digest=H("FUND/MANIFEST", bad_owner).hex())
    bad_pop = base.manifest(records=base.records({5: {"bad_possession": True}}))
    case("bad-proof-of-possession", genesis(bad_pop, base.creator), "BAD_SIGNATURE",
         manifest_digest=H("FUND/MANIFEST", bad_pop).hex())
    other_terms = terms(base.net, base.creator.public, label("another-review"))
    unbound = base.manifest(records=base.records({2: {"digest": H("FUND/TERMS", other_terms)}}))
    case("operator-signed-other-terms", genesis(unbound, base.creator), "UNBOUND",
         manifest_digest=H("FUND/MANIFEST", unbound).hex())
    case("review-missing-operator", base_genesis, "UNAPPROVED",
         "the independent review omits one approved owner",
         review=pins["review"][1:])
    case("review-other-control", base_genesis, "UNAPPROVED",
         "the review assigns another control entity",
         review=[pins["review"][0][:1] + [label("other-control").hex()]] + pins["review"][1:])

    def reviewed(name, note, review, operators=None):
        build = Build(operators=operators, review=review)
        data = build.manifest()
        case(name, genesis(data, build.creator), "UNAPPROVED", note,
             **{k: v for k, v in build.pins(data, TEST_KEYS).items() if k != "test_keys"})

    entries = [(op.owner.public, op.control) for op in base.operators]
    reviewed("operator-not-reviewed", "the pinned review approves an outsider instead",
             [(Key("outsider").public, label("outsider-control"))] + entries[1:])
    reviewed("operator-other-control", "the review saw another control entity",
             [(entries[0][0], label("reviewed-control"))] + entries[1:])

    def variant(name, expect, note, mutate):
        ops = [Operator(i) for i in range(24)]
        creator = Key("creator")
        creator_control = label("creator-control")
        extra = mutate(ops, creator) or {}
        build = Build(operators=ops, creator=extra.get("creator", creator),
                      creator_control=extra.get("creator_control", creator_control))
        data = build.manifest()
        case(name, genesis(data, build.creator), expect, note,
             **{k: v for k, v in build.pins(data, TEST_KEYS).items() if k != "test_keys"})

    def test_key(ops, creator):
        ops[4] = Operator(4, consensus=Key("vector-worker"))
    variant("test-consensus-key", "TEST_KEY", "a consensus key from the published test registry",
            test_key)

    def test_creator(ops, creator):
        return {"creator": Key("localnet-faucet")}
    variant("test-creator-key", "TEST_KEY", "the creator uses a published test key", test_creator)

    def creator_operator(ops, creator):
        ops[6] = Operator(6, owner=creator)
    variant("creator-as-operator", "ALIASED", "the creator key owns a founding slot",
            creator_operator)

    def creator_account(ops, creator):
        ops[7] = Operator(7, payout=account(creator.public))
    variant("creator-payout", "ALIASED", "an operator pays out to the creator beneficiary",
            creator_account)

    def shared_account(ops, creator):
        ops[8] = Operator(8, payout=ops[9].operating)
    variant("shared-account", "ALIASED", "one operator's payout is another's operating account",
            shared_account)

    def shared_control(ops, creator):
        ops[10] = Operator(10, control=ops[11].control)
    variant("shared-control", "ALIASED", "two operators under one control entity",
            shared_control)

    def affiliated(ops, creator):
        return {"creator_control": ops[12].control}
    variant("creator-affiliate", "ALIASED", "an operator shares the creator's control entity",
            affiliated)

    def shared_consensus(ops, creator):
        ops[13] = Operator(13, consensus=ops[14].consensus)
    variant("shared-consensus-key", "ALIASED", "two operators share a consensus key",
            shared_consensus)

    def cross_role(ops, creator):
        ops[15] = Operator(15, consensus=ops[16].owner)
    variant("owner-as-consensus", "ALIASED", "one operator's consensus key owns another slot",
            cross_role)

    # Malformed documents pinned at their own digest.
    def malformed(name, data, note):
        case(name, genesis(data, base.creator), "MALFORMED", note,
             manifest_digest=H("FUND/MANIFEST", data).hex())

    lots = derived_lots(base.net, base.creator.public, base.operators)
    malformed("extra-lot", base.manifest(lots=lots + [lots[-1]]), "a 52nd lot")
    malformed("missing-lot", base.manifest(lots=lots[:-1]), "50 lots")
    moved = list(lots)
    moved[3] = moved[3][:33] + u64(REFERENCE["stake_per_operator"] - 1) + moved[3][41:]
    moved[4] = moved[4][:33] + u64(REFERENCE["liquid_per_operator"] + 1) + moved[4][41:]
    malformed("one-unit-moved", base.manifest(lots=moved), "stake to liquid inside one operator")
    owned = list(lots)
    owned[0] = lot(base.net, 1, label("reserve-owner"), bytes(32), REFERENCE["protection_reserve"])
    malformed("reserve-with-owner", base.manifest(lots=owned), "a reserve with an owner")
    reordered = list(lots)
    reordered[3], reordered[5] = reordered[5], reordered[3]
    malformed("reordered-lots", base.manifest(lots=reordered), "lots out of canonical order")
    duplicate = list(base.operators)
    duplicate[1] = Operator(1, owner=duplicate[0].owner)
    dup = Build(operators=duplicate)
    malformed("duplicate-owner", dup.manifest(), "two operators with one owner key")
    for name, override, note in (
            ("installments-7299", {"installments": 7299}, "a shorter schedule"),
            ("lock-three-years", {"lock_seconds": 3 * Y}, "a shorter lock"),
            ("cadence-six", {"cadence": 6}, "another cadence"),
            ("twenty-five-operators", {"operators": 25, "stake_per_operator": 4_790_400_000_000,
                                       "liquid_per_operator": 9_600_000_000},
             "an exact split for the wrong count"),
            ("larger-grant", {"creator_grant": 120_000_000_000_001,
                              "protection_reserve": 1_199_999_999_999_999},
             "a compensating change between rows"),
            ("beneficiary-not-derived", {"beneficiary": label("someone-else")},
             "a beneficiary not derived from the creator key"),
            ("protocol-version-two", {"protocol_version": 2}, "another protocol version")):
        changed_terms = Build(terms_override=override)
        malformed(name, changed_terms.manifest(), note)
    return base, base_genesis, pins, cases


# --- books after genesis ----------------------------------------------------------

def post(genesis_id, net):
    return text(net.chain) + genesis_id + net.rule


def clock(g, net, height, paid, *, time=None, progress=None, last=None, released=None):
    progress = T * height if progress is None else progress
    return (prefix(5) + post(g, net) + u64(height) + i64(O + T * height if time is None else time)
            + u64(progress) + u64(day(progress) if last is None else last) + u16(paid)
            + u64(limit(REFERENCE["creator_grant"], paid) if released is None else released))


def coverage(g, net, height, installment, weights, roots, *, day_=None, total=None, epochs=None,
             covered=None):
    e = (height - 1) // L
    pe, ce = epochs or (e - 1, e)
    nt = limit(REFERENCE["creator_grant"], installment) if total is None else total
    flag = int(4 * nt <= min(weights)) if covered is None else covered
    return (prefix(6) + post(g, net) + u64(height) + u64(day(T * height) if day_ is None else day_)
            + u16(installment) + u64(nt) + u64(pe) + u64(weights[0]) + u64(ce) + u64(weights[1])
            + roots[0] + roots[1] + u8(flag))


def release(g, net, kind, height, source, index, amount, beneficiary, evidence, *, new_lot=None):
    lot_id = new_lot or H("FUND/RELEASE-LOT", g + source + u8(kind) + u64(index))
    return (prefix(7) + post(g, net) + u8(kind) + u64(height) + source + u64(index)
            + u64(amount) + beneficiary + lot_id + evidence)


def reservation(g, net, category, height, year, first, last, *, amount=None):
    auth = H("FUND/AUTHORIZATION", text(net.chain) + g + net.rule + u8(category) + u32(year)
             + u32(first) + u32(last))
    value = window(category, year, first, last) if amount is None else amount
    return (prefix(8) + post(g, net) + u8(category) + u64(height) + u32(year) + u32(first)
            + u32(last) + u64(value) + auth), auth


def aggregate(g, net, category, epoch, year):
    return H("FUND/AGGREGATE", text(net.chain) + g + net.rule + u8(category) + u64(epoch)
             + u32(year))


def debit(g, net, category, credit, height, payment, remaining, sources, *, debit_=None,
          mint=None, lot_id=None):
    p = min(payment, remaining) if debit_ is None else debit_
    m = (payment - p) % 2 ** 64 if mint is None else mint
    lot_id = lot_id or H("FUND/PAYMENT-LOT", g + credit + u8(category) + u64(height))
    return (prefix(9) + post(g, net) + u8(category) + credit + u64(height) + u64(payment)
            + u64(remaining) + u64(p) + u64(m)
            + struct_list([a + u64(v) for a, v in sources]) + lot_id)


def slash(g, net, height, lot, amount, evidence):
    return prefix(10) + post(g, net) + u64(height) + lot + u64(amount) + evidence


class Books:
    def __init__(self, name, description, context):
        self.name, self.description, self.context, self.steps = name, description, context, []

    def add(self, data, expect="ACCEPTED", note=""):
        self.steps.append((data, expect, note))
        return data

    def json(self):
        transcript = H("FUND/TRANSCRIPT")
        steps = []
        for data, expect, note in self.steps:
            assert expect in CODES
            ident = H("FUND/REJECTED", data) if expect == "MALFORMED" else record_id(data)
            transcript = H("FUND/TRANSCRIPT", transcript + u8(CODES.index(expect)) + ident)
            entry = {"hex": data.hex(), "expect": expect}
            if note:
                entry["note"] = note
            steps.append(entry)
        return {"name": self.name, "description": self.description, "context": self.context,
                "steps": steps, "transcript": transcript.hex()}


def books_cases(base, base_genesis, pins):
    g = record_id(base_genesis)
    net = base.net
    grant = REFERENCE["creator_grant"]
    lots = derived_lots(net, base.creator.public, base.operators)
    lot_ids = [lt[:32] for lt in lots]
    creator_lot, creator_account = lot_ids[2], account(base.creator.public)
    ops = sorted(base.operators, key=lambda o: o.vid)
    stake0, stake1 = lot_ids[3], lot_ids[5]
    owner0, owner1 = account(ops[0].owner.public), account(ops[1].owner.public)
    h0 = LOCK // T                       # progress reaches the end of the lock
    b1, b2, b3, b4 = (h0 + n * L for n in (1, 2, 3, 4))
    full = 119_760_000_000_000
    roots = {e: label(f"set-root-{e}") for e in range(1458, 1465)}
    weights = {e: full for e in roots}
    weights[1461] = 4 * limit(grant, 2) - 1   # one raw unit short for installment 2
    epochs = {str(e): [weights[e], roots[e].hex()] for e in roots}

    def wr(h):
        e = (h - 1) // L
        return [weights[e - 1], weights[e]], [roots[e - 1], roots[e]]

    def context(checkpoint):
        return {"genesis": base_genesis.hex(), "pins": pins, "origin": O, "spacing": T,
                "checkpoint": checkpoint, "epochs": epochs}

    # Starting from the verified genesis.
    start = Books("from-genesis", "Books opened at the verified genesis: the creator can only "
                  "wait, and no pre-genesis record or rebuilt genesis is admitted.", context(None))
    first = start.add(clock(g, net, 1, 0))
    start.add(first, "DUPLICATE")
    start.add(clock(g, net, 1, 0, time=O + 6), "INCONSISTENT", "not at a later height")
    start.add(clock(g, net, 2, 0, time=O + 11), "INCONSISTENT", "not the header time")
    start.add(release(g, net, 2, 2, stake0, 1, 1, owner0, record_id(first)), "PREMATURE",
              "day zero of the lock")
    start.add(release(g, net, 1, 2, creator_lot, 1, limit(grant, 1), creator_account,
                      record_id(first)), "UNKNOWN_REFERENCE", "no coverage test at height 2")
    start.add(coverage(g, net, 2, 1, [full, full], [roots[1460], roots[1461]], epochs=(0, 1)),
              "PREMATURE", "not a day boundary")
    start.add(base_genesis, "CONFLICT", "a second genesis")
    start.add(base.terms, "CONFLICT", "terms after genesis")
    start.add(base.records()[0], "CONFLICT", "an operator record after genesis")
    start.add(clock(label("other-genesis"), net, 2, 0), "WRONG_NETWORK", "another genesis ID")
    start.add(clock(g, Network(rule=label("other-rules")), 2, 0), "WRONG_NETWORK",
              "another rule hash")
    start.add(clock(g, net, 2, 0)[:-1], "MALFORMED", "truncated")
    start.add(clock(g, net, 2, 0))

    checkpoint = {"clock": clock(g, net, h0, 0).hex(),
                  "reserves": [REFERENCE["protection_reserve"], REFERENCE["validator_reserve"]],
                  "lots": {stake1.hex(): [0, 4_989_999_999_900, 0]}}
    books = Books("vesting-and-withdrawals", "From an authenticated checkpoint at the end of the "
                  "four-year lock: daily coverage tests, creator installments, failed tests that "
                  "consume their day and bootstrap withdrawals.", context(checkpoint))
    c_mid = books.add(clock(g, net, h0 + 1, 0))
    books.add(release(g, net, 2, h0 + 2, stake0, 1, 1, owner0, record_id(c_mid)), "PREMATURE",
              "day zero is still locked")
    books.add(coverage(g, net, h0 + 5, 1, *wr(b1)), "PREMATURE", "not a day boundary")
    books.add(coverage(g, net, b2, 1, *wr(b2)), "PREMATURE", "a boundary after the next one")
    books.add(clock(g, net, b1 + 1, 0), "INCONSISTENT", "no coverage test at the boundary")
    books.add(coverage(g, net, b1, 2, *wr(b1)), "INCONSISTENT", "not the next installment")
    books.add(coverage(g, net, b1, 1, wr(b1)[0], [roots[1459], roots[1462]]), "INCONSISTENT",
              "another set root")
    books.add(coverage(g, net, b1, 1, [full, full - 1], wr(b1)[1]), "INCONSISTENT",
              "another frozen weight")
    cov1 = books.add(coverage(g, net, b1, 1, *wr(b1)))
    books.add(coverage(g, net, b1, 1, *wr(b1), total=limit(grant, 1) + 1), "CONFLICT",
              "a second test at one height")
    books.add(release(g, net, 1, b1, creator_lot, 1, limit(grant, 1), creator_account,
                      record_id(c_mid)), "UNKNOWN_REFERENCE", "evidence is not the test")
    books.add(release(g, net, 1, b1, creator_lot, 1, limit(grant, 1), label("thief"),
                      record_id(cov1)), "SUBSTITUTED", "another beneficiary")
    books.add(release(g, net, 1, b1, lot_ids[0], 1, limit(grant, 1), creator_account,
                      record_id(cov1)), "SUBSTITUTED", "a reserve as the source")
    books.add(release(g, net, 1, b1, creator_lot, 1, limit(grant, 1) + 1, creator_account,
                      record_id(cov1)), "INCONSISTENT", "one raw unit too much")
    books.add(release(g, net, 1, b1, creator_lot, 2, limit(grant, 2), creator_account,
                      record_id(cov1)), "INCONSISTENT", "skips installment 1")
    rel1 = books.add(release(g, net, 1, b1, creator_lot, 1, limit(grant, 1), creator_account,
                             record_id(cov1)))
    books.add(rel1, "DUPLICATE", "identical retry")
    books.add(clock(g, net, b1, 0), "INCONSISTENT", "the paid installment is missing")
    c1 = books.add(clock(g, net, b1, 1))
    books.add(coverage(g, net, b1, 1, *wr(b1), total=limit(grant, 1) + 2), "REPLAYED",
              "the day is settled")
    books.add(release(g, net, 2, b1 + 3, creator_lot, 1, 1, creator_account, record_id(c1)),
              "UNKNOWN_REFERENCE", "the grant is not a founding stake")
    books.add(release(g, net, 2, b1 + 3, stake0, 1, 683_561_643, label("not-owner"),
                      record_id(c1)), "SUBSTITUTED", "another beneficiary")
    books.add(release(g, net, 2, b1 + 3, stake0, 1, 683_561_643, owner0, record_id(c_mid)),
              "UNKNOWN_REFERENCE", "evidence is not the last clock")
    books.add(release(g, net, 2, b1 + 3, stake0, 1, 683_561_644, owner0, record_id(c1)),
              "INCONSISTENT", "above the first day's limit")
    books.add(release(g, net, 2, b1 - 1, stake0, 1, 683_561_643, owner0, record_id(c1)),
              "INCONSISTENT", "before its evidence")
    books.add(release(g, net, 2, b1 + 3, stake0, 2, 1, owner0, record_id(c1)), "INCONSISTENT",
              "skips sequence number 1")
    books.add(release(g, net, 2, b1 + 3, stake0, 1, 683_561_643, owner0, record_id(c1)))
    books.add(release(g, net, 2, b1 + 4, stake0, 1, 1, owner0, record_id(c1)), "REPLAYED",
              "sequence number 1 again")
    books.add(release(g, net, 2, b1 + 4, stake0, 2, 1, owner0, record_id(c1)), "INCONSISTENT",
              "nothing more until the next day")
    books.add(release(g, net, 2, b1 + 4, stake1, 1, 101, owner1, record_id(c1)), "INCONSISTENT",
              "slashes leave 100 raw units")
    books.add(release(g, net, 2, b1 + 4, stake1, 1, 100, owner1, record_id(c1)))
    evidence0 = label("slash-evidence-0")
    books.add(slash(g, net, b1 + 5, stake1, 1, evidence0), "INCONSISTENT",
              "slashes and withdrawals leave nothing restricted")
    books.add(slash(g, net, b1 + 5, creator_lot, 1, evidence0), "UNKNOWN_REFERENCE",
              "the grant is not a founding stake")
    books.add(slash(g, net, b1 + 5, stake0, 4_990_000_000_000 - 683_561_643 + 1, evidence0),
              "INCONSISTENT", "one raw unit beyond the restricted remainder")
    books.add(slash(g, net, b1 + 5, stake0, 1_000_000_000, evidence0))
    books.add(slash(g, net, b1 + 6, stake0, 1, evidence0), "REPLAYED",
              "the evidence burns once")
    cov2 = books.add(coverage(g, net, b2, 2, *wr(b2)))
    books.add(release(g, net, 1, b2, creator_lot, 2, limit(grant, 2) - limit(grant, 1),
                      creator_account, record_id(cov2)), "PREMATURE",
              "the frozen weight is one raw unit short")
    c2 = books.add(clock(g, net, b2, 1))
    books.add(release(g, net, 2, b2 + 1, stake0, 2, 683_561_644, owner0, record_id(c2)))
    books.add(clock(g, net, b4, 1), "INCONSISTENT", "skips a day boundary")
    books.add(coverage(g, net, b3, 2, *wr(b3)))
    books.add(clock(g, net, b3, 1, time=O + T * b3 + 1), "INCONSISTENT", "not the header time")
    books.add(clock(g, net, b3, 2), "INCONSISTENT", "the failed test paid nothing")
    books.add(clock(g, net, b3, 1))
    cov4 = books.add(coverage(g, net, b4, 2, *wr(b4)))
    books.add(release(g, net, 1, b4, creator_lot, 1, limit(grant, 1), creator_account,
                      record_id(cov4)), "REPLAYED", "installment 1 again")
    books.add(release(g, net, 1, b4, creator_lot, 2, limit(grant, 2) - limit(grant, 1),
                      creator_account, record_id(cov4)))
    books.add(clock(g, net, b4, 2))
    books.add(base_genesis, "CONFLICT", "a rebuilt genesis creates no second entitlement")
    books.add(clock(g, Network(chain="other-chain"), b4 + 1, 2), "WRONG_NETWORK")

    small = dict(checkpoint, reserves=[7, REFERENCE["validator_reserve"]], lots={})
    source = Books("reservations-and-debits", "Reservations by interval and reserve debits with "
                   "fresh issuance only for the uncovered part.", context(small))
    res1, auth1 = reservation(g, net, 1, 10, 1, 0, 60)
    res2, auth2 = reservation(g, net, 1, 10, 1, 60, 120)
    source.add(res1)
    source.add(res1, "DUPLICATE")
    source.add(res2)
    source.add(reservation(g, net, 1, 11, 1, 60, 180)[0], "CONFLICT", "an overlapping interval")
    source.add(reservation(g, net, 1, 11, 1, 0, 120)[0], "CONFLICT", "a containing interval")
    source.add(reservation(g, net, 1, 11, 2, 0, 60)[0], "ACCEPTED", "the same offsets in year 2")
    tres1, tauth1 = reservation(g, net, 3, 1, 1, 0, 5)
    source.add(tres1)
    source.add(reservation(g, net, 3, 2, 1, 5, 10)[0])
    vres1, vauth1 = reservation(g, net, 2, 1, 1, 0, 5)
    source.add(vres1)
    source.add(reservation(g, net, 2, 2, 1, 5, 10)[0])
    source.add(reservation(g, net, 2, 3, 1, 8, 13)[0], "CONFLICT", "an overlapping duty")
    source.add(reservation(g, net, 2, 17281, 1, 10, 15)[0], "ACCEPTED", "a duty of epoch 1")
    epoch0, epoch1 = aggregate(g, net, 2, 0, 1), aggregate(g, net, 2, 1, 1)
    treasury1 = aggregate(g, net, 3, 0, 1)
    credit_a, credit_b = label("credit-a"), label("credit-b")
    source.add(debit(g, net, 1, credit_a, 100, 10, 8, [(auth1, 10)]), "INCONSISTENT",
               "remaining principal differs from the books")
    source.add(debit(g, net, 1, credit_a, 100, 10, 7, [(label("unknown"), 10)]),
               "UNKNOWN_REFERENCE", "the source is not a reservation")
    source.add(debit(g, net, 1, credit_a, 100, 10, 7, [(tauth1, 10)]), "UNKNOWN_REFERENCE",
               "a treasury reservation cannot fund protection")
    source.add(debit(g, net, 1, credit_a, 100, 10, 7, [(treasury1, 10)]), "UNKNOWN_REFERENCE",
               "an aggregate cannot fund protection")
    source.add(debit(g, net, 1, credit_a, 100, 68_493_151, 7, [(auth1, 68_493_151)]),
               "INCONSISTENT", "one raw unit beyond the first minute")
    first_debit = source.add(debit(g, net, 1, credit_a, 100, 10, 7, [(auth1, 6), (auth2, 4)]))
    source.add(first_debit, "DUPLICATE")
    source.add(debit(g, net, 1, credit_a, 101, 5, 0, [(auth2, 5)]), "REPLAYED",
               "the credit was already debited")
    source.add(debit(g, net, 1, credit_b, 101, 68_493_146, 0,
                     [(auth1, 68_493_145), (auth2, 1)]), "INCONSISTENT",
               "the first minute has 68,493,144 left")
    source.add(debit(g, net, 1, credit_b, 101, 68_493_144, 0, [(auth1, 68_493_144)]))
    milestone = label("treasury-milestone")
    source.add(debit(g, net, 3, milestone, 102, 1_141_552, 0, [(tauth1, 1_141_552)]),
               "UNKNOWN_REFERENCE", "treasury draws on the year's aggregate")
    source.add(debit(g, net, 3, milestone, 102, 2_283_106, 0, [(treasury1, 2_283_106)]),
               "INCONSISTENT", "two transitions of room hold 2,283,105")
    source.add(debit(g, net, 3, milestone, 102, 2_283_105, 0, [(treasury1, 2_283_105)]))
    duty = label("duty-credit")
    source.add(debit(g, net, 2, duty, 103, 4_566_210, 960_000_000_000_000,
                     [(vauth1, 4_566_210)]), "UNKNOWN_REFERENCE",
               "a validator credit draws on its epoch aggregate")
    source.add(debit(g, net, 2, duty, 103, 9_132_420, 959_999_999_999_999,
                     [(epoch0, 9_132_420)]), "INCONSISTENT", "a stale validator reserve")
    source.add(debit(g, net, 2, duty, 103, 9_132_420, 960_000_000_000_000,
                     [(epoch0, 9_132_420)]))
    source.add(debit(g, net, 2, label("duty-credit-2"), 104, 1, 959_999_990_867_580,
                     [(epoch0, 1)]), "INCONSISTENT", "the epoch 0 duties are spent")
    source.add(debit(g, net, 2, label("duty-credit-3"), 104, 1, 959_999_990_867_580,
                     [(aggregate(g, net, 2, 2, 1), 1)]), "UNKNOWN_REFERENCE",
               "an epoch without duties")
    source.add(debit(g, net, 2, label("duty-credit-4"), 17282, 4_566_211, 959_999_990_867_580,
                     [(epoch1, 4_566_211)]), "INCONSISTENT", "one raw unit beyond epoch 1")
    source.add(debit(g, net, 2, label("duty-credit-4"), 17282, 4_566_210, 959_999_990_867_580,
                     [(epoch1, 4_566_210)]))
    return [start.json(), books.json(), source.json()], g


# --- codec vectors -------------------------------------------------------------------

def codec_vectors(base, base_genesis, books):
    valid = {}
    terms_bytes = base.terms
    records = base.records()
    manifest_bytes = base.manifest()
    for data in [terms_bytes, records[0], manifest_bytes, base_genesis]:
        valid.setdefault(int.from_bytes(data[6:8], "big"), data)
    for scenario in books:
        for step in scenario["steps"]:
            data = bytes.fromhex(step["hex"])
            if step["expect"] == "ACCEPTED":
                valid.setdefault(int.from_bytes(data[6:8], "big"), data)
    assert sorted(valid) == list(range(1, 11))
    vectors = [{"name": NAMES[k].lower(), "hex": v.hex(), "valid": True, "id": record_id(v).hex()}
               for k, v in sorted(valid.items())]
    bad = []

    def add(name, data, reason):
        bad.append({"name": name, "hex": bytes(data).hex(), "valid": False, "reason": reason})

    for k, v in sorted(valid.items()):
        add(NAMES[k].lower() + "-truncated", v[:-1], "truncated")
        add(NAMES[k].lower() + "-trailing", v + b"\0", "trailing byte")
    add("protection-prefix", b"NODO" + u16(0x5001) + terms_bytes[6:], "protection profile 1")
    add("v1-prefix", b"NODO" + u16(1) + terms_bytes[6:], "V1")
    add("unknown-kind", terms_bytes[:6] + u16(11) + terms_bytes[8:], "kind 11")
    g = record_id(base_genesis)
    net = base.net
    add("terms-test-zero-review", terms(net, base.creator.public, bytes(32)), "zero review root")
    add("operator-same-keys", Operator(0, consensus=Key("operator-owner-0")).record(
        net, terms_bytes), "owner and consensus keys are equal")
    add("clock-progress", clock(g, net, 100, 0, progress=499), "progress is not five per height")
    add("clock-paid-before-lock", clock(g, net, 100, 1), "installment during the lock")
    add("clock-last-day", clock(g, net, 25_246_080, 1, last=2), "last day not derived")
    add("coverage-flag", coverage(g, net, 25_246_080, 1, [10, 10], [label("a"), label("b")])[:-1]
        + u8(1), "covered flag disagrees with the weights")
    add("coverage-epochs", coverage(g, net, 25_246_080, 1, [10**15, 10**15],
                                    [label("a"), label("b")], epochs=(1459, 1461)),
        "epochs not consecutive")
    add("coverage-installment", coverage(g, net, 25_246_080, 7301, [10**15, 10**15],
                                         [label("a"), label("b")], total=1), "installment 7301")
    add("release-lot", release(g, net, 1, 5, label("src"), 1, 5, label("b"), label("e"))[:-64]
        + label("other-lot") + label("e"), "new lot not derived")
    add("release-kind", b"".join([release(g, net, 3, 5, label("src"), 1, 5, label("b"),
                                          label("e"))]), "release kind 3")
    add("release-zero", release(g, net, 2, 5, label("src"), 1, 0, label("b"), label("e")),
        "zero amount")
    add("reservation-amount", reservation(g, net, 1, 1, 1, 0, 60, amount=68_493_151)[0],
        "amount differs from the window")
    add("reservation-empty", reservation(g, net, 1, 1, 1, 60, 60)[0], "empty interval")
    add("reservation-beyond-year", reservation(g, net, 1, 1, 1, 0, Y + 60, amount=0)[0],
        "interval beyond the year")
    add("reservation-year-zero", reservation(g, net, 1, 1, 0, 0, 60, amount=0)[0], "year 0")
    add("reservation-unaligned", reservation(g, net, 1, 1, 1, 30, 90)[0],
        "protection reserves whole minutes")
    add("reservation-long-duty", reservation(g, net, 2, 1, 1, 0, 6)[0],
        "a validator duty covers at most one five-second height")
    add("reservation-long-treasury", reservation(g, net, 3, 1, 1, 0, 6)[0],
        "treasury room advances at most five seconds per transition")
    add("reservation-height-zero", reservation(g, net, 2, 0, 1, 0, 5)[0], "height zero")
    add("debit-split", debit(g, net, 1, label("c"), 5, 10, 7, [(label("s"), 10)], debit_=6,
                             mint=4), "reserve debit is not min(payment, remaining)")
    add("debit-sum", debit(g, net, 1, label("c"), 5, 10, 70, [(label("s"), 9)]),
        "sources do not sum to the payment")
    add("debit-overflow", debit(g, net, 1, label("c"), 5, 2 ** 63, 0, [(label("s"), 2 ** 63)]),
        "payment above 2^63-1")
    add("debit-source-overflow", debit(g, net, 1, label("c"), 5, 10, 70,
                                       [(label("s"), 2 ** 63 - 1), (label("t"), 2 ** 63 - 1),
                                        (label("u"), 12)]),
        "sources sum to 2^64 + 10, which wraps to the payment in 64 bits")
    add("debit-source-amount", debit(g, net, 1, label("c"), 5, 10, 70,
                                     [(label("s"), 2 ** 64 - 1), (label("t"), 11)]),
        "a source above 2^63-1")
    add("debit-treasury-reserve", debit(g, net, 3, label("c"), 5, 10, 7, [(label("s"), 10)]),
        "treasury has no reserve")
    add("debit-duplicate-source", debit(g, net, 1, label("c"), 5, 10, 70,
                                        [(label("s"), 5), (label("s"), 5)]),
        "duplicate source")
    add("debit-no-sources", debit(g, net, 1, label("c"), 5, 0, 70, []), "no source")
    add("debit-101-sources", debit(g, net, 1, label("c"), 5, 101, 70,
                                   [(label(f"s{i}"), 1) for i in range(101)]), "101 sources")
    add("debit-lot", debit(g, net, 1, label("c"), 5, 10, 70, [(label("s"), 10)],
                           lot_id=label("other-lot")), "payment lot not derived")
    add("debit-zero-source", debit(g, net, 1, label("c"), 5, 10, 70,
                                   [(label("s"), 10), (label("t"), 0)]), "zero source amount")
    add("release-index-7301", release(g, net, 1, 5, label("src"), 7301, 5, label("b"),
                                      label("e")), "creator index 7301")
    add("release-zero-evidence", release(g, net, 2, 5, label("src"), 1, 5, label("b"),
                                         bytes(32)), "zero evidence")
    add("clock-released", clock(g, net, 25_246_080, 1, released=16_438_356_165),
        "released total not derived from the paid count")
    add("clock-time", clock(g, net, 1, 0, time=0), "time not positive")
    add("kind-zero", terms_bytes[:6] + u16(0) + terms_bytes[8:], "kind 0")
    add("slash-zero-amount", slash(g, net, 5, label("lot"), 0, label("e")), "zero amount")
    add("slash-height-zero", slash(g, net, 0, label("lot"), 5, label("e")), "height zero")
    add("slash-zero-evidence", slash(g, net, 5, label("lot"), 5, bytes(32)), "zero evidence")
    add("slash-overflow", slash(g, net, 5, label("lot"), 2 ** 63, label("e")),
        "amount above 2^63-1")
    add("terms-chain-uppercase", terms(Network(chain="Nodo"), base.creator.public,
                                       label("review")), "chain ID outside a-z, 0-9, - and _")
    add("genesis-bad-manifest", prefix(4) + blob(manifest_bytes[:-1])
        + base.creator.sign("FUND/SIGN/GENESIS/CREATOR", manifest_bytes[:-1]),
        "a truncated manifest")
    return vectors + bad


def capacity(g):
    """Largest encodings, with a 64-byte chain ID and 100 sources, and the per-block load."""
    net = Network(chain="c" * 64)
    build = Build(net=net)
    manifest_bytes = build.manifest()
    samples = {
        "TERMS": build.terms,
        "OPERATOR": build.records()[0],
        "MANIFEST": manifest_bytes,
        "GENESIS": genesis(manifest_bytes, build.creator),
        "CLOCK": clock(g, net, 25_246_080, 1),
        "COVERAGE": coverage(g, net, 25_246_080, 1, [10 ** 15, 10 ** 15],
                             [label("a"), label("b")]),
        "RELEASE": release(g, net, 1, 25_246_080, label("src"), 1, 5, label("b"), label("e")),
        "RESERVATION": reservation(g, net, 1, 1, 1, 0, 60)[0],
        "DEBIT": debit(g, net, 1, label("c"), 5, 100, 70,
                       [(label(f"s{i}"), 1) for i in range(100)]),
        "SLASH": slash(g, net, 25_246_080, label("lot"), 1, label("e")),
    }
    rows = [["CLOCK", "CLOCK", 1], ["COVERAGE", "COVERAGE", 1],
            ["creator installment", "RELEASE", 1], ["protection debit", "DEBIT", 64],
            ["validator debit", "DEBIT", 1], ["treasury debit", "DEBIT", 1],
            ["reservation", "RESERVATION", 6]]
    funding = sum(count * len(samples[kind]) for _, kind, count in rows)
    records = sum(count for _, _, count in rows)
    framed = funding + 4 * records
    return {"samples": {k: v.hex() for k, v in samples.items()},
            "sizes": {k: len(v) for k, v in samples.items()},
            "per_block": rows, "records": records, "framed_bytes": framed,
            "body_bytes_1_21": 936_482, "body_limit": 1_048_576,
            "receipt_bytes_1_21": 1_030_098, "receipt_limit": 2_096_313,
            "units_1_21": 11_538_750, "units_per_record": 8192, "units_limit": 16_777_216}


def encoders(base):
    ops = sorted(base.operators, key=lambda o: o.vid)
    records = base.records()
    return {"terms": dict(REFERENCE, chain_id=base.net.chain, genesis_time=base.net.time,
                          rule_hash=base.net.rule.hex(), creator_key=base.creator.public.hex(),
                          review_root=review_root(base.review, base.creator_control).hex()),
            "operators": [{"owner_key": op.owner.public.hex(),
                           "consensus_key": op.consensus.public.hex(),
                           "operating_account": op.operating.hex(),
                           "payout_account": op.payout.hex(), "control": op.control.hex(),
                           "owner_signature": rec[-128:-64].hex(),
                           "possession_signature": rec[-64:].hex()}
                          for op, rec in zip(ops, records)],
            "terms_hex": base.terms.hex(), "manifest_hex": base.manifest().hex()}


def make():
    base, base_genesis, pins, cases = genesis_cases()
    books, g = books_cases(base, base_genesis, pins)
    return {"description": "Roadmap 2.15 genesis and funding evidence. Synthetic test keys, "
                           "chains and amounts only. No allocation or payment authority.",
            "codes": CODES, "genesis_id": g.hex(), "pins": pins, "genesis": cases,
            "codec": codec_vectors(base, base_genesis, books), "encoders": encoders(base),
            "capacity": capacity(g),
            "books": books}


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
