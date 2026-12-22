#!/usr/bin/env python3
"""Generate the roadmap 2.14 protection evidence vectors; requires `cryptography`.

This writer encodes and signs synthetic successor records and states the
expected admission decision of every step by hand. It contains no admission
gate. scripts/verify_protection_evidence_vectors.py and the C++ tests decide
the same inputs independently and must reproduce every expectation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/spec/protection-evidence-vectors.json"

O = 1_900_000_000
SPACING = 5
Q, HOUR, G = 60, 3600, 120
NAMES = {1: "ENROLLMENT", 2: "SESSION-REQUEST", 3: "SESSION-START",
         4: "SESSION-STOP", 5: "ASSIGNMENT", 6: "CHALLENGE", 7: "SEAL",
         8: "DELIVERY", 9: "COVERAGE", 10: "DISPUTE", 11: "OUTCOME",
         12: "SUMMARY", 13: "CREDIT", 14: "PAUSE", 15: "PACKAGE",
         16: "BINDING", 17: "HANDOVER", 18: "RECOVERY"}
CODES = ["ACCEPTED", "DUPLICATE", "MALFORMED", "WRONG_NETWORK", "UNKNOWN_RULES",
         "WRONG_PROFILE", "INACTIVE", "UNKNOWN_REFERENCE", "BINDING_MISMATCH",
         "STALE", "OUTSIDE_WINDOW", "REPLAYED", "CONFLICT", "CONSUMED", "LIMIT",
         "PAUSED", "PREMATURE", "INCONSISTENT", "BAD_SIGNATURE"]
CUSTODY, REPAIR, AUDIT, EXECUTION, SAMPLE = 1, 2, 3, 4, 5
WEIGHTS = {CUSTODY: 10, REPAIR: 20, AUDIT: 5, EXECUTION: 15, SAMPLE: 2}
GENESIS_RAW = 2_400_000_000_000_000
YEAR = 31_536_000
D = 100


# --- primitives -------------------------------------------------------------

def H(domain: str, data: bytes = b"") -> bytes:
    return hashlib.sha256(b"NODO/V1/" + domain.encode("ascii") + b"\0" + data).digest()


def u8(v): return v.to_bytes(1, "big")
def u16(v): return v.to_bytes(2, "big")
def u32(v): return v.to_bytes(4, "big")
def u64(v): return v.to_bytes(8, "big")
def i64(v): return v.to_bytes(8, "big", signed=True)
def text(s): return u32(len(s)) + (s.encode("ascii") if isinstance(s, str) else s)
def blob(b): return u32(len(b)) + b
def nested(b): return u32(len(b)) + b
def opt(b): return b"\x00" if b is None else b"\x01" + b
def fixed_list(items, encode): return u32(len(items)) + b"".join(map(encode, items))
def struct_list(items): return u32(len(items)) + b"".join(nested(i) for i in items)


def label(name: str) -> bytes:
    return H("PROT/TEST-LABEL", name.encode())


class Key:
    def __init__(self, name: str):
        self.name = name
        self.private = Ed25519PrivateKey.from_private_bytes(H("PROT/TEST-KEY", name.encode()))
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(self, domain: str, preimage: bytes) -> bytes:
        return self.private.sign(H(domain, preimage))


def account(key: Key) -> bytes:
    return H("ACCOUNT", key.public)


def prefix(profile, kind):
    return b"NODO" + u16(0x5000 + profile) + u16(kind)


def record_id(data: bytes) -> bytes:
    return H("PROT/ID/" + NAMES[int.from_bytes(data[6:8], "big")], data)


def merkle(values):
    if not values:
        return H("PROT/MERKLE-EMPTY")

    def tree(first, last):
        if last - first == 1:
            return H("PROT/MERKLE-LEAF", u32(first) + values[first])
        split = 1
        while split * 2 < last - first:
            split *= 2
        return H("PROT/MERKLE-NODE", tree(first, first + split) + tree(first + split, last))

    return H("PROT/MERKLE-ROOT", u32(len(values)) + tree(0, len(values)))


def budget(slot):
    year = 1 + slot // 525_600
    offset = (slot % 525_600) * Q
    bps = 300 - 25 * (year - 1) if year <= 10 else 50
    annual = GENESIS_RAW * bps // 10_000
    share = annual * 50 // 100
    return share * (offset + Q) // YEAR - share * offset // YEAR


def select(seed, population, count):
    chosen, draw = [], 0
    limit = (2 ** 64 // population) * population
    while len(chosen) < count:
        assert draw < 65536
        x = int.from_bytes(H("PROT/SELECT", seed + u32(draw))[:8], "big")
        draw += 1
        if x < limit and x % population not in chosen:
            chosen.append(x % population)
    return sorted(chosen)


# --- context ----------------------------------------------------------------

class Rule:
    def __init__(self, name, profile, activation, *, target=100, services=None,
                 verifiers=None, fallbacks=None):
        self.hash = label("rule-" + name)
        self.profile, self.activation, self.target = profile, activation, target
        self.services = {}
        for service in (services or [CUSTODY, REPAIR, AUDIT, EXECUTION, SAMPLE]):
            self.services[service] = {
                "service": service, "enabled": True, "weight": WEIGHTS[service],
                "program": label(f"program-{name}-{service}"),
                "generator": label(f"generator-{service}"),
                "verifier": None, "fallback": None}
            if profile == 2:
                self.services[service]["verifier"] = binding(
                    label(f"verifier-{name}-{service}"), 1, label(f"deps-{service}"))
                if fallbacks and service in fallbacks:
                    self.services[service]["fallback"] = binding(
                        label(f"fallback-{name}-{service}"), 1, label(f"fdeps-{service}"))

    def json(self):
        def bind(value):
            if value is None:
                return None
            return {"program": value[:32].hex(), "version": int.from_bytes(value[32:36], "big"),
                    "dependencies": value[36:].hex()}
        return {"rule_hash": self.hash.hex(), "profile": self.profile,
                "activation": self.activation, "target": self.target,
                "services": [{"service": s["service"], "enabled": s["enabled"],
                              "weight": s["weight"], "program": s["program"].hex(),
                              "generator": s["generator"].hex(),
                              "verifier": bind(s["verifier"]), "fallback": bind(s["fallback"])}
                             for s in self.services.values()]}


def binding(program, version, dependencies):
    return program + u32(version) + dependencies


class Context:
    def __init__(self, chain="nodo-successor-test", rules=(), validators=(), jumps=()):
        self.chain = chain
        self.genesis = label("genesis-" + chain)
        self.rules = list(rules)
        self.validators = list(validators)
        self.jumps = sorted(jumps)

    def ctx(self, rule, *, chain=None, genesis=None):
        return text(chain or self.chain) + (genesis or self.genesis) + rule.hash

    def time(self, height):
        base_height, base_time = 0, O
        for jump_height, jump_time in self.jumps:
            if jump_height <= height:
                base_height, base_time = jump_height, jump_time
        return base_time + SPACING * (height - base_height)

    def block(self, height):
        return H("PROT/TEST-BLOCK", self.genesis + u64(height))

    def height_at(self, time):
        """First height whose time is at least `time`."""
        low, high = 0, 1
        while self.time(high) < time:
            high *= 2
        while low < high:
            middle = (low + high) // 2
            if self.time(middle) < time:
                low = middle + 1
            else:
                high = middle
        return low

    def need_id(self, need):
        return H("PROT/NEED", text(self.chain) + self.genesis + need)

    def json(self):
        return {"chain_id": self.chain, "genesis_hash": self.genesis.hex(), "origin": O,
                "spacing": SPACING, "jumps": [list(j) for j in self.jumps],
                "rules": [r.json() for r in self.rules],
                "validators": [{"id": v["id"].hex(), "key": v["key"].public.hex(),
                                "weight": v["weight"], "operator": v["operator"].hex()}
                               for v in self.validators]}


def slot_of(time):
    return (time - O) // Q


def start(slot):
    return O + Q * slot


# --- record builders --------------------------------------------------------

def need_transition(height, generation=0):
    return u8(3) + u64(height) + u64(generation)


def need_custody(obj, position, generation):
    return u8(1) + obj + u32(position) + u64(generation)


def need_repair(obj, position, deficit):
    return u8(2) + obj + u32(position) + u64(deficit)


def need_publication(obj):
    return u8(4) + obj


def inputs_replay(cx, height):
    return (u16(1) + u8(1) + u64(height - 1) + u64(height) + cx.block(height - 1)
            + label(f"state-{height - 1}") + label("historical-rules") + label(f"inputs-{height}"))


def component(first, last, opening, closing, work):
    return u64(first) + u64(last) + opening + closing + work


def inputs_execution(cx, height, components=None, first=None, last=None):
    first = height - 1 if first is None else first
    last = height if last is None else last
    opening, closing = label(f"state-{first}"), label(f"state-{last}")
    if components is None:
        components = [component(first, last, opening, closing,
                                cx.need_id(need_transition(height, 0)))]
    return (u16(1) + u8(2) + label("proof-program") + u64(first) + u64(last)
            + opening + closing + label(f"inputs-{first}-{last}") + struct_list(components))


def encoding(obj, k=10, n=16, shard=4096, length=None):
    length = k * shard - 100 if length is None else length
    return u8(1) + u16(k) + u16(n) + u32(shard) + u64(length) + obj + label("shards")


def inputs_fragment(obj, position, indices=None, destination=None, enc=None):
    enc = enc or encoding(obj)
    indices = list(range(10)) if indices is None else indices
    return (u16(1) + u8(3) + nested(enc) + (destination or label("destination-operator"))
            + u32(position) + fixed_list(indices, u16))


def inputs_sampling(obj, count=8, enc=None):
    return u16(1) + u8(4) + nested(enc or encoding(obj)) + u8(count)


def inputs_custody(object_bytes, piece_bytes, pieces, recovery_slot, bond=None):
    return (u16(1) + u8(5) + u64(object_bytes) + u32(piece_bytes) + u8(pieces)
            + (bond or label("bond")) + u64(recovery_slot))


class Rec:
    def __init__(self, profile, kind, data, **meta):
        self.profile, self.kind, self.bytes = profile, kind, data
        self.id = record_id(data)
        self.meta = meta

    @property
    def hex(self):
        return self.bytes.hex()


def enrollment(cx, rule, beneficiary, worker, sequence, expiry, anchor, *,
               bad=None, chain=None, genesis=None):
    body = (prefix(rule.profile, 1) + cx.ctx(rule, chain=chain, genesis=genesis)
            + u64(anchor) + cx.block(anchor) + beneficiary.public + worker.public
            + u64(sequence) + i64(expiry))
    first = beneficiary.sign("PROT/SIGN/ENROLLMENT/BENEFICIARY", body)
    second = worker.sign("PROT/SIGN/ENROLLMENT/WORKER", body)
    if bad == "beneficiary":
        first = worker.sign("PROT/SIGN/ENROLLMENT/BENEFICIARY", body)
    if bad == "worker":
        second = worker.sign("PROT/SIGN/ENROLLMENT/BENEFICIARY", body)
    return Rec(rule.profile, 1, body + first + second, beneficiary=beneficiary, worker=worker)


def request(cx, rule, enroll, worker, beneficiary, sequence, anchor, *, kind=1, session=None,
            cycle=0, mask=1 << (AUDIT - 1), size=1, jobs=1, signer=None, anchor_id=None):
    body = (prefix(rule.profile, 2) + cx.ctx(rule) + u64(anchor)
            + (anchor_id or cx.block(anchor)) + enroll.id + account(beneficiary) + worker.public
            + u64(sequence) + u8(kind) + (session or bytes(32)) + u64(cycle) + u8(mask)
            + u8(size) + u8(jobs))
    return Rec(rule.profile, 2, body + (signer or worker).sign("PROT/SIGN/SESSION-REQUEST", body))


def session_start(cx, rule, req, beneficiary, worker, cycle, cycle_start, *, session=None):
    first_slot = (cycle_start - O) // Q
    body = (prefix(rule.profile, 3) + cx.ctx(rule) + req.id + (session or req.id)
            + account(beneficiary) + worker.public + u64(cycle) + i64(cycle_start) + u64(first_slot))
    return Rec(rule.profile, 3, body)


def stop(cx, rule, session, beneficiary, signer, role, anchor):
    domain = "PROT/SIGN/SESSION-STOP/" + ("BENEFICIARY" if role == 1 else "WORKER")
    body = (prefix(rule.profile, 4) + cx.ctx(rule) + u64(anchor) + cx.block(anchor) + session
            + account(beneficiary) + u8(role) + signer.public)
    return Rec(rule.profile, 4, body + signer.sign(domain, body))


def assignment(cx, rule, need, service, inputs, beneficiary, worker, session, cycle, slot,
               trigger, *, attempt=1, weight=None, lane=0, max_input=1_048_576, units=65_536,
               program=None, round_=0, original=None, verifier=None, fallback="policy",
               checker=None):
    policy = rule.services[service]
    weight = weight if weight is not None else policy["weight"]
    body = (prefix(rule.profile, 5) + cx.ctx(rule) + nested(need) + u8(service)
            + (program or policy["program"]) + nested(inputs))
    if rule.profile == 2:
        body += u32(round_)
    body += (u8(attempt) + account(beneficiary) + worker.public + session + u64(cycle)
             + u64(slot) + u64(trigger))
    if rule.profile == 2:
        body += u64(trigger if original is None else original)
    body += u32(weight) + u8(lane) + u32(max_input) + u32(units)
    if rule.profile == 2:
        chosen_fallback = policy["fallback"] if fallback == "policy" else fallback
        body += (nested(verifier or policy["verifier"])
                 + opt(None if chosen_fallback is None else nested(chosen_fallback))
                 + (checker or CHECKER).public)
    return Rec(rule.profile, 5, body, need=need, service=service, inputs=inputs, slot=slot,
               worker=worker, beneficiary=beneficiary, session=session, cycle=cycle,
               program=program or policy["program"], weight=weight, rule=rule)


def challenge(cx, rule, assign, opening_height, *, generator=None, opening_id=None,
              opening_time=None):
    gen = generator or rule.services[assign.meta["service"]]["generator"]
    body = (prefix(rule.profile, 6) + cx.ctx(rule) + assign.id + u64(opening_height)
            + (opening_id or cx.block(opening_height))
            + i64(opening_time if opening_time is not None else cx.time(opening_height)) + gen)
    seed = H("PROT/CHALLENGE-SEED", gen + (opening_id or cx.block(opening_height)) + assign.id)
    return Rec(rule.profile, 6, body, seed=seed)


def evidence(assign, output, *, selection=(), proof=b"proof", program=None, inputs=None):
    return (u16(1) + H("PROT/PUBLIC-INPUTS", inputs or assign.meta["inputs"])
            + (program or assign.meta["program"]) + output + fixed_list(list(selection), u32)
            + blob(proof))


def selection_for(assign, chal):
    inputs, service = assign.meta["inputs"], assign.meta["service"]
    if service == SAMPLE:
        encoded = inputs[7:7 + int.from_bytes(inputs[3:7], "big")]
        return select(chal.meta["seed"], int.from_bytes(encoded[3:5], "big"), 8)
    if service == CUSTODY:
        object_bytes = int.from_bytes(inputs[3:11], "big")
        piece = int.from_bytes(inputs[11:15], "big")
        return select(chal.meta["seed"], -(-object_bytes // piece), inputs[15])
    return []


def seal(cx, rule, assign, chal, output, ev, *, signer=None, answer=None, slot=None,
         session=None, beneficiary=None, cycle=None, worker=None):
    a = assign.meta
    body = (prefix(rule.profile, 7) + cx.ctx(rule) + assign.id + chal.id
            + account(beneficiary or a["beneficiary"]) + (worker or a["worker"]).public
            + (session or a["session"]) + u64(a["cycle"] if cycle is None else cycle)
            + u64(a["slot"] if slot is None else slot)
            + (answer or H("PROT/ANSWER", ev)) + output)
    return Rec(rule.profile, 7, body + (signer or a["worker"]).sign("PROT/SIGN/SEAL", body))


def delivery(cx, rule, assign, sealed, ev, *, signer=None, worker=None):
    a = assign.meta
    body = (prefix(rule.profile, 8) + cx.ctx(rule) + assign.id + sealed.id
            + account(a["beneficiary"]) + (worker or a["worker"]).public + a["session"]
            + u64(a["cycle"]) + u64(a["slot"]) + nested(ev))
    return Rec(rule.profile, 8, body + (signer or a["worker"]).sign("PROT/SIGN/DELIVERY", body))


def coverage(cx, rule, assign, deliv, checker, output, *, result=1, verifier=None, path=1):
    a = assign.meta
    body = (prefix(rule.profile, 9) + cx.ctx(rule) + assign.id + deliv.id + u64(a["slot"])
            + checker.public)
    if rule.profile == 1:
        body += verifier or a["program"]
    else:
        policy = rule.services[a["service"]]
        body += u8(path) + nested(verifier or (policy["verifier"] if path == 1 else policy["fallback"]))
    body += u8(result) + output
    return Rec(rule.profile, 9, body + checker.sign("PROT/SIGN/COVERAGE", body))


def dispute(cx, rule, assign, deliv, disputant, *, contradiction=2, evidence_bytes=b"counter"):
    body = (prefix(rule.profile, 10) + cx.ctx(rule) + assign.id + deliv.id + disputant.public
            + u8(contradiction) + blob(evidence_bytes))
    return Rec(rule.profile, 10, body + disputant.sign("PROT/SIGN/DISPUTE", body))


def outcome(cx, rule, assign, disposition, cause, weight, refutation=None, *, slot=None):
    body = (prefix(rule.profile, 11) + cx.ctx(rule) + assign.id
            + u64(assign.meta["slot"] if slot is None else slot) + u8(disposition) + u8(cause)
            + u32(weight) + opt(refutation))
    return Rec(rule.profile, 11, body, assignment=assign.id)


def summary(cx, rule, slot, accepted, qualified, outcomes, *, budget_value=None, target=None,
            released=None, root=None):
    b = budget(slot) if budget_value is None else budget_value
    m = rule.target if target is None else target
    p = b * min(accepted, m) // m if released is None else released
    ids = [o.id for o in sorted(outcomes, key=lambda o: o.meta["assignment"])]
    body = (prefix(rule.profile, 12) + cx.ctx(rule) + u64(slot) + u64(b) + u64(m)
            + u64(accepted) + u64(p) + opt(None if qualified is None else u64(qualified))
            + (root or merkle(ids)))
    return Rec(rule.profile, 12, body, released=p)


def credit(cx, rule, slot, beneficiary, session, cycle, phase, ready, base, extra):
    body = (prefix(rule.profile, 13) + cx.ctx(rule) + u64(slot) + account(beneficiary) + session
            + u64(cycle) + u8(phase) + u64(ready) + u64(base) + u64(extra))
    return Rec(rule.profile, 13, body)


def pause(cx, rule, service, verifier, parent, sequence, approvers, *, effective=None,
          reason=1, evidence_commitment=None, sign_with=None, parent_id=None):
    body = (prefix(2, 14) + cx.ctx(rule) + u8(service) + nested(verifier)
            + (evidence_commitment or label("pause-evidence")) + u8(reason) + u64(parent)
            + (parent_id or cx.block(parent)) + u64(sequence)
            + u64(parent + 2 if effective is None else effective))
    approvals = []
    for validator in sorted(approvers, key=lambda v: v["id"]):
        key = (sign_with or {}).get(validator["id"], validator["key"])
        approvals.append(validator["id"] + key.sign("PROT/SIGN/PAUSE", body))
    return Rec(2, 14, body + struct_list(approvals))


def package(kind, files, dependencies=(), *, total=None, chunks=None, fmt=1, ordered=True):
    total = sum(length for _, length, _ in files) if total is None else total
    chunks = -(-total // 1_048_576) if chunks is None else chunks
    encoded = [text(path) + u64(length) + digest for path, length, digest in files]
    deps = sorted(dependencies) if ordered else list(dependencies)
    body = (prefix(2, 15) + u16(fmt) + u8(kind) + u64(total) + u32(chunks)
            + label("chunks-" + str(total)) + struct_list(encoded)
            + fixed_list(deps, lambda d: d))
    return Rec(2, 15, body)


def package_binding(cx, rule, version, event, event_height, event_id, package_id):
    body = (prefix(2, 16) + cx.ctx(rule) + u16(version) + u8(event) + u64(event_height)
            + event_id + package_id + label("decision-evidence"))
    return Rec(2, 16, body)


def recovery(cx, rule, anchor, cls, obj, position, provider, checker_operator, checker, *,
             result=1, fetched=None, build=None, challenge_value=None):
    anchor_id = cx.block(anchor)
    seed = challenge_value or H("PROT/RECOVERY-CHALLENGE", anchor_id + obj + u32(position) + provider)
    body = (prefix(2, 18) + cx.ctx(rule) + u64(anchor) + anchor_id + u8(cls) + obj + u32(position)
            + provider + checker_operator + checker.public + seed + u64(4096 if result == 1 else 0)
            + (fetched or (obj if result == 1 else bytes(32))) + u8(result) + opt(build))
    return Rec(2, 18, body + checker.sign("PROT/SIGN/RECOVERY", body))


def handover(cx, rule, anchor, cls, obj, position, source, destination, recovery_id):
    body = (prefix(2, 17) + cx.ctx(rule) + u64(anchor) + cx.block(anchor) + u8(cls) + obj
            + u32(position) + source[0] + source[1].public + destination[0]
            + destination[1].public + label("bond-" + destination[1].name) + recovery_id)
    return Rec(2, 17, body + source[1].sign("PROT/SIGN/HANDOVER/FROM", body)
               + destination[1].sign("PROT/SIGN/HANDOVER/TO", body))


CHECKER = Key("checker")


# --- scenarios ----------------------------------------------------------------

class Scenario:
    # Order of records at one height: inputs before the closes that use them.
    PRIORITY = {4: 0, 14: 0, 1: 1, 2: 1, 15: 1, 3: 2, 16: 2, 18: 2, 17: 3, 5: 3, 6: 4,
                7: 5, 8: 6, 9: 7, 10: 7, 11: 8, 12: 9, 13: 10}

    def __init__(self, name, cx, description):
        self.name, self.cx, self.description = name, cx, description
        self.steps = []

    def add(self, height, rec, expect="ACCEPTED", note=""):
        data = rec if isinstance(rec, (bytes, bytearray)) else rec.bytes
        kind = int.from_bytes(data[6:8], "big") if len(data) >= 8 else 0
        self.steps.append((height, self.PRIORITY.get(kind, 11), len(self.steps), bytes(data),
                           expect, note))
        return rec

    def ordered(self):
        return sorted(self.steps)

    def json(self):
        transcript = H("PROT/GATE-TRANSCRIPT")
        out = []
        for height, _, _, data, expect, note in self.ordered():
            assert expect in CODES, expect
            ident = H("PROT/REJECTED", data) if expect == "MALFORMED" else record_id(data)
            transcript = H("PROT/GATE-TRANSCRIPT", transcript + u64(height)
                           + u8(CODES.index(expect)) + ident)
            entry = {"height": height, "hex": data.hex(), "expect": expect}
            if note:
                entry["note"] = note
            out.append(entry)
        return {"name": self.name, "description": self.description,
                "context": self.cx.json(), "steps": out, "transcript": transcript.hex()}


def full_slot(sc, cx, rule, assign, *, checker=CHECKER):
    """Open, seal, deliver, confirm and close one assignment on 5-second blocks."""
    slot = assign.meta["slot"]
    opening = cx.height_at(start(slot))
    chal = sc.add(opening + 1, challenge(cx, rule, assign, opening))
    out = label("output-" + assign.id.hex()[:16])
    ev = evidence(assign, out, selection=selection_for(assign, chal))
    sealed_at = cx.height_at(start(slot) + 40)
    sealed = sc.add(sealed_at, seal(cx, rule, assign, chal, out, ev))
    deliv = sc.add(sealed_at + 1, delivery(cx, rule, assign, sealed, ev))
    proof = sc.add(sealed_at + 2, coverage(cx, rule, assign, deliv, checker, out))
    close = cx.height_at(start(slot) + Q + G)
    result = sc.add(close, outcome(cx, rule, assign, 1, 0, assign.meta["weight"]))
    return {"challenge": chal, "seal": sealed, "delivery": deliv, "coverage": proof,
            "outcome": result, "evidence": ev, "output": out, "close": close}


def cpu_hour():
    r1 = Rule("p1", 1, 0)
    cx = Context(rules=[r1])
    sc = Scenario("cpu-hour", cx, "The 1.18 CPU hour at actual scale: sixty AUDIT jobs for "
                  "heights 1-60 admitted at height 62 cover slots 6-65. B shares slots 56-65, "
                  "stops at slot 76 and earns nothing. A receives combined credits for slots "
                  "6-55, then base and supplement credits for the shared slots.")
    a_ben, a_work = Key("a-beneficiary"), Key("a-worker")
    b_ben, b_work = Key("b-beneficiary"), Key("b-worker")
    ea = sc.add(59, enrollment(cx, r1, a_ben, a_work, 1, O + 86_400, 58))
    ra = sc.add(60, request(cx, r1, ea, a_work, a_ben, 1, 59))
    sc.add(62, session_start(cx, r1, ra, a_ben, a_work, 0, start(6)))
    session_a = ra.id
    a_jobs = {}
    for index in range(60):
        height = index + 1
        a_jobs[6 + index] = sc.add(62, assignment(
            cx, r1, need_transition(height), AUDIT, inputs_replay(cx, height), a_ben, a_work,
            session_a, 0, 6 + index, slot_of(cx.time(height))))
    a_done = {slot: full_slot(sc, cx, r1, job) for slot, job in a_jobs.items()}

    first = a_done[6]
    sc.add(first["close"] - 1, outcome(cx, r1, a_jobs[6], 1, 0, 5), "PREMATURE",
           "closure is at e+120")
    sc.add(first["close"], first["outcome"].bytes, "DUPLICATE", "identical retry")
    sc.add(first["close"], outcome(cx, r1, a_jobs[6], 3, 3, 0), "CONFLICT",
           "a second outcome for the same assignment")
    sc.add(cx.height_at(start(6) + 40), first["seal"].bytes, "DUPLICATE", "seal retry")

    eb = sc.add(655, enrollment(cx, r1, b_ben, b_work, 1, O + 86_400, 654))
    rb = sc.add(656, request(cx, r1, eb, b_work, b_ben, 1, 655))
    admit_b = cx.height_at(O + 3_301)
    sc.add(admit_b, session_start(cx, r1, rb, b_ben, b_work, 0, start(56)))
    session_b = rb.id
    sc.add(admit_b, assignment(cx, r1, need_transition(1), AUDIT, inputs_replay(cx, 1), b_ben,
                               b_work, session_b, 0, 56, 0, lane=1),
           "CONSUMED", "height 1 was accepted for A in slot 6")
    sc.add(admit_b, assignment(cx, r1, need_transition(61), AUDIT, inputs_replay(cx, 61), b_ben,
                               b_work, session_b, 0, 56, 5),
           "CONFLICT", "lane 0 of slot 56 belongs to A")
    b_jobs = {}
    for index in range(21):
        height = 61 + index
        b_jobs[56 + index] = sc.add(admit_b, assignment(
            cx, r1, need_transition(height), AUDIT, inputs_replay(cx, height), b_ben, b_work,
            session_b, 0, 56 + index, slot_of(cx.time(height)), lane=1))
    b_done = {slot: full_slot(sc, cx, r1, job) for slot, job in b_jobs.items() if slot <= 75}
    stop_height = cx.height_at(start(76))
    sc.add(stop_height, stop(cx, r1, session_b, b_ben, b_work, 2, stop_height - 1))
    canceled = sc.add(stop_height + 1, outcome(cx, r1, b_jobs[76], 7, 2, 0))

    ready = cx.height_at(start(66) + G)
    assert ready == a_done[65]["close"]
    for slot in range(56, 66):
        sc.add(a_done[slot]["close"], summary(cx, r1, slot, 10, None,
                                              [a_done[slot]["outcome"], b_done[slot]["outcome"]]))
    sc.add(a_done[56]["close"], summary(cx, r1, 56, 5, None,
                                        [a_done[56]["outcome"], b_done[56]["outcome"]]),
           "CONFLICT", "a different provisional summary")
    sc.add(a_done[57]["close"] - 1, summary(cx, r1, 58, 10, None,
                                            [a_done[58]["outcome"], b_done[58]["outcome"]]),
           "PREMATURE", "slot 58 has not closed")
    p56 = budget(56) * 10 // 100
    sc.add(ready - 1, credit(cx, r1, 56, a_ben, session_a, 0, 1, ready - 1, p56 * D * 5 // 10, 0),
           "PREMATURE", "A's cycle is unresolved until its last slot closes")
    finals = {}
    for slot in range(6, 56):
        outs = [a_done[slot]["outcome"]]
        if slot == 6:
            sc.add(ready, summary(cx, r1, slot, 10, 5, outs), "INCONSISTENT", "wrong W")
            sc.add(ready, summary(cx, r1, slot, 5, 5, outs, budget_value=budget(slot) + 1),
                   "INCONSISTENT", "budget above the annual schedule")
            sc.add(ready, summary(cx, r1, slot, 5, 5, outs, root=label("root")),
                   "INCONSISTENT", "outcome root")
            sc.add(ready, summary(cx, r1, slot, 5, 5, outs, target=80), "INCONSISTENT",
                   "target differs from the pinned policy")
            sc.add(ready, summary(cx, r1, slot, 5, 4, outs), "INCONSISTENT", "wrong S")
        finals[slot] = sc.add(ready, summary(cx, r1, slot, 5, 5, outs))
    sc.add(ready, summary(cx, r1, 60, 10, 5, [a_done[60]["outcome"], b_done[60]["outcome"]]),
           "PREMATURE", "B's cycle is still unresolved")
    pay = finals[6].meta["released"] * D
    sc.add(ready, credit(cx, r1, 6, b_ben, session_a, 0, 3, ready, pay, 0), "BINDING_MISMATCH",
           "the session belongs to A")
    sc.add(ready, credit(cx, r1, 6, a_ben, session_a, 0, 1, ready, pay, 0), "INCONSISTENT",
           "the final summary is known, so the credit must be combined")
    sc.add(ready, credit(cx, r1, 6, a_ben, session_a, 0, 3, ready, pay + 1, 0), "INCONSISTENT",
           "amount")
    sc.add(ready, credit(cx, r1, 6, a_ben, session_a, 0, 3, ready + 1, pay, 0), "INCONSISTENT",
           "readiness height")
    combined = {}
    for slot in range(6, 56):
        combined[slot] = sc.add(ready, credit(cx, r1, slot, a_ben, session_a, 0, 3, ready,
                                              finals[slot].meta["released"] * D, 0))
    sc.add(ready, combined[6].bytes, "DUPLICATE", "replayed credit")
    for slot in range(56, 66):
        p = budget(slot) * 10 // 100
        if slot == 56:
            sc.add(ready, credit(cx, r1, slot, a_ben, session_a, 0, 2, ready, 0,
                                 p * D - p * D * 5 // 10), "PREMATURE",
                   "a supplement needs the final summary")
        sc.add(ready, credit(cx, r1, slot, a_ben, session_a, 0, 1, ready, p * D * 5 // 10, 0))
    sc.add(ready, credit(cx, r1, 66, b_ben, session_b, 0, 1, ready, 1, 0), "UNKNOWN_REFERENCE",
           "no summary for slot 66 yet")

    later = stop_height + 1
    for slot in range(56, 66):
        sc.add(later, summary(cx, r1, slot, 10, 5, [a_done[slot]["outcome"],
                                                     b_done[slot]["outcome"]]))
    for slot in range(66, 76):
        sc.add(max(later, b_done[slot]["close"]),
               summary(cx, r1, slot, 5, 0, [b_done[slot]["outcome"]]))
    sc.add(cx.height_at(start(76) + Q + G), summary(cx, r1, 76, 0, 0, [canceled]))
    sc.add(later, credit(cx, r1, 60, b_ben, session_b, 0, 1, later, 1, 0), "INCONSISTENT",
           "B's cycle failed")
    for slot in range(56, 66):
        p = budget(slot) * 10 // 100
        extra = p * D - p * D * 5 // 10
        rec = sc.add(later, credit(cx, r1, slot, a_ben, session_a, 0, 2, later, 0, extra))
        if slot == 56:
            sc.add(later, credit(cx, r1, slot, a_ben, session_a, 0, 3, later, p * D * 5 // 10,
                                 extra), "CONSUMED", "both phase identities are spent")
            sc.add(later, rec.bytes, "DUPLICATE", "replayed supplement")
    return sc


def admission():
    r1 = Rule("p1", 1, 0)
    cx = Context(rules=[r1])
    sc = Scenario("admission", cx, "Enrollment, requests, session starts, renewal and stops.")
    ben, work = Key("adm-beneficiary"), Key("adm-worker")
    other_ben, device, stranger = Key("adm-other"), Key("adm-device"), Key("adm-stranger")
    foreign = Context(chain="other-chain", rules=[r1])
    sc.add(10, enrollment(cx, r1, ben, work, 1, O + 86_400, 9, chain="other-chain"),
           "WRONG_NETWORK", "chain identifier")
    sc.add(10, enrollment(cx, r1, ben, work, 1, O + 86_400, 9, genesis=foreign.genesis),
           "WRONG_NETWORK", "genesis hash")
    sc.add(10, enrollment(cx, Rule("unknown", 1, 0), ben, work, 1, O + 86_400, 9),
           "UNKNOWN_RULES")
    sc.add(10, enrollment(cx, Rule("p1", 2, 0), ben, work, 1, O + 86_400, 9), "WRONG_PROFILE",
           "a profile 2 prefix under a profile 1 rule")
    sc.add(10, enrollment(cx, r1, ben, work, 1, O + 86_400, 9, bad="beneficiary"),
           "BAD_SIGNATURE", "beneficiary signature made by the work key")
    sc.add(10, enrollment(cx, r1, ben, work, 1, O + 86_400, 9, bad="worker"),
           "BAD_SIGNATURE", "work signature under the beneficiary domain")
    sc.add(10, enrollment(cx, r1, ben, work, 1, O + 86_400, 10), "STALE", "anchor at h")
    sc.add(200, enrollment(cx, r1, ben, work, 1, O + 86_400, 79), "STALE",
           "anchor older than 600 seconds")
    sc.add(10, enrollment(cx, r1, ben, work, 1, cx.time(9) + 2_592_001, 9), "STALE",
           "lifetime above 30 days")
    sc.add(10, enrollment(cx, r1, ben, work, 1, cx.time(10), 9), "STALE", "already expired")
    enrolled = sc.add(10, enrollment(cx, r1, ben, work, 1, O + 86_400, 9))
    sc.add(10, enrolled.bytes, "DUPLICATE")
    sc.add(11, enrollment(cx, r1, ben, work, 1, O + 86_401, 10), "REPLAYED", "sequence 1 again")
    sc.add(11, enrollment(cx, r1, other_ben, work, 1, O + 86_400, 10), "CONFLICT",
           "a live work key of another beneficiary")
    second = sc.add(11, enrollment(cx, r1, ben, device, 2, O + 86_400, 10))

    sc.add(12, request(cx, r1, enrolled, work, ben, 1, 11, anchor_id=label("fork")), "STALE",
           "anchor on another fork")
    sc.add(12, request(cx, r1, enrolled, device, ben, 1, 11), "BINDING_MISMATCH",
           "work key of another enrollment")
    sc.add(12, request(cx, r1, enrolled, work, ben, 1, 11, signer=device), "BAD_SIGNATURE")
    sc.add(12, request(cx, r1, enrolled, work, ben, 1, 11, kind=2, session=label("none"),
                       cycle=1), "UNKNOWN_REFERENCE", "renewal of an unknown session")
    req = sc.add(12, request(cx, r1, enrolled, work, ben, 1, 11))
    sc.add(13, request(cx, r1, second, device, ben, 2, 12), "CONFLICT",
           "one waiting request per beneficiary")
    sc.add(13, request(cx, r1, enrolled, work, ben, 1, 12), "REPLAYED")
    late = cx.height_at(cx.time(12) + 61)
    sc.add(late, session_start(cx, r1, req, ben, work, 0, start(slot_of(cx.time(late)) + 1)),
           "STALE", "the request expired after 60 seconds")
    req2 = sc.add(late, request(cx, r1, enrolled, work, ben, 2, late - 1))
    first_slot = -(-(cx.time(late + 1) - O) // Q)
    sc.add(late + 1, session_start(cx, r1, req2, ben, work, 0, start(first_slot + 1)),
           "INCONSISTENT", "start is not the first aligned boundary")
    sc.add(late + 1, session_start(cx, r1, req2, ben, device, 0, start(first_slot)),
           "BINDING_MISMATCH", "work key differs from the request")
    started = sc.add(late + 1, session_start(cx, r1, req2, ben, work, 0, start(first_slot)))
    sc.add(late + 1, started.bytes, "DUPLICATE")
    sc.add(late + 1, session_start(cx, r1, req2, ben, work, 0, start(first_slot + 1)),
           "CONFLICT", "the request already started a session")
    sc.add(late + 2, request(cx, r1, enrolled, work, ben, 3, late + 1), "CONFLICT",
           "a new session while the first is live")
    cycle_end = start(first_slot) + HOUR
    early = cx.height_at(cycle_end - 60) - 1
    sc.add(early, request(cx, r1, enrolled, work, ben, 3, early - 1, kind=2, session=req2.id,
                          cycle=1), "OUTSIDE_WINDOW", "renewal before the last slice")
    window = cx.height_at(cycle_end - 60)
    sc.add(window, request(cx, r1, enrolled, work, ben, 3, window - 1, kind=2, session=req2.id,
                           cycle=2), "INCONSISTENT", "renewal skips a cycle")
    renew = sc.add(window, request(cx, r1, enrolled, work, ben, 3, window - 1, kind=2,
                                   session=req2.id, cycle=1))
    boundary = cx.height_at(cycle_end)
    sc.add(boundary, session_start(cx, r1, renew, ben, work, 1, cycle_end, session=req2.id))
    sc.add(boundary + 1, stop(cx, r1, req2.id, ben, stranger, 2, boundary), "BINDING_MISMATCH",
           "the signer is not enrolled for the beneficiary")
    sc.add(boundary + 1, stop(cx, r1, req2.id, ben, work, 1, boundary), "BINDING_MISMATCH",
           "the beneficiary role needs the beneficiary key")
    sc.add(boundary + 1, stop(cx, r1, label("no-session"), ben, ben, 1, boundary),
           "UNKNOWN_REFERENCE")
    forged = bytearray(stop(cx, r1, req2.id, ben, ben, 1, boundary).bytes)
    forged[-1] ^= 1
    sc.add(boundary + 1, bytes(forged), "BAD_SIGNATURE")
    halt = sc.add(boundary + 1, stop(cx, r1, req2.id, ben, ben, 1, boundary))
    sc.add(boundary + 1, halt.bytes, "DUPLICATE")
    sc.add(boundary + 2, stop(cx, r1, req2.id, ben, device, 2, boundary + 1), "STALE",
           "already stopped")
    return sc


def renewal_gap():
    r1 = Rule("p1", 1, 0)
    r1.services[EXECUTION]["enabled"] = False
    cx = Context(rules=[r1])
    sc = Scenario("renewal-gap", cx, "A renewal missed at its boundary ends the session. A "
                  "later request starts from a fresh boundary and waiting adds no time.")
    ben, work = Key("gap-beneficiary"), Key("gap-worker")
    enrolled = sc.add(1, enrollment(cx, r1, ben, work, 1, O + 86_400, 0))
    req = sc.add(2, request(cx, r1, enrolled, work, ben, 1, 1))
    sc.add(3, session_start(cx, r1, req, ben, work, 0, start(1)))
    end = start(1) + HOUR
    window = cx.height_at(end - 60)
    renew = sc.add(window, request(cx, r1, enrolled, work, ben, 2, window - 1, kind=2,
                                   session=req.id, cycle=1))
    boundary = cx.height_at(end)
    sc.add(boundary + 1, session_start(cx, r1, renew, ben, work, 1, end, session=req.id),
           "STALE", "a renewal is admitted no later than its boundary")
    sc.add(boundary + 2, stop(cx, r1, req.id, ben, ben, 1, boundary + 1), "STALE",
           "the session already ended")
    fresh = sc.add(boundary + 2, request(cx, r1, enrolled, work, ben, 3, boundary + 1,
                                         mask=(1 << (AUDIT - 1)) | (1 << (EXECUTION - 1))))
    first_slot = -(-(cx.time(boundary + 3) - O) // Q)
    sc.add(boundary + 3, session_start(cx, r1, fresh, ben, work, 0, start(first_slot)))
    trigger = slot_of(cx.time(boundary + 3)) - 1
    h = boundary + 4

    def job(service=AUDIT, session=None, worker=work, slot=first_slot + 1, height=700, **extra):
        need = need_transition(height)
        inputs = inputs_execution(cx, height) if service == EXECUTION else inputs_replay(cx, height)
        if service == SAMPLE:
            need, inputs = need_publication(label("p")), inputs_sampling(label("p"))
        return assignment(cx, r1, need, service, inputs, ben, worker, session or fresh.id, 0,
                          slot, trigger, **extra)

    sc.add(h, job(SAMPLE), "BINDING_MISMATCH", "SAMPLE was not offered")
    sc.add(h, job(EXECUTION), "BINDING_MISMATCH", "EXECUTION is disabled by the policy")
    sc.add(h, job(session=label("no-session")), "UNKNOWN_REFERENCE")
    sc.add(h, job(worker=Key("gap-stranger")), "BINDING_MISMATCH", "key not enrolled")
    sc.add(cx.height_at(start(first_slot + 1)), job(height=701, lane=1), "OUTSIDE_WINDOW",
           "reservation at the slot start")
    sc.add(h, job())
    return sc


def capacity():
    r1 = Rule("p1", 1, 0)
    cx = Context(rules=[r1])
    sc = Scenario("capacity", cx, "Per-height admission, session start and dispute limits and "
                  "the bound on waiting requests.")
    people = [(Key(f"cap-ben-{i}"), Key(f"cap-work-{i}")) for i in range(65)]
    enrolled = {}
    for i, (ben, work) in enumerate(people):
        height = 1 + i // 16
        if i == 64:
            sc.add(1, enrollment(cx, r1, ben, work, 1, O + 86_400, 0), "LIMIT",
                   "seventeenth admission record at one height")
            height = 5
        enrolled[i] = sc.add(height, enrollment(cx, r1, ben, work, 1, O + 86_400, height - 1))
    requests = {}
    for i, (ben, work) in enumerate(people):
        height = 6 + i // 16
        expect = "LIMIT" if i == 64 else "ACCEPTED"
        requests[i] = sc.add(height, request(cx, r1, enrolled[i], work, ben, 1, height - 1),
                             expect, "a 65th waiting request" if i == 64 else "")
    for i in range(9):
        ben, work = people[i]
        sc.add(11, session_start(cx, r1, requests[i], ben, work, 0, start(1)),
               "LIMIT" if i == 8 else "ACCEPTED", "ninth new session at one height" if i == 8 else "")
    jobs = []
    for i in range(7):
        ben, work = people[i]
        jobs.append(sc.add(12, assignment(cx, r1, need_transition(100 + i), AUDIT,
                                          inputs_replay(cx, 100 + i), ben, work, requests[i].id,
                                          0, 2, 0, lane=i)))
    deliveries = []
    for job in jobs:
        chal = sc.add(25, challenge(cx, r1, job, 24))
        out = label("cap-out-" + job.id.hex()[:8])
        ev = evidence(job, out)
        sealed = sc.add(32, seal(cx, r1, job, chal, out, ev))
        deliveries.append(sc.add(33, delivery(cx, r1, job, sealed, ev)))
    disputants = [Key(f"cap-disputant-{i}") for i in range(5)]
    for index, (job, deliv) in enumerate(zip(jobs, deliveries)):
        for d in range(4):
            expect = "LIMIT" if index == 6 and d == 0 else "ACCEPTED"
            if index == 6 and d > 0:
                continue
            sc.add(40, dispute(cx, r1, job, deliv, disputants[d]), expect,
                   "25th dispute at one height" if expect == "LIMIT" else "")
    sc.add(41, dispute(cx, r1, jobs[0], deliveries[0], disputants[4]), "LIMIT",
           "a fifth dispute for one assignment")
    sc.add(41, dispute(cx, r1, jobs[6], deliveries[6], disputants[0]))
    return sc


def slot_evidence():
    r1 = Rule("p1", 1, 0)
    cx = Context(rules=[r1])
    sc = Scenario("slot-evidence", cx, "Timing windows, bindings, selections and dispositions "
                  "of single jobs, a wrong task with a matching final digest and a stop.")
    ben, work, device = Key("ev-beneficiary"), Key("ev-worker"), Key("ev-device")
    other = Key("ev-other")
    enrolled = sc.add(1, enrollment(cx, r1, ben, work, 1, O + 86_400, 0))
    sc.add(1, enrollment(cx, r1, ben, device, 2, O + 86_400, 0))
    req = sc.add(2, request(cx, r1, enrolled, work, ben, 1, 1, mask=31, size=2, jobs=2))
    sc.add(3, session_start(cx, r1, req, ben, work, 0, start(1)))
    session = req.id
    obj = label("segment-7")

    def job(slot, height, *, service=AUDIT, lane=0, trigger=0, need=None, inputs=None,
            worker=work, **extra):
        need = need_transition(height) if need is None else need
        inputs = inputs_replay(cx, height) if inputs is None else inputs
        return assignment(cx, r1, need, service, inputs, ben, worker, session, 0, slot, trigger,
                          lane=lane, **extra)

    sc.add(4, job(1, 1, weight=10), "INCONSISTENT", "weight doubles only after 60 slots")
    sc.add(4, job(1, 1, program=label("other-program")), "BINDING_MISMATCH",
           "program differs from the pinned policy")
    sc.add(4, job(1, 1, max_input=2_097_153), "LIMIT", "input above the size class")
    sc.add(4, job(2, 1, trigger=1), "INCONSISTENT", "a future trigger cannot age the work")
    sc.add(4, job(61, 1), "BINDING_MISMATCH", "slot outside the cycle")
    sc.add(4, job(1, 1, attempt=2), "INCONSISTENT", "attempts start at 1")
    j1 = sc.add(4, job(1, 1))
    sc.add(4, job(1, 1, lane=3), "CONFLICT", "same need with an unresolved attempt")
    sc.add(4, job(1, 2, lane=0), "CONFLICT", "lane 0 is live")
    sc.add(4, job(1, 3, lane=1, worker=device))
    sc.add(4, job(1, 4, lane=2), "LIMIT", "two jobs per beneficiary in this slot")

    s = 12
    sc.add(s - 1, challenge(cx, r1, j1, s - 1), "OUTSIDE_WINDOW", "opening before the slot")
    sc.add(s, challenge(cx, r1, j1, s), "OUTSIDE_WINDOW", "the opening block must be final")
    sc.add(s + 2, challenge(cx, r1, j1, s + 1), "OUTSIDE_WINDOW",
           "not the first header of the slot")
    sc.add(s + 1, challenge(cx, r1, j1, s, generator=label("bad-generator")), "BINDING_MISMATCH")
    sc.add(s + 1, challenge(cx, r1, j1, s, opening_id=label("fork")), "STALE",
           "opening on another fork")
    c1 = sc.add(s + 1, challenge(cx, r1, j1, s))
    out = label("out-1")
    ev = evidence(j1, out)
    sc.add(s + 7, seal(cx, r1, j1, c1, out, ev), "OUTSIDE_WINDOW", "seal at s+35")
    sc.add(s + 8, seal(cx, r1, j1, c1, out, ev, signer=device), "BAD_SIGNATURE")
    sc.add(s + 8, seal(cx, r1, j1, c1, out, ev, slot=2), "BINDING_MISMATCH", "slot")
    sc.add(s + 8, seal(cx, r1, j1, c1, out, ev, session=label("other-session")),
           "BINDING_MISMATCH", "session")
    sc.add(s + 8, seal(cx, r1, j1, c1, out, ev, cycle=1), "BINDING_MISMATCH", "cycle")
    sc.add(s + 8, seal(cx, r1, j1, c1, out, ev, worker=device, signer=device),
           "BINDING_MISMATCH", "key of another device")
    s1 = sc.add(s + 8, seal(cx, r1, j1, c1, out, ev))
    sc.add(s + 9, seal(cx, r1, j1, c1, label("other"), evidence(j1, label("other"))),
           "CONFLICT", "a second seal")
    sc.add(s + 12, seal(cx, r1, j1, c1, label("late"), evidence(j1, label("late"))),
           "OUTSIDE_WINDOW", "seal at e")
    sc.add(s + 8, delivery(cx, r1, j1, s1, ev), "OUTSIDE_WINDOW", "same height as the seal")
    sc.add(s + 9, delivery(cx, r1, j1, s1, evidence(j1, out, program=label("program-x"))),
           "BINDING_MISMATCH", "evidence that is not the sealed answer")
    d1 = sc.add(s + 24, delivery(cx, r1, j1, s1, ev))
    sc.add(s + 25, coverage(cx, r1, j1, d1, work, out), "BINDING_MISMATCH",
           "the worker cannot check itself")
    sc.add(s + 25, coverage(cx, r1, j1, d1, device, out), "BINDING_MISMATCH",
           "a sibling device of the beneficiary")
    sc.add(s + 25, coverage(cx, r1, j1, d1, CHECKER, out, verifier=label("other-verifier")),
           "BINDING_MISMATCH", "verifier differs from the assignment")
    sc.add(s + 25, coverage(cx, r1, j1, d1, CHECKER, label("other-output")), "INCONSISTENT",
           "confirmation of another output")
    sc.add(s + 23, coverage(cx, r1, j1, d1, CHECKER, out), "UNKNOWN_REFERENCE",
           "no delivery yet")
    sc.add(s + 25, coverage(cx, r1, j1, d1, CHECKER, out))
    sc.add(s + 26, coverage(cx, r1, j1, d1, CHECKER, out, result=2), "CONFLICT",
           "a second result from the same checker")
    sc.add(s + 26, dispute(cx, r1, j1, d1, work), "BINDING_MISMATCH", "self dispute")
    disp = sc.add(s + 36, dispute(cx, r1, j1, d1, other))
    sc.add(s + 36, dispute(cx, r1, j1, d1, other, evidence_bytes=b"again"), "CONFLICT",
           "one dispute per disputant")
    sc.add(s + 37, dispute(cx, r1, j1, d1, Key("ev-late")), "STALE", "the job already closed")
    sc.add(s + 37, coverage(cx, r1, j1, d1, Key("ev-checker-2"), out), "STALE",
           "the job already closed")
    sc.add(s + 35, outcome(cx, r1, j1, 1, 0, 5), "PREMATURE")
    sc.add(s + 36, outcome(cx, r1, j1, 1, 0, 5, slot=2), "BINDING_MISMATCH", "slot")
    sc.add(s + 36, outcome(cx, r1, j1, 1, 0, 10), "INCONSISTENT", "weight")
    sc.add(s + 36, outcome(cx, r1, j1, 4, 3, 0), "INCONSISTENT", "a delivery exists")
    sc.add(s + 36, outcome(cx, r1, j1, 6, 3, 0, label("unknown-dispute")), "INCONSISTENT",
           "refutation names no retained dispute")
    sc.add(s + 36, outcome(cx, r1, j1, 6, 3, 0, disp.id))
    sc.add(s + 37, job(7, 1, attempt=2))
    sc.add(s + 37, job(7, 1, attempt=3, lane=1), "CONFLICT", "attempt 2 is unresolved")
    sc.add(s + 37, job(7, 9, lane=1, trigger=200), "MALFORMED", "slot not after its trigger")

    # Slot 2: the same final digest for two tasks.
    ja = sc.add(5, job(2, 10, lane=0))
    jb = sc.add(5, job(2, 11, lane=1, worker=device))
    ca = sc.add(25, challenge(cx, r1, ja, 24))
    cb = sc.add(25, challenge(cx, r1, jb, 24))
    same = label("same-final-digest")
    eva = evidence(ja, same)
    sa = sc.add(32, seal(cx, r1, ja, ca, same, eva))
    sb = sc.add(32, seal(cx, r1, jb, cb, same, eva))
    sc.add(33, delivery(cx, r1, jb, sb, eva), "BINDING_MISMATCH",
           "A's sealed evidence under B's task: inputs digest of another task")
    sc.add(33, delivery(cx, r1, ja, sb, eva), "BINDING_MISMATCH", "seal of another task")
    da = sc.add(33, delivery(cx, r1, ja, sa, eva))
    sc.add(35, coverage(cx, r1, ja, da, CHECKER, same, result=2))
    sc.add(60, outcome(cx, r1, ja, 1, 0, 5), "INCONSISTENT", "no confirmation")
    sc.add(60, outcome(cx, r1, ja, 5, 3, 0))
    jb_out = sc.add(60, outcome(cx, r1, jb, 4, 3, 0))
    ja_out = outcome(cx, r1, ja, 5, 3, 0)
    sc.add(61, summary(cx, r1, 40, 0, None, []), "UNKNOWN_REFERENCE", "no assignment in slot 40")
    sc.add(61, summary(cx, r1, 2, 0, 0, [ja_out, jb_out]))
    sc.add(62, summary(cx, r1, 2, 0, 0, [ja_out, jb_out], root=label("other")), "CONFLICT",
           "a second final summary")

    # Slot 3: missing stages.
    jn = sc.add(5, job(3, 20, lane=0))
    jm = sc.add(5, job(3, 21, lane=1, worker=device))
    sc.add(72, outcome(cx, r1, jn, 3, 3, 0), "INCONSISTENT", "no challenge, so NO_OPEN")
    sc.add(72, outcome(cx, r1, jn, 2, 1, 0))
    sc.add(37, challenge(cx, r1, jm, 36))
    sc.add(72, outcome(cx, r1, jm, 3, 3, 0))

    # Slot 5: selections derived from the challenge.
    js = sc.add(6, job(5, 0, service=SAMPLE, need=need_publication(obj),
                       inputs=inputs_sampling(obj)))
    cs = sc.add(61, challenge(cx, r1, js, 60))
    good = selection_for(js, cs)
    bad = sorted(good[:-1] + [next(v for v in range(16) if v not in good)])
    sout = label("sample-output")
    evs = evidence(js, sout, selection=bad)
    ss = sc.add(68, seal(cx, r1, js, cs, sout, evs))
    sc.add(69, delivery(cx, r1, js, ss, evs), "INCONSISTENT",
           "positions not derived from the challenge")
    jc = sc.add(6, job(5, 0, service=CUSTODY, need=need_custody(obj, 2, 0), lane=1,
                       worker=device, inputs=inputs_custody(10_000_000, 65_536, 4, 0)))
    cc = sc.add(61, challenge(cx, r1, jc, 60))
    cout = label("custody-output")
    evc = evidence(jc, cout, selection=selection_for(jc, cc))
    sealed = sc.add(68, seal(cx, r1, jc, cc, cout, evc))
    sc.add(69, delivery(cx, r1, jc, sealed, evc))
    sc.add(6, job(6, 30, service=REPAIR, need=need_repair(obj, 1, 5),
                  inputs=inputs_fragment(obj, 1)))
    sc.add(6, job(6, 31, service=EXECUTION, lane=1, need=need_transition(31),
                  inputs=inputs_execution(cx, 31)))

    # Slot 4: late delivery, confirmation and dispute.
    jl = sc.add(5, job(4, 60, lane=0))
    jk = sc.add(5, job(4, 61, lane=1, worker=device))
    cl = sc.add(49, challenge(cx, r1, jl, 48))
    ck = sc.add(49, challenge(cx, r1, jk, 48))
    lout, kout = label("l-out"), label("k-out")
    evl, evk = evidence(jl, lout), evidence(jk, kout)
    sl = sc.add(56, seal(cx, r1, jl, cl, lout, evl))
    sk = sc.add(56, seal(cx, r1, jk, ck, kout, evk))
    sc.add(73, delivery(cx, r1, jk, sk, evk), "OUTSIDE_WINDOW", "after e+60")
    dl = sc.add(72, delivery(cx, r1, jl, sl, evl))
    sc.add(85, coverage(cx, r1, jl, dl, CHECKER, lout), "OUTSIDE_WINDOW", "after e+120")
    sc.add(85, dispute(cx, r1, jl, dl, other), "OUTSIDE_WINDOW", "after e+120")
    sc.add(86, outcome(cx, r1, jl, 5, 3, 0))
    sc.add(86, outcome(cx, r1, jk, 4, 3, 0))

    # Slot 8: a cancellation before opening frees the lane for a replacement.
    jx = sc.add(7, job(8, 40))
    sc.add(90, outcome(cx, r1, jx, 7, 1, 0))
    sc.add(91, job(8, 41))
    jy = sc.add(7, job(9, 42))
    sc.add(113, outcome(cx, r1, jy, 7, 1, 0), "INCONSISTENT", "cancellation after s+20")

    # Slot 10: a stop at O+625 cancels the partial slice.
    jz = sc.add(7, job(10, 50))
    cz = sc.add(121, challenge(cx, r1, jz, 120))
    sc.add(125, stop(cx, r1, session, ben, work, 2, 124))
    zout = label("z-out")
    sc.add(128, seal(cx, r1, jz, cz, zout, evidence(jz, zout)), "STALE",
           "the session stopped before the slice ended")
    sc.add(126, job(12, 51), "STALE", "no new work after a stop")
    sc.add(125, outcome(cx, r1, jz, 1, 0, 5), "INCONSISTENT", "the stop canceled the slice")
    sc.add(126, outcome(cx, r1, jz, 7, 2, 0))
    return sc


def profiles():
    r1 = Rule("p1", 1, 0)
    r2 = Rule("p2", 2, 400, fallbacks=[AUDIT])
    cx = Context(rules=[r1, r2])
    sc = Scenario("profiles", cx, "Profile 2 activates at height 400. Profile 1 obligations "
                  "keep their rules, a pinned slot keeps its policy and REPAIR rounds follow "
                  "ADR 0023.")
    ben, work = Key("pr-beneficiary"), Key("pr-worker")
    e1 = sc.add(300, enrollment(cx, r1, ben, work, 1, O + 86_400, 299))
    sc.add(300, enrollment(cx, r2, ben, work, 2, O + 86_400, 299), "INACTIVE",
           "profile 2 before activation")
    rq = sc.add(301, request(cx, r1, e1, work, ben, 1, 300, mask=31, jobs=2))
    sc.add(302, session_start(cx, r1, rq, ben, work, 0, start(26)))
    session = rq.id
    old = sc.add(310, assignment(cx, r1, need_transition(300), AUDIT, inputs_replay(cx, 300), ben,
                                 work, session, 0, 34, 25))
    done = full_slot(sc, cx, r1, old)
    sc.add(405, assignment(cx, r1, need_transition(301), AUDIT, inputs_replay(cx, 301), ben,
                           work, session, 0, 35, 25), "INACTIVE",
           "a new profile 1 obligation after activation")
    sc.add(405, assignment(cx, r1, need_transition(302), AUDIT, inputs_replay(cx, 302), ben,
                           work, session, 0, 34, 25, lane=1))
    sc.add(405, assignment(cx, r2, need_transition(303), AUDIT, inputs_replay(cx, 303), ben,
                           work, session, 0, 34, 25, lane=2), "INACTIVE",
           "slot 34 is pinned to the profile 1 rule")
    p1_seal = seal(cx, r1, old, done["challenge"], done["output"], done["evidence"])
    seal_height = cx.height_at(start(34) + 41)
    sc.add(seal_height, prefix(2, 7) + p1_seal.bytes[8:], "WRONG_PROFILE",
           "a profile 2 prefix under the profile 1 rule")
    sc.add(seal_height, seal(cx, r2, old, done["challenge"], done["output"], done["evidence"]),
           "INACTIVE", "evidence names a rule other than its assignment's")

    end = start(26) + HOUR
    e2 = None
    boundary = None
    for cycle in (1, 2, 3):
        window = cx.height_at(end - 60)
        if e2 is None:
            e2 = sc.add(window - 2, enrollment(cx, r2, ben, work, 2, O + 86_400, window - 3))
        rn = sc.add(window, request(cx, r2, e2, work, ben, 1 + cycle, window - 1, kind=2,
                                    session=session, cycle=cycle, mask=31, jobs=2))
        sc.add(cx.height_at(end), session_start(cx, r2, rn, ben, work, cycle, end,
                                                session=session))
        if boundary is None:
            boundary = cx.height_at(end)
        end += HOUR
    obj = label("repair-object")
    rneed = need_repair(obj, 3, 40)
    trigger = slot_of(cx.time(boundary)) - 10

    def repair(slot, attempt, round_=0, original=None, lane=0, trig=trigger, **extra):
        return assignment(cx, r2, rneed, REPAIR, inputs_fragment(obj, 3), ben, work, session,
                          (slot - 26) // 60, slot, trig, attempt=attempt, round_=round_,
                          original=original, lane=lane, **extra)

    first_slot = slot_of(cx.time(boundary))
    sc.add(boundary, repair(first_slot + 1, 1, verifier=binding(label("v"), 1, label("d"))),
           "BINDING_MISMATCH", "verifier differs from the policy")
    sc.add(boundary, repair(first_slot + 1, 1, checker=work), "MALFORMED",
           "the checker cannot be the work key")
    sc.add(boundary, repair(first_slot + 1, 1, checker=ben), "BINDING_MISMATCH",
           "the checker cannot be the beneficiary")
    height = boundary
    close = boundary
    for attempt in range(1, 4):
        slot = first_slot + 1 + 4 * (attempt - 1)
        if attempt == 3:
            sc.add(height, repair(first_slot + 14, 1, round_=1, original=trigger,
                                  trig=first_slot + 9, lane=2),
                   "PREMATURE", "round 0 still has an attempt and slots left")
        job = sc.add(height, repair(slot, attempt), note=f"attempt {attempt}")
        close = cx.height_at(start(slot) + Q + G)
        sc.add(close, outcome(cx, r2, job, 2, 1, 0))
        height = close + 1
    sc.add(height, repair(first_slot + 20, 3), "LIMIT", "the round used three attempts")
    review = slot_of(cx.time(close)) + 120
    review_height = cx.height_at(start(review))
    sc.add(review_height - 12, repair(review + 1, 1, round_=1, original=trigger, trig=review - 1,
                                      lane=1),
           "INCONSISTENT", "the new trigger precedes the earliest review slot")
    accepted = sc.add(review_height, repair(review + 1, 1, round_=1, original=trigger,
                                            trig=review, lane=1))
    sc.add(review_height, repair(review + 3, 1, round_=3, original=trigger, trig=review, lane=2),
           "INCONSISTENT", "round 3 skips round 2")
    done2 = full_slot(sc, cx, r2, accepted)
    sc.add(done2["close"] + 1, repair(review + 10, 2, round_=1, original=trigger, trig=review),
           "CONSUMED", "the repair need was consumed")
    return sc


def pause_case():
    validators = []
    for index, (weight, operator) in enumerate([(40, "op-a"), (27, "op-a"), (20, "op-b"),
                                                (13, "op-c")]):
        key = Key(f"validator-{index}")
        validators.append({"id": H("VALIDATOR", key.public), "key": key, "weight": weight,
                           "operator": label(operator)})
    r2 = Rule("pause", 2, 0, fallbacks=[AUDIT])
    cx = Context(rules=[r2], validators=validators)
    sc = Scenario("pause", cx, "Supermajority pauses of the AUDIT primary verifier, which has "
                  "a pinned fallback, and of the REPAIR verifier, which has none.")
    ben, work = Key("pa-beneficiary"), Key("pa-worker")
    e = sc.add(1, enrollment(cx, r2, ben, work, 1, O + 86_400, 0))
    rq = sc.add(2, request(cx, r2, e, work, ben, 1, 1, mask=31, jobs=2))
    sc.add(3, session_start(cx, r2, rq, ben, work, 0, start(1)))
    session = rq.id
    obj = label("paused-object")

    def audit(slot, height, lane=0):
        return assignment(cx, r2, need_transition(height), AUDIT, inputs_replay(cx, height), ben,
                          work, session, 0, slot, 0, lane=lane)

    def repair(slot, position, lane=1):
        return assignment(cx, r2, need_repair(obj, position, 3), REPAIR,
                          inputs_fragment(obj, position), ben, work, session, 0, slot, 0,
                          lane=lane)

    closed = sc.add(4, repair(1, 0, lane=0))
    full_slot(sc, cx, r2, closed)
    jf = sc.add(4, audit(2, 2))
    jr = sc.add(4, repair(2, 1))
    jg = sc.add(4, audit(3, 3))
    cf = sc.add(25, challenge(cx, r2, jf, 24))
    cr = sc.add(25, challenge(cx, r2, jr, 24))
    out_f, out_r = label("f-out"), label("r-out")
    ev_f, ev_r = evidence(jf, out_f), evidence(jr, out_r)
    sf = sc.add(32, seal(cx, r2, jf, cf, out_f, ev_f))
    sr = sc.add(32, seal(cx, r2, jr, cr, out_r, ev_r))
    df = sc.add(33, delivery(cx, r2, jf, sf, ev_f))
    dr = sc.add(33, delivery(cx, r2, jr, sr, ev_r))
    sc.add(34, coverage(cx, r2, jf, df, CHECKER, out_f))
    sc.add(34, coverage(cx, r2, jr, dr, CHECKER, out_r))
    sc.add(34, coverage(cx, r2, jf, df, Key("pa-other-checker"), out_f), "BINDING_MISMATCH",
           "not the reserved checker")
    sc.add(34, coverage(cx, r2, jr, dr, CHECKER, out_r, path=2,
                        verifier=binding(label("x"), 1, label("y"))), "BINDING_MISMATCH",
           "REPAIR has no pinned fallback")
    cg = sc.add(37, challenge(cx, r2, jg, 36))
    out_g = label("g-out")
    ev_g = evidence(jg, out_g)
    sg = sc.add(44, seal(cx, r2, jg, cg, out_g, ev_g))
    dg = sc.add(45, delivery(cx, r2, jg, sg, ev_g))
    sc.add(46, dispute(cx, r2, jg, dg, Key("pa-disputant"), contradiction=1))

    v = validators
    audit_verifier = r2.services[AUDIT]["verifier"]
    repair_verifier = r2.services[REPAIR]["verifier"]
    h = 50

    def batch(service, verifier, parent, sequence, approvers, effective, **extra):
        return pause(cx, r2, service, verifier, parent, sequence, approvers, effective=effective,
                     **extra)

    # Approvals accumulate in batches: AUDIT takes effect at 51 and REPAIR at 52.
    sc.add(40, batch(AUDIT, audit_verifier, 39, 1, [v[0], v[1]], 51),
           note="67 of 100 weight from one operator stays pending")
    sc.add(41, batch(AUDIT, audit_verifier, 39, 1, [v[1], v[2]], 51), "CONFLICT",
           "v1 already approved this decision")
    sc.add(41, batch(AUDIT, audit_verifier, 39, 1, [v[2]], 51,
                     sign_with={v[2]["id"]: v[3]["key"]}), "BAD_SIGNATURE")
    sc.add(41, batch(AUDIT, audit_verifier, 39, 1, [v[2]], 51,
                     evidence_commitment=label("other-evidence")), "CONFLICT",
           "a second undecided decision for the binding")
    sc.add(41, batch(REPAIR, repair_verifier, 40, 2, [v[2]], 52), "INCONSISTENT",
           "registry sequence skips 1")
    sc.add(41, batch(AUDIT, binding(label("unknown"), 1, label("d")), 39, 1, [v[2]], 51),
           "UNKNOWN_REFERENCE", "unregistered verifier")
    sc.add(41, batch(AUDIT, audit_verifier, 41, 1, [v[2]], 51), "STALE",
           "the parent is not below the inclusion height")
    sc.add(41, batch(AUDIT, audit_verifier, 39, 1, [v[2]], 168), "MALFORMED",
           "a window of 129 heights")
    sc.add(41, batch(AUDIT, audit_verifier, 39, 1, [v[2]], 51),
           note="87 of 100 weight from two operators approves")
    sc.add(41, batch(REPAIR, repair_verifier, 40, 2, [v[0], v[1], v[2]], 52), "LIMIT",
           "one pause record per height")
    sc.add(42, batch(AUDIT, audit_verifier, 39, 1, [v[3]], 51), "STALE",
           "the decision is already approved")
    sc.add(42, batch(REPAIR, repair_verifier, 41, 1, [v[1], v[3]], 52), "STALE",
           "registry sequence 1 is spent")
    sc.add(42, batch(REPAIR, repair_verifier, 41, 2, [v[1], v[3]], 52))
    sc.add(43, batch(REPAIR, repair_verifier, 41, 2, [v[0]], 52))
    sc.add(h + 1, audit(6, 5), "PAUSED", "new work through the paused verifier")
    sc.add(h, audit(6, 6, lane=1), note="AUDIT is not paused before its effective height")
    sc.add(h + 3, coverage(cx, r2, jf, df, CHECKER, out_f, path=2))
    sc.add(h + 4, coverage(cx, r2, jg, dg, CHECKER, out_g), "PAUSED", "the primary path is paused")
    sc.add(h + 4, coverage(cx, r2, jg, dg, CHECKER, out_g, path=2))
    sc.add(60, outcome(cx, r2, jr, 1, 0, 20), "PAUSED",
           "the primary confirmation no longer counts and no fallback exists")
    sc.add(60, outcome(cx, r2, jf, 8, 1, 0), "INCONSISTENT", "the fallback path confirmed")
    jr_out = sc.add(60, outcome(cx, r2, jr, 8, 1, 0))
    jf_out = sc.add(60, outcome(cx, r2, jf, 1, 0, 5))
    sc.add(60, summary(cx, r2, 2, 5, None, [jf_out, jr_out]))
    sc.add(61, credit(cx, r2, 2, ben, session, 0, 1, 61, 1, 0), "PREMATURE",
           "the cycle is unresolved")
    sc.add(72, outcome(cx, r2, jg, 1, 0, 5))
    sc.add(73, assignment(cx, r2, need_transition(2), EXECUTION, inputs_execution(cx, 2), ben,
                          work, session, 0, 20, 0, lane=1),
           "CONSUMED", "EXECUTION shares the transition key that AUDIT consumed in slot 2")
    sc.add(73, assignment(cx, r2, need_transition(40), EXECUTION, inputs_execution(cx, 40), ben,
                          work, session, 0, 20, 3, lane=1))
    sc.add(80, stop(cx, r2, session, ben, ben, 1, 79))
    return sc


def pause_threshold():
    validators = []
    for index in range(3):
        key = Key(f"equal-validator-{index}")
        validators.append({"id": H("VALIDATOR", key.public), "key": key, "weight": 33,
                           "operator": label(f"equal-operator-{index}")})
    v = sorted(validators, key=lambda entry: entry["id"])
    r2 = Rule("threshold", 2, 0)
    cx = Context(rules=[r2], validators=validators)
    sc = Scenario("pause-threshold", cx, "Exactly two thirds of the weight never approves. A "
                  "lapsed decision frees its binding and a later decision approves in two "
                  "batches.")
    verifier = r2.services[AUDIT]["verifier"]
    sc.add(10, pause(cx, r2, AUDIT, verifier, 9, 1, [v[0], v[1]], effective=12),
           note="66 of 99 weight is exactly two thirds")
    sc.add(11, pause(cx, r2, AUDIT, verifier, 9, 1, [v[1]], effective=12), "CONFLICT",
           "a counted validator")
    sc.add(12, pause(cx, r2, AUDIT, verifier, 9, 1, [v[2]], effective=12), "OUTSIDE_WINDOW",
           "the decision lapsed at its effective height")
    sc.add(13, pause(cx, r2, AUDIT, verifier, 12, 1, [v[0], v[1]], effective=20),
           note="the lapsed decision no longer blocks the binding")
    sc.add(14, pause(cx, r2, AUDIT, verifier, 12, 1, [v[2]], effective=20))
    sc.add(15, pause(cx, r2, AUDIT, verifier, 14, 2, [v[0], v[1], v[2]], effective=20), "STALE",
           "the binding is already paused")
    return sc


def archive():
    r2 = Rule("archive", 2, 0)
    cx = Context(rules=[r2])
    sc = Scenario("archive", cx, "Protocol packages, bindings, recovery and handover.")
    files = [("bin/verifier", 200_000, label("verifier-bin")),
             ("docs/spec.md", 4_000, label("spec")),
             ("vectors/cases.json", 9_000, label("cases"))]
    base = package(4, [("vectors/a.json", 10, label("a"))])
    sc.add(1, package(2, files, [label("missing-dependency")]), "UNKNOWN_REFERENCE",
           "dependency not recorded")
    sc.add(1, base)
    verifier = sc.add(1, package(2, files, [base.id]))
    sc.add(1, verifier.bytes, "DUPLICATE")
    sc.add(2, package_binding(cx, r2, 2, 3, 1, label("upgrade-2"), verifier.id), "INCONSISTENT",
           "activation without approval")
    sc.add(2, package_binding(cx, r2, 2, 2, 1, label("upgrade-2"), label("not-a-package")),
           "UNKNOWN_REFERENCE")
    sc.add(2, package_binding(cx, r2, 2, 2, 3, label("upgrade-2"), verifier.id), "PREMATURE",
           "event above the inclusion height")
    approval = sc.add(2, package_binding(cx, r2, 2, 2, 1, label("upgrade-2"), verifier.id))
    sc.add(2, approval.bytes, "DUPLICATE")
    sc.add(2, package_binding(cx, r2, 3, 2, 1, label("upgrade-2"), verifier.id), "CONFLICT",
           "the same event and package with another version")
    sc.add(3, package_binding(cx, r2, 2, 3, 2, label("upgrade-2-activation"), verifier.id))
    sc.add(4, package_binding(cx, r2, 2, 4, 3, label("upgrade-2-cancel"), verifier.id),
           "INCONSISTENT", "cancellation after activation")
    sc.add(4, package_binding(cx, r2, 1, 1, 0, label("genesis"), base.id))
    obj = label("segment-object")
    provider, checker_operator = label("operator-dest"), label("operator-checker")
    checker = Key("archive-checker")
    sc.add(5, recovery(cx, r2, 4, 1, obj, 2, provider, checker_operator, checker,
                       challenge_value=label("predictable")), "MALFORMED",
           "challenge not derived from the anchor")
    sc.add(5, recovery(cx, r2, 4, 3, label("unknown-package"), 0, provider, checker_operator,
                       checker), "UNKNOWN_REFERENCE", "the package is not a recorded manifest")
    sc.add(200, recovery(cx, r2, 50, 1, obj, 9, provider, checker_operator, checker), "STALE",
           "anchor older than 600 seconds")
    rec = sc.add(5, recovery(cx, r2, 4, 1, obj, 2, provider, checker_operator, checker))
    sc.add(5, recovery(cx, r2, 4, 1, obj, 2, provider, checker_operator, checker, result=2),
           "CONFLICT", "a second record for the same anchor and provider")
    failed = sc.add(5, recovery(cx, r2, 3, 1, obj, 2, provider, checker_operator, checker,
                                result=2))
    sc.add(6, recovery(cx, r2, 4, 3, verifier.id, 0, provider, checker_operator, checker,
                       build=label("build-output")))
    old_key, new_key = Key("custodian-old"), Key("custodian-new")
    source = (label("operator-source"), old_key)
    dest = (provider, new_key)
    sc.add(6, handover(cx, r2, 5, 1, obj, 2, source, dest, failed.id), "INCONSISTENT",
           "the cited recovery failed")
    sc.add(6, handover(cx, r2, 5, 1, obj, 3, source, dest, rec.id), "BINDING_MISMATCH",
           "position differs from the recovery")
    sc.add(6, handover(cx, r2, 5, 1, obj, 2, (label("operator-x"), old_key),
                       (label("operator-y"), new_key), rec.id), "BINDING_MISMATCH",
           "destination is not the recovered provider")
    sc.add(5, handover(cx, r2, 4, 1, obj, 2, source, dest, rec.id), "PREMATURE",
           "the recovery is not at an earlier height")
    sc.add(6, handover(cx, r2, 5, 1, obj, 2, source, dest, label("no-recovery")),
           "UNKNOWN_REFERENCE")
    moved = sc.add(6, handover(cx, r2, 5, 1, obj, 2, source, dest, rec.id))
    sc.add(6, moved.bytes, "DUPLICATE")
    sc.add(7, handover(cx, r2, 6, 1, obj, 2, source, dest, rec.id), "STALE",
           "the source is no longer the holder")
    return sc


# --- codec vectors ----------------------------------------------------------------

def codec_vectors(scenarios):
    seen, vectors = set(), []
    steps = [step for sc in scenarios for step in sc.ordered()]
    # Prefer accepted records, then any decodable record of a missing pair.
    steps = ([s for s in steps if s[4] == "ACCEPTED"] +
             [s for s in steps if s[4] not in ("ACCEPTED", "MALFORMED", "BAD_SIGNATURE",
                                               "WRONG_PROFILE")])
    for _, _, _, data, _, _ in steps:
        kind = int.from_bytes(data[6:8], "big")
        profile = int.from_bytes(data[4:6], "big") - 0x5000
        if (profile, kind) in seen:
            continue
        seen.add((profile, kind))
        vectors.append({"name": f"p{profile}-{NAMES[kind].lower()}", "hex": data.hex(),
                        "valid": True, "id": record_id(data).hex()})
    expected = {(1, k) for k in range(1, 14)} | {(2, k) for k in range(1, 19)}
    assert seen == expected, sorted(expected - seen)
    return vectors


def malformed(valid, cx):
    base = {v["name"]: bytes.fromhex(v["hex"]) for v in valid}
    r1, r2 = Rule("p1", 1, 0), Rule("p2", 2, 0)
    bad = []

    def add(name, data, reason):
        bad.append({"name": name, "hex": bytes(data).hex(), "valid": False, "reason": reason})

    for name, data in base.items():
        add(name + "-truncated", data[:-1], "truncated")
        add(name + "-trailing", data + b"\0", "trailing byte")
    seal_bytes = base["p1-seal"]
    clen = int.from_bytes(seal_bytes[8:12], "big")
    add("v1-prefix", b"NODO" + u16(1) + seal_bytes[6:], "V1 version")
    add("runtime-prefix", b"NODO" + u16(0) + seal_bytes[6:], "runtime version 0")
    add("wrong-magic", b"NODA" + seal_bytes[4:], "magic")
    add("unknown-kind", seal_bytes[:6] + u16(19) + seal_bytes[8:], "kind 19")
    add("kind-zero", seal_bytes[:6] + u16(0) + seal_bytes[8:], "kind 0")
    add("p1-pause", prefix(1, 14) + base["p2-pause"][8:], "kind 14 is profile 2 only")
    add("p1-package", prefix(1, 15) + base["p2-package"][8:], "kind 15 is profile 2 only")
    add("oversized-credit", base["p1-credit"] + bytes(300), "above the 256 byte cap")
    upper = bytearray(seal_bytes)
    upper[12] = ord("N")
    add("chain-uppercase", upper, "chain identifier alphabet")
    add("chain-empty", seal_bytes[:8] + u32(0) + seal_bytes[12 + clen:], "empty chain identifier")
    zero_genesis = bytearray(seal_bytes)
    zero_genesis[12 + clen:44 + clen] = bytes(32)
    add("zero-genesis", zero_genesis, "zero genesis hash")
    zero_rule = bytearray(seal_bytes)
    zero_rule[44 + clen:76 + clen] = bytes(32)
    add("zero-rule", zero_rule, "zero rule hash")
    overrun = bytearray(seal_bytes)
    overrun[8:12] = u32(0xFFFFFFF0)
    add("chain-length-overrun", overrun, "length beyond the input")
    flag = bytearray(base["p1-outcome"])
    flag[-1] = 2
    add("optional-flag", flag, "optional flag 2")

    ben, work = Key("mf-beneficiary"), Key("mf-worker")
    enroll = enrollment(cx, r1, ben, work, 1, O + 100, 0)
    add("same-keys", enrollment(cx, r1, ben, ben, 1, O + 100, 0).bytes, "equal keys")
    add("sequence-zero", enrollment(cx, r1, ben, work, 0, O + 100, 0).bytes, "sequence 0")
    add("negative-expiry", enrollment(cx, r1, ben, work, 1, -1, 0).bytes, "negative time")
    add("new-with-session", request(cx, r1, enroll, work, ben, 1, 0, session=label("s")).bytes,
        "NEW request with a session")
    add("renewal-cycle-zero", request(cx, r1, enroll, work, ben, 1, 0, kind=2,
                                      session=label("s"), cycle=0).bytes, "renewal of cycle 0")
    add("request-kind", request(cx, r1, enroll, work, ben, 1, 0, kind=3).bytes, "kind 3")
    add("mask-high-bit", request(cx, r1, enroll, work, ben, 1, 0, mask=0x21).bytes, "mask bit 5")
    add("mask-empty", request(cx, r1, enroll, work, ben, 1, 0, mask=0).bytes, "empty mask")
    add("three-jobs", request(cx, r1, enroll, work, ben, 1, 0, jobs=3).bytes, "max jobs 3")
    add("size-class-five", request(cx, r1, enroll, work, ben, 1, 0, size=5).bytes, "size class")
    add("stop-role", stop(cx, r1, label("s"), ben, ben, 3, 0).bytes, "signer role 3")
    session = label("session")
    obj = label("mf-object")

    def job(need, service, inputs, slot=10, trigger=5, rule=r1, **extra):
        return assignment(cx, rule, need, service, inputs, ben, work, session, 0, slot, trigger,
                          **extra).bytes

    add("service-need-mismatch", job(need_transition(3), REPAIR, inputs_replay(cx, 3)),
        "REPAIR with a transition need")
    audit_job = job(need_transition(3), AUDIT, inputs_replay(cx, 3))
    service_at = 8 + 4 + len(cx.chain) + 64 + 4 + len(need_transition(3))
    add("service-unknown", audit_job[:service_at] + u8(6) + audit_job[service_at + 1:],
        "service 6")
    add("execution-generation", job(need_transition(3, 1), EXECUTION, inputs_execution(cx, 3)),
        "EXECUTION needs generation 0")
    add("audit-range", job(need_transition(3), AUDIT, inputs_replay(cx, 4)),
        "range is not (h-1,h]")
    add("inputs-service", job(need_transition(3), AUDIT, inputs_execution(cx, 3)),
        "execution inputs for AUDIT")
    add("execution-work-id", job(need_transition(3), EXECUTION, inputs_execution(
        cx, 3, [component(2, 3, label("state-2"), label("state-3"), label("other"))])),
        "component work ID is not the need ID")
    add("repair-object", job(need_repair(obj, 1, 2), REPAIR, inputs_fragment(label("x"), 1)),
        "encoding commits another object")
    add("repair-position", job(need_repair(obj, 1, 2), REPAIR, inputs_fragment(obj, 2)),
        "position differs")
    add("repair-deficit-zero", job(need_repair(obj, 1, 0), REPAIR, inputs_fragment(obj, 1)),
        "deficit height 0")
    add("transition-height-zero", job(need_transition(0), AUDIT, inputs_replay(cx, 1)),
        "transition height 0")
    add("need-class", job(u8(5) + obj, SAMPLE, inputs_sampling(obj)), "need class 5")
    add("trigger-window", job(need_transition(3), AUDIT, inputs_replay(cx, 3), slot=126),
        "slot beyond trigger+120")
    add("trigger-not-before", job(need_transition(3), AUDIT, inputs_replay(cx, 3), slot=5),
        "slot equals trigger")
    add("attempt-four", job(need_transition(3), AUDIT, inputs_replay(cx, 3), attempt=4),
        "attempt 4")
    add("attempt-zero", job(need_transition(3), AUDIT, inputs_replay(cx, 3), attempt=0),
        "attempt 0")
    add("lane-eight", job(need_transition(3), AUDIT, inputs_replay(cx, 3), lane=8), "lane 8")
    add("weight-zero", job(need_transition(3), AUDIT, inputs_replay(cx, 3), weight=0), "weight 0")
    add("input-cap", job(need_transition(3), AUDIT, inputs_replay(cx, 3), max_input=8_388_609),
        "input above 8 MiB")
    add("units-cap", job(need_transition(3), AUDIT, inputs_replay(cx, 3), units=65_537),
        "verification above 65536 units")
    add("custody-recovery", job(need_custody(obj, 1, 0), CUSTODY,
                                inputs_custody(100_000, 4096, 4, 10)),
        "recovery not before the slot")
    add("custody-old-recovery", job(need_custody(obj, 1, 0), CUSTODY,
                                    inputs_custody(100_000, 4096, 4, 99), slot=1600,
                                    trigger=1550), "recovery older than 1440 slots")
    add("p2-round-trigger", job(need_transition(3), AUDIT, inputs_replay(cx, 3), rule=r2,
                                original=4), "round 0 with different triggers")
    add("p2-round-same-trigger", job(need_transition(3), AUDIT, inputs_replay(cx, 3), rule=r2,
                                     round_=1, original=5), "a later round needs a later trigger")
    add("p2-fallback-same", job(need_transition(3), AUDIT, inputs_replay(cx, 3), rule=r2,
                                fallback=r2.services[AUDIT]["verifier"]),
        "fallback equals the primary verifier")
    add("p2-version-zero", job(need_transition(3), AUDIT, inputs_replay(cx, 3), rule=r2,
                               verifier=binding(label("v"), 0, label("d"))), "verifier version 0")
    fake = Rec(1, 5, audit_job, slot=10, program=label("p"))
    add("outcome-accept-cause", outcome(cx, r1, fake, 1, 3, 5).bytes, "ACCEPTED with a cause")
    add("outcome-weight", outcome(cx, r1, fake, 4, 3, 5).bytes, "weight without acceptance")
    add("outcome-accept-zero", outcome(cx, r1, fake, 1, 0, 0).bytes, "ACCEPTED with weight 0")
    add("outcome-refutation", outcome(cx, r1, fake, 6, 3, 0).bytes, "REFUTED without a dispute")
    add("outcome-extra-refutation", outcome(cx, r1, fake, 5, 3, 0, label("d")).bytes,
        "a refutation without REFUTED")
    add("outcome-no-open-cause", outcome(cx, r1, fake, 2, 3, 0).bytes, "NO_OPEN with NO_EVIDENCE")
    add("outcome-cancel-cause", outcome(cx, r1, fake, 7, 3, 0).bytes, "CANCELED with NO_EVIDENCE")
    add("outcome-suspended-p1", outcome(cx, r1, fake, 8, 1, 0).bytes, "SUSPENDED in profile 1")
    add("summary-released", summary(cx, r1, 10, 50, None, [], released=1).bytes, "P formula")
    add("summary-qualified", summary(cx, r1, 10, 50, 51, []).bytes, "S above W")
    add("summary-target", summary(cx, r1, 10, 0, None, [], target=0, released=0).bytes,
        "target 0")
    add("credit-base-extra", credit(cx, r1, 10, ben, session, 0, 1, 5, 1, 1).bytes,
        "BASE with an extra amount")
    add("credit-supplement-base", credit(cx, r1, 10, ben, session, 0, 2, 5, 1, 1).bytes,
        "SUPPLEMENT with a base amount")
    add("credit-zero", credit(cx, r1, 10, ben, session, 0, 3, 5, 0, 0).bytes, "zero COMBINED")
    add("credit-phase", credit(cx, r1, 10, ben, session, 0, 4, 5, 1, 0).bytes, "phase 4")
    add("dispute-empty", dispute(cx, r1, fake, fake, work, evidence_bytes=b"").bytes,
        "empty counterevidence")
    add("dispute-class", dispute(cx, r1, fake, fake, work, contradiction=5).bytes,
        "contradiction 5")
    add("coverage-result", coverage(cx, r1, fake, fake, Key("mf-checker"), label("o"),
                                    result=3).bytes, "result 3")
    many = [{"id": label(f"many-{i}"), "key": ben, "weight": 1, "operator": label("op")}
            for i in range(129)]
    audit_binding = r2.services[AUDIT]["verifier"]
    add("pause-129-approvals", pause(cx, r2, AUDIT, audit_binding, 10, 1, many).bytes,
        "129 approvals in one batch")
    add("pause-no-approvals", pause(cx, r2, AUDIT, audit_binding, 10, 1, []).bytes,
        "empty batch")
    add("pause-window-1", pause(cx, r2, AUDIT, audit_binding, 10, 1, many[:1],
                                effective=11).bytes, "window of one height")
    add("pause-window-129", pause(cx, r2, AUDIT, audit_binding, 10, 1, many[:1],
                                  effective=139).bytes, "window of 129 heights")
    add("recovery-same-operator", recovery(cx, r2, 1, 1, obj, 0, label("op"), label("op"),
                                           Key("mf-checker")).bytes, "same operator")
    add("recovery-build-segment", recovery(cx, r2, 1, 1, obj, 0, label("op"), label("op2"),
                                           Key("mf-checker"), build=label("b")).bytes,
        "build identity for a segment")
    add("recovery-root", recovery(cx, r2, 1, 1, obj, 0, label("op"), label("op2"),
                                  Key("mf-checker"), fetched=label("other")).bytes,
        "recovered root differs from the object")
    add("handover-same-operator", handover(cx, r2, 1, 1, obj, 0, (label("op"), Key("h1")),
                                           (label("op"), Key("h2")), label("r")).bytes,
        "same operator")
    add("handover-class", handover(cx, r2, 1, 4, obj, 0, (label("op1"), Key("h1")),
                                   (label("op2"), Key("h2")), label("r")).bytes, "class 4")
    add("binding-genesis-height", package_binding(cx, r2, 1, 1, 4, label("g"), label("p")).bytes,
        "GENESIS above height 0")
    add("binding-version-zero", package_binding(cx, r2, 0, 2, 4, label("g"), label("p")).bytes,
        "protocol version 0")
    files = [("a/b", 10, label("ab"))]
    add("package-traversal", package(1, [("../x", 1, label("x"))]).bytes, "dot-dot segment")
    add("package-absolute", package(1, [("/x", 1, label("x"))]).bytes, "leading slash")
    add("package-trailing-slash", package(1, [("x/", 1, label("x"))]).bytes, "trailing slash")
    add("package-empty-segment", package(1, [("a//b", 1, label("x"))]).bytes, "empty segment")
    add("package-dot", package(1, [("a/./b", 1, label("x"))]).bytes, "dot segment")
    add("package-space", package(1, [("a b", 1, label("x"))]).bytes, "space in a path")
    add("package-long-path", package(1, [("p" * 193, 1, label("x"))]).bytes, "path of 193 bytes")
    add("package-unsorted", package(1, [("b", 1, label("b")), ("a", 1, label("a"))]).bytes,
        "unsorted paths")
    add("package-duplicate", package(1, [("a", 1, label("a")), ("a", 1, label("a"))]).bytes,
        "duplicate path")
    add("package-directory", package(1, [("a", 1, label("a"))] + files).bytes,
        "a file is also a directory")
    add("package-sum", package(1, files, total=11).bytes, "length sum")
    add("package-chunks", package(1, files, chunks=2).bytes, "chunk count")
    add("package-rules-size", package(1, [("rules.bin", 16_777_217, label("r"))]).bytes,
        "rules above 16 MiB")
    add("package-format", package(1, files, fmt=2).bytes, "format 2")
    add("package-kind", package(6, files).bytes, "package kind 6")
    add("package-no-files", package(1, [], total=1, chunks=1).bytes, "no files")
    low, high = sorted([label("dep-a"), label("dep-b")])
    add("package-dependency-order", package(1, files, [high, low], ordered=False).bytes,
        "unsorted dependencies")
    add("package-dependency-zero", package(1, files, [bytes(32)]).bytes, "zero dependency")
    return bad


def inputs_vectors(cx):
    vectors = []

    def add(name, data, valid, reason=""):
        entry = {"name": name, "hex": data.hex(), "valid": valid}
        if reason:
            entry["reason"] = reason
        vectors.append(entry)

    opening, mid, closing = label("s0"), label("s1"), label("s2")
    w = [label(f"work-{i}") for i in range(3)]

    def execution(components, start_root=opening, end_root=closing):
        return (u16(1) + u8(2) + label("proof-program") + u64(100) + u64(130) + start_root
                + end_root + label("inputs") + struct_list(components))

    def replay(first, last):
        return (u16(1) + u8(1) + u64(first) + u64(last) + label("h") + label("s") + label("r")
                + label("i"))

    add("replay-single", inputs_replay(cx, 5), True)
    add("replay-1000", replay(100_000, 101_000), True)
    add("replay-empty", replay(10, 10), False, "empty range")
    add("replay-reversed", replay(10, 9), False, "reversed range")
    add("replay-4097", replay(0, 4097), False, "span above 4096")
    add("replay-version", u16(2) + inputs_replay(cx, 5)[2:], False, "version 2")
    add("replay-zero-root", u16(1) + u8(1) + u64(1) + u64(2) + label("h") + bytes(32)
        + label("r") + label("i"), False, "zero state root")
    three = [component(100, 110, opening, mid, w[0]), component(110, 120, mid, label("s3"), w[1]),
             component(120, 130, label("s3"), closing, w[2])]
    add("aggregate-three", execution(three), True)
    add("aggregate-gap", execution([three[0], component(111, 120, mid, label("s3"), w[1]),
                                    three[2]]), False, "gap between components")
    add("aggregate-overlap", execution([three[0], component(109, 120, mid, label("s3"), w[1]),
                                        three[2]]), False, "overlap")
    add("aggregate-reordered", execution([three[1], three[0], three[2]]), False, "order")
    add("aggregate-duplicate-id", execution([three[0],
                                             component(110, 120, mid, label("s3"), w[0]),
                                             three[2]]), False, "repeated work ID")
    add("aggregate-root", execution([three[0], component(110, 120, label("x"), label("s3"), w[1]),
                                     three[2]]), False, "discontinuous state root")
    add("aggregate-omission", execution(three[:2]), False, "last component missing")
    add("aggregate-opening", execution(three, start_root=label("x")), False, "opening root")
    add("aggregate-empty", execution([]), False, "no component")
    add("aggregate-empty-component", execution([component(100, 100, opening, opening, w[0])]
                                               + three), False, "component without heights")
    many = [component(100 + i, 101 + i, label(f"r{i}"), label(f"r{i + 1}"), label(f"id{i}"))
            for i in range(65)]
    add("aggregate-65", (u16(1) + u8(2) + label("proof-program") + u64(100) + u64(165)
                         + label("r0") + label("r65") + label("inputs") + struct_list(many)),
        False, "65 components")
    obj = label("enc-object")
    add("fragment-ten-of-sixteen", inputs_fragment(obj, 1), True)
    add("fragment-nine", inputs_fragment(obj, 1, indices=list(range(9))), False, "k-1 indices")
    add("fragment-duplicate", inputs_fragment(obj, 1, indices=[0, 0] + list(range(1, 9))), False,
        "duplicate index")
    add("fragment-range", inputs_fragment(obj, 1, indices=list(range(7, 17))), False,
        "index 16 of 16")
    add("encoding-padding", inputs_fragment(obj, 1, enc=encoding(obj, length=9 * 4096)), False,
        "a whole shard of padding")
    add("encoding-overflow", inputs_fragment(obj, 1, enc=encoding(obj, length=10 * 4096 + 1)),
        False, "length above k shards")
    add("encoding-k-equals-n", inputs_fragment(obj, 1, indices=list(range(16)),
                                               enc=encoding(obj, k=16, n=16)), False, "k = n")
    add("encoding-n-257", inputs_fragment(obj, 1, enc=encoding(obj, n=257)), False, "n = 257")
    add("encoding-scheme", inputs_fragment(obj, 1, enc=b"\x02" + encoding(obj)[1:]), False,
        "scheme 2")
    add("encoding-shard-size", inputs_fragment(obj, 1, enc=encoding(obj, shard=1_048_577,
                                                                    length=10 * 1_048_577)),
        False, "shard above 1 MiB")
    add("sampling", inputs_sampling(obj), True)
    add("sampling-seven", inputs_sampling(obj, count=7), False, "seven samples")
    add("sampling-population", inputs_sampling(obj, enc=encoding(obj, k=4, n=7, length=4 * 4096)),
        False, "fewer than eight shards")
    add("custody", inputs_custody(10_000_000, 65_536, 4, 0), True)
    add("custody-pieces", inputs_custody(8, 4, 3, 0), False, "three of two pieces")
    add("custody-piece-size", inputs_custody(8, 0, 1, 0), False, "zero piece size")
    add("custody-population", inputs_custody(2 ** 40, 1, 1, 0), False, "more than 2^32-1 pieces")
    add("custody-seventeen", inputs_custody(10_000_000, 65_536, 17, 0), False, "17 pieces")
    add("unknown-kind", u16(1) + u8(6), False, "kind 6")
    add("trailing", inputs_replay(cx, 5) + b"\0", False, "trailing byte")
    return vectors


def selection_vectors():
    out = []
    for name, population, count in [("sample", 16, 8), ("all", 8, 8), ("pieces", 153, 4),
                                    ("large", 4_000_000_000, 16), ("single", 1, 1)]:
        seed = label("seed-" + name)
        out.append({"seed": seed.hex(), "population": population, "count": count,
                    "positions": select(seed, population, count)})
    return out


def make():
    scenarios = [cpu_hour(), admission(), renewal_gap(), capacity(), slot_evidence(),
                 profiles(), pause_case(), pause_threshold(), archive()]
    cx = Context(rules=[Rule("p1", 1, 0)])
    valid = codec_vectors(scenarios)
    return {
        "description": "Roadmap 2.14 protection evidence codecs and admission decisions. "
                       "Synthetic test keys and fixtures only. No payment authority.",
        "codes": CODES,
        "codec": valid + malformed(valid, cx),
        "inputs": inputs_vectors(cx),
        "selection": selection_vectors(),
        "budgets": [{"slot": s, "budget": budget(s)} for s in
                    (0, 1, 2, 6, 525_599, 525_600, 5_256_000, 5_256_001)],
        "scenarios": [sc.json() for sc in scenarios],
    }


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
