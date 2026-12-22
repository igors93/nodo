#!/usr/bin/env python3
"""Independent check of the roadmap 2.14 protection evidence vectors.

This standard-library implementation follows docs/spec/protection-evidence.md.
It shares no code with the vector writer or the C++ node and contains its own
strict decoder, its own Ed25519 verifier (RFC 8032, slow and not constant time,
for public test vectors only) and its own admission gate. It reads the
committed expectations and never rewrites them. With --probe it also compares
accept and reject decisions with the C++ codec on deterministic mutations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import subprocess
import sys
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[1] / "docs" / "spec" / "protection-evidence-vectors.json"
U32, U64 = 2 ** 32 - 1, 2 ** 64 - 1
NAMES = ["", "ENROLLMENT", "SESSION-REQUEST", "SESSION-START", "SESSION-STOP", "ASSIGNMENT",
         "CHALLENGE", "SEAL", "DELIVERY", "COVERAGE", "DISPUTE", "OUTCOME", "SUMMARY", "CREDIT",
         "PAUSE", "PACKAGE", "BINDING", "HANDOVER", "RECOVERY"]
CAP = [0, 512, 512, 512, 512, 16384, 512, 512, 32768, 512, 1024, 512, 512, 256, 16384,
       1048576, 512, 1024, 512]
CODES = ["ACCEPTED", "DUPLICATE", "MALFORMED", "WRONG_NETWORK", "UNKNOWN_RULES", "WRONG_PROFILE",
         "INACTIVE", "UNKNOWN_REFERENCE", "BINDING_MISMATCH", "STALE", "OUTSIDE_WINDOW",
         "REPLAYED", "CONFLICT", "CONSUMED", "LIMIT", "PAUSED", "PREMATURE", "INCONSISTENT",
         "BAD_SIGNATURE"]
SLICE, CYCLE, GRACE = 60, 3600, 120
ZERO = bytes(32)


class Malformed(Exception):
    pass


class Decision(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(condition, rule="malformed"):
    if not condition:
        raise Malformed(rule)


def deny(condition, code):
    if condition:
        raise Decision(code)


def digest(domain, data=b""):
    return hashlib.sha256(b"NODO/V1/" + domain.encode() + b"\x00" + data).digest()


def be(value, width):
    return value.to_bytes(width, "big")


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


_BASE_Y = 4 * pow(5, FIELD - 2, FIELD) % FIELD
BASE = _decode_point(_BASE_Y.to_bytes(32, "little"))
_SIGNATURES = {}


def ed25519_verify(key, message, signature):
    memo = (key, message, signature)
    if memo in _SIGNATURES:
        return _SIGNATURES[memo]
    result = False
    point = _decode_point(key)
    s = int.from_bytes(signature[32:], "little")
    if point is not None and s < ORDER:
        k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little")
        negated = ((FIELD - point[0]) % FIELD, point[1], 1, (FIELD - point[3]) % FIELD)
        check_point = _add(_multiply(s, BASE), _multiply(k % ORDER, negated))
        result = _encode_point(check_point) == signature[:32]
    _SIGNATURES[memo] = result
    return result


def signed(domain, preimage, key, signature):
    return ed25519_verify(key, digest(domain, preimage), signature)


# --- strict decoding ------------------------------------------------------------

class Cursor:
    def __init__(self, data):
        self.data, self.at = data, 0

    def raw(self, size):
        check(0 <= size <= len(self.data) - self.at, "truncated")
        self.at += size
        return self.data[self.at - size:self.at]

    def int(self, width):
        return int.from_bytes(self.raw(width), "big")

    def u8(self): return self.int(1)
    def u16(self): return self.int(2)
    def u32(self): return self.int(4)
    def u64(self): return self.int(8)

    def i64(self):
        return int.from_bytes(self.raw(8), "big", signed=True)

    def time(self):
        value = self.i64()
        check(value > 0, "time")
        return value

    def hash(self, nonzero=True):
        value = self.raw(32)
        check(not nonzero or value != ZERO, "zero hash")
        return value

    def sig(self):
        return self.raw(64)

    def blob(self):
        return self.raw(self.u32())

    def nested(self):
        return self.blob()

    def count(self, minimum):
        number = self.u32()
        check(number * minimum <= len(self.data) - self.at, "count")
        return number

    def flag(self):
        value = self.u8()
        check(value in (0, 1), "optional flag")
        return value == 1

    def end(self):
        check(self.at == len(self.data), "trailing bytes")


class Obj:
    def __init__(self, **fields):
        self.__dict__.update(fields)


def decode_need(raw):
    c = Cursor(raw)
    klass = c.u8()
    need = Obj(klass=klass, raw=raw, object=None, position=0, height=0, generation=0)
    if klass == 1:
        need.object, need.position, need.generation = c.hash(), c.u32(), c.u64()
    elif klass == 2:
        need.object, need.position, need.height = c.hash(), c.u32(), c.u64()
        check(need.height >= 1)
    elif klass == 3:
        need.height, need.generation = c.u64(), c.u64()
        check(need.height >= 1)
    elif klass == 4:
        need.object = c.hash()
    else:
        raise Malformed("need class")
    c.end()
    return need


def decode_binding(raw):
    c = Cursor(raw)
    value = Obj(program=c.hash(), version=c.u32(), dependencies=c.hash(), raw=raw)
    check(value.version >= 1, "binding version")
    c.end()
    return value


def decode_encoding(raw):
    c = Cursor(raw)
    check(c.u8() == 1, "scheme")
    k, n, shard, length = c.u16(), c.u16(), c.u32(), c.u64()
    value = Obj(k=k, n=n, shard=shard, length=length, object=c.hash(), root=c.hash())
    c.end()
    check(1 <= k < n <= 256 and 1 <= shard <= 1_048_576, "encoding shape")
    check((k - 1) * shard < length <= k * shard, "encoding length")
    return value


def decode_inputs(raw):
    c = Cursor(raw)
    check(c.u16() == 1, "inputs version")
    kind = c.u8()
    value = Obj(kind=kind, raw=raw)
    if kind == 1:
        value.first, value.last = c.u64(), c.u64()
        value.header, value.opening, value.rules, value.inputs = c.hash(), c.hash(), c.hash(), c.hash()
        check(value.first < value.last and value.last - value.first <= 4096, "range")
    elif kind == 2:
        value.program, value.first, value.last = c.hash(), c.u64(), c.u64()
        value.opening, value.closing, value.inputs = c.hash(), c.hash(), c.hash()
        check(value.first < value.last and value.last - value.first <= 4096, "range")
        count = c.count(4)
        check(1 <= count <= 64, "components")
        value.components = []
        for _ in range(count):
            part = Cursor(c.nested())
            item = Obj(first=part.u64(), last=part.u64(), opening=part.hash(), closing=part.hash(),
                       work=part.hash())
            part.end()
            check(item.first < item.last, "component span")
            value.components.append(item)
        parts = value.components
        check(parts[0].first == value.first and parts[-1].last == value.last, "coverage")
        check(parts[0].opening == value.opening and parts[-1].closing == value.closing, "roots")
        for left, right in zip(parts, parts[1:]):
            check(left.last == right.first and left.closing == right.opening, "adjacency")
        check(len({p.work for p in parts}) == len(parts), "work identities")
    elif kind == 3:
        value.encoding = decode_encoding(c.nested())
        value.destination, value.position = c.hash(), c.u32()
        count = c.count(2)
        value.indices = [c.u16() for _ in range(count)]
        check(count == value.encoding.k, "index count")
        check(all(a < b for a, b in zip(value.indices, value.indices[1:])), "index order")
        check(value.indices[-1] < value.encoding.n, "index range")
    elif kind == 4:
        value.encoding = decode_encoding(c.nested())
        value.count = c.u8()
        check(value.count == 8 and value.encoding.n >= 8, "sampling")
        value.population = value.encoding.n
    elif kind == 5:
        value.object_bytes, value.piece_bytes, value.count = c.u64(), c.u32(), c.u8()
        value.bond, value.recovery = c.hash(), c.u64()
        check(value.object_bytes >= 1 and 1 <= value.piece_bytes <= 1_048_576, "pieces")
        value.population = -(-value.object_bytes // value.piece_bytes)
        check(1 <= value.count <= 16 and value.count <= value.population <= U32, "piece count")
    else:
        raise Malformed("inputs kind")
    c.end()
    return value


def decode_evidence(raw):
    c = Cursor(raw)
    check(c.u16() == 1, "evidence version")
    value = Obj(inputs=c.hash(), program=c.hash(), output=c.hash(), raw=raw)
    count = c.count(4)
    check(count <= 16, "selection size")
    value.selection = [c.u32() for _ in range(count)]
    check(all(a < b for a, b in zip(value.selection, value.selection[1:])), "selection order")
    value.proof = c.blob()
    check(len(value.proof) >= 1, "empty proof")
    c.end()
    return value


SERVICE_CLASS = {1: 1, 2: 2, 3: 3, 4: 3, 5: 4}
SERVICE_INPUTS = {1: 5, 2: 3, 3: 1, 4: 2, 5: 4}


def chain_alphabet(text):
    return 1 <= len(text) <= 64 and all(ch in b"abcdefghijklmnopqrstuvwxyz0123456789-_" for ch in text)


def need_identity(chain, genesis, need_raw):
    return digest("PROT/NEED", be(len(chain), 4) + chain + genesis + need_raw)


def decode_record(data):
    check(len(data) >= 8 and data[:4] == b"NODO", "magic")
    version, kind = int.from_bytes(data[4:6], "big"), int.from_bytes(data[6:8], "big")
    check(version in (0x5001, 0x5002), "version")
    profile = version - 0x5000
    check(1 <= kind <= (13 if profile == 1 else 18), "kind")
    check(len(data) <= CAP[kind], "cap")
    r = Obj(profile=profile, kind=kind, data=data, sigs=[])
    c = Cursor(data)
    c.raw(8)
    if kind != 15:
        r.chain = c.blob()
        check(chain_alphabet(r.chain), "chain identifier")
        r.genesis, r.rule = c.hash(), c.hash()

    def anchor():
        r.anchor_height, r.anchor_id = c.u64(), c.hash()

    def sign(domain, key_name):
        r.sigs.append((domain, key_name, c.at))
        return c.sig()

    if kind == 1:
        anchor()
        r.ben_key, r.work_key, r.sequence, r.expiry = c.hash(), c.hash(), c.u64(), c.time()
        r.preimage = data[:c.at]
        r.sig_ben = sign("PROT/SIGN/ENROLLMENT/BENEFICIARY", "ben_key")
        r.sig_work = sign("PROT/SIGN/ENROLLMENT/WORKER", "work_key")
        check(r.ben_key != r.work_key and r.sequence >= 1, "enrollment")
    elif kind == 2:
        anchor()
        r.enrollment, r.ben, r.work_key, r.sequence = c.hash(), c.hash(), c.hash(), c.u64()
        r.request_kind, r.session, r.cycle = c.u8(), c.hash(False), c.u64()
        r.mask, r.size, r.jobs = c.u8(), c.u8(), c.u8()
        r.preimage = data[:c.at]
        sign("PROT/SIGN/SESSION-REQUEST", "work_key")
        check(r.sequence >= 1 and r.request_kind in (1, 2), "request")
        if r.request_kind == 1:
            check(r.session == ZERO and r.cycle == 0, "new request")
        else:
            check(r.session != ZERO and r.cycle >= 1, "renewal")
        check(1 <= r.mask <= 31 and 1 <= r.size <= 4 and r.jobs in (1, 2), "offer")
    elif kind == 3:
        r.request, r.session, r.ben, r.work_key = c.hash(), c.hash(), c.hash(), c.hash()
        r.cycle, r.cycle_start, r.first_slot = c.u64(), c.time(), c.u64()
    elif kind == 4:
        anchor()
        r.session, r.ben, r.role, r.signer = c.hash(), c.hash(), c.u8(), c.hash()
        check(r.role in (1, 2), "role")
        r.preimage = data[:c.at]
        sign("PROT/SIGN/SESSION-STOP/" + ("BENEFICIARY" if r.role == 1 else "WORKER"), "signer")
    elif kind == 5:
        r.need = decode_need(c.nested())
        r.service, r.program = c.u8(), c.hash()
        r.inputs = decode_inputs(c.nested())
        r.round = c.u32() if profile == 2 else 0
        r.attempt, r.ben, r.work_key, r.session = c.u8(), c.hash(), c.hash(), c.hash()
        r.cycle, r.slot, r.trigger = c.u64(), c.u64(), c.u64()
        r.original = c.u64() if profile == 2 else r.trigger
        r.weight, r.lane, r.max_input, r.units = c.u32(), c.u8(), c.u32(), c.u32()
        r.verifier = r.fallback = r.checker = None
        if profile == 2:
            r.verifier = decode_binding(c.nested())
            r.fallback = decode_binding(c.nested()) if c.flag() else None
            r.checker = c.hash()
        check(1 <= r.service <= 5 and SERVICE_CLASS[r.service] == r.need.klass, "service need")
        check(r.service != 4 or r.need.generation == 0, "execution generation")
        check(SERVICE_INPUTS[r.service] == r.inputs.kind, "service inputs")
        check(1 <= r.attempt <= 3 and r.lane <= 7 and r.weight >= 1, "assignment range")
        check(1 <= r.max_input <= 8_388_608 and 1 <= r.units <= 65_536, "caps")
        check(r.trigger + 1 <= r.slot <= r.trigger + 120, "trigger window")
        if r.service in (3, 4):
            check(r.inputs.first == r.need.height - 1 and r.inputs.last == r.need.height, "range")
        if r.service == 4:
            check(len(r.inputs.components) == 1 and r.inputs.components[0].work ==
                  need_identity(r.chain, r.genesis, r.need.raw), "execution component")
        if r.service == 2:
            check(r.inputs.encoding.object == r.need.object and
                  r.inputs.position == r.need.position, "repair inputs")
        if r.service == 5:
            check(r.inputs.encoding.object == r.need.object, "sampling object")
        if r.service == 1:
            check(max(0, r.slot - 1440) <= r.inputs.recovery < r.slot, "custody recovery")
        if profile == 2:
            check((r.round == 0) == (r.trigger == r.original), "round trigger")
            check(r.trigger >= r.original, "round order")
            check(r.fallback is None or r.fallback.program != r.verifier.program, "fallback")
            check(r.checker != r.work_key, "checker")
        r.need_id = need_identity(r.chain, r.genesis, r.need.raw)
    elif kind == 6:
        r.assignment, r.opening_height, r.opening_id = c.hash(), c.u64(), c.hash()
        r.opening_time, r.generator = c.time(), c.hash()
    elif kind == 7:
        r.assignment, r.challenge, r.ben, r.work_key = c.hash(), c.hash(), c.hash(), c.hash()
        r.session, r.cycle, r.slot = c.hash(), c.u64(), c.u64()
        r.answer, r.output = c.hash(), c.hash()
        r.preimage = data[:c.at]
        sign("PROT/SIGN/SEAL", "work_key")
    elif kind == 8:
        r.assignment, r.seal, r.ben, r.work_key = c.hash(), c.hash(), c.hash(), c.hash()
        r.session, r.cycle, r.slot = c.hash(), c.u64(), c.u64()
        r.evidence = decode_evidence(c.nested())
        r.preimage = data[:c.at]
        sign("PROT/SIGN/DELIVERY", "work_key")
    elif kind == 9:
        r.assignment, r.delivery, r.slot, r.checker = c.hash(), c.hash(), c.u64(), c.hash()
        if profile == 1:
            r.path, r.verifier = 1, c.hash()
        else:
            r.path = c.u8()
            check(r.path in (1, 2), "path")
            r.verifier = decode_binding(c.nested()).raw
        r.result, r.checked = c.u8(), c.hash()
        check(r.result in (1, 2), "result")
        r.preimage = data[:c.at]
        sign("PROT/SIGN/COVERAGE", "checker")
    elif kind == 10:
        r.assignment, r.delivery, r.disputant = c.hash(), c.hash(), c.hash()
        r.contradiction, r.counter = c.u8(), c.blob()
        check(1 <= r.contradiction <= 4 and len(r.counter) >= 1, "dispute")
        r.preimage = data[:c.at]
        sign("PROT/SIGN/DISPUTE", "disputant")
    elif kind == 11:
        r.assignment, r.slot, r.disposition, r.cause = c.hash(), c.u64(), c.u8(), c.u8()
        r.weight = c.u32()
        r.refutation = c.hash() if c.flag() else None
        allowed = {1: (0,), 2: (1,), 3: (3,), 4: (3,), 5: (3,), 6: (3,), 7: (1, 2)}
        if profile == 2:
            allowed[8] = (1,)
        check(r.disposition in allowed and r.cause in allowed[r.disposition], "disposition")
        check((r.weight > 0) == (r.disposition == 1), "outcome weight")
        check((r.refutation is not None) == (r.disposition == 6), "refutation")
    elif kind == 12:
        r.slot, r.budget, r.target, r.accepted, r.released = c.u64(), c.u64(), c.u64(), c.u64(), c.u64()
        r.qualified = c.u64() if c.flag() else None
        r.root = c.hash()
        check(r.target >= 1, "target")
        check(r.released == r.budget * min(r.accepted, r.target) // r.target, "released")
        check(r.qualified is None or r.qualified <= r.accepted, "qualified")
    elif kind == 13:
        r.slot, r.ben, r.session, r.cycle = c.u64(), c.hash(), c.hash(), c.u64()
        r.phase, r.readiness, r.base, r.extra = c.u8(), c.u64(), c.u64(), c.u64()
        if r.phase == 1:
            check(r.base > 0 and r.extra == 0, "base phase")
        elif r.phase == 2:
            check(r.base == 0 and r.extra > 0, "supplement phase")
        else:
            check(r.phase == 3 and 0 < r.base + r.extra <= U64, "combined phase")
    elif kind == 14:
        r.service = c.u8()
        r.verifier = decode_binding(c.nested()).raw
        r.evidence_commitment, r.reason = c.hash(), c.u8()
        r.parent_height, r.parent_id = c.u64(), c.hash()
        r.registry, r.effective = c.u64(), c.u64()
        r.preimage = data[:c.at]
        count = c.count(4)
        check(1 <= count <= 128, "approvals")
        r.approvals = []
        for _ in range(count):
            item = Cursor(c.nested())
            r.approvals.append((item.hash(), item.sig()))
            item.end()
        check(all(a[0] < b[0] for a, b in zip(r.approvals, r.approvals[1:])), "approval order")
        check(1 <= r.service <= 5 and 1 <= r.reason <= 5 and r.registry >= 1, "pause")
        check(r.parent_height < r.effective and 2 <= r.effective - r.parent_height <= 128,
              "pause window")
    elif kind == 15:
        check(c.u16() == 1, "format")
        r.package_kind, r.total, r.chunks, r.chunk_root = c.u8(), c.u64(), c.u32(), c.hash()
        count = c.count(4)
        check(1 <= count <= 4096, "file count")
        r.files = []
        for _ in range(count):
            item = Cursor(c.nested())
            path, length, file_digest = item.blob(), item.u64(), item.hash()
            item.end()
            r.files.append((path, length, file_digest))
        count = c.count(32)
        check(count <= 256, "dependency count")
        r.dependencies = [c.hash() for _ in range(count)]
        check(1 <= r.package_kind <= 5 and r.total >= 1, "package")
        check(r.chunks == -(-r.total // 1_048_576) and r.chunks <= 65536, "chunks")
        check(sum(f[1] for f in r.files) == r.total, "length sum")
        check(r.package_kind not in (1, 4, 5) or r.total <= 16_777_216, "rule size")
        paths = [f[0] for f in r.files]
        check(all(a < b for a, b in zip(paths, paths[1:])), "path order")
        names = set(paths)
        for path in paths:
            check(1 <= len(path) <= 192, "path length")
            check(all(ch in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/"
                      for ch in path), "path alphabet")
            segments = path.split(b"/")
            check(all(s not in (b"", b".", b"..") for s in segments), "path segment")
            for index in range(1, len(segments)):
                check(b"/".join(segments[:index]) not in names, "file is a directory")
        check(all(a < b for a, b in zip(r.dependencies, r.dependencies[1:])), "dependency order")
    elif kind == 16:
        r.version, r.event, r.event_height = c.u16(), c.u8(), c.u64()
        r.event_id, r.package, r.decision = c.hash(), c.hash(), c.hash()
        check(r.version >= 1 and 1 <= r.event <= 4, "binding")
        check(r.event != 1 or r.event_height == 0, "genesis height")
    elif kind == 17:
        anchor()
        r.klass, r.object, r.position = c.u8(), c.hash(), c.u32()
        r.from_operator, r.from_key, r.to_operator, r.to_key = c.hash(), c.hash(), c.hash(), c.hash()
        r.bond, r.recovery = c.hash(), c.hash()
        r.preimage = data[:c.at]
        sign("PROT/SIGN/HANDOVER/FROM", "from_key")
        sign("PROT/SIGN/HANDOVER/TO", "to_key")
        check(1 <= r.klass <= 3, "class")
        check(r.from_operator != r.to_operator and r.from_key != r.to_key, "handover parties")
    elif kind == 18:
        anchor()
        r.klass, r.object, r.position = c.u8(), c.hash(), c.u32()
        r.provider, r.checker_operator, r.checker = c.hash(), c.hash(), c.hash()
        r.challenge, r.fetched, r.root = c.hash(), c.u64(), c.hash(False)
        r.result = c.u8()
        r.build = c.hash() if c.flag() else None
        r.preimage = data[:c.at]
        sign("PROT/SIGN/RECOVERY", "checker")
        check(1 <= r.klass <= 3 and r.result in (1, 2), "recovery")
        check(r.provider != r.checker_operator, "recovery operators")
        check(r.challenge == digest("PROT/RECOVERY-CHALLENGE", r.anchor_id + r.object
                                    + be(r.position, 4) + r.provider), "recovery challenge")
        check(r.result != 1 or (r.fetched > 0 and r.root == r.object), "recovered bytes")
        check(r.build is None or r.klass == 3, "build identity")
    c.end()
    r.id = digest("PROT/ID/" + NAMES[kind], data)
    return r


def signatures_valid(r):
    for domain, key_name, offset in r.sigs:
        if not signed(domain, r.preimage, getattr(r, key_name), r.data[offset:offset + 64]):
            return False
    return True


def account(key):
    return digest("ACCOUNT", key)


def merkle(values):
    if not values:
        return digest("PROT/MERKLE-EMPTY")

    def tree(first, last):
        if last - first == 1:
            return digest("PROT/MERKLE-LEAF", be(first, 4) + values[first])
        split = 1 << ((last - first - 1).bit_length() - 1)
        return digest("PROT/MERKLE-NODE", tree(first, first + split) + tree(first + split, last))

    return digest("PROT/MERKLE-ROOT", be(len(values), 4) + tree(0, len(values)))


def choose(seed, population, count):
    picked, draw = [], 0
    bound = (1 << 64) - (1 << 64) % population
    while len(picked) < count:
        check(draw < 65536, "selection draws")
        value = int.from_bytes(digest("PROT/SELECT", seed + be(draw, 4))[:8], "big")
        draw += 1
        if value < bound and value % population not in picked:
            picked.append(value % population)
    return sorted(picked)


def slot_budget(slot):
    year, offset = slot // 525_600 + 1, slot % 525_600 * SLICE
    rate = 300 - 25 * (year - 1) if year <= 10 else 50
    allowance = 2_400_000_000_000_000 * rate // 10_000 * 50 // 100
    return allowance * (offset + SLICE) // 31_536_000 - allowance * offset // 31_536_000


# --- admission gate ----------------------------------------------------------------

class Context:
    def __init__(self, raw):
        self.chain = raw["chain_id"].encode()
        self.genesis = bytes.fromhex(raw["genesis_hash"])
        self.origin, self.spacing = raw["origin"], raw["spacing"]
        self.jumps = [tuple(j) for j in raw["jumps"]]
        self.rules = {}
        for rule in raw["rules"]:
            services = {}
            for s in rule["services"]:
                def binding(value):
                    if value is None:
                        return None
                    return (bytes.fromhex(value["program"]) + be(value["version"], 4)
                            + bytes.fromhex(value["dependencies"]))
                services[s["service"]] = Obj(enabled=s["enabled"], weight=s["weight"],
                                             program=bytes.fromhex(s["program"]),
                                             generator=bytes.fromhex(s["generator"]),
                                             verifier=binding(s["verifier"]),
                                             fallback=binding(s["fallback"]))
            self.rules[bytes.fromhex(rule["rule_hash"])] = Obj(
                profile=rule["profile"], activation=rule["activation"], target=rule["target"],
                services=services)
        self.validators = {bytes.fromhex(v["id"]): Obj(key=bytes.fromhex(v["key"]),
                                                       weight=v["weight"],
                                                       operator=bytes.fromhex(v["operator"]))
                           for v in raw["validators"]}

    def time(self, height):
        base_height, base_time = 0, self.origin
        for jump_height, jump_time in self.jumps:
            if jump_height <= height:
                base_height, base_time = jump_height, jump_time
        return base_time + self.spacing * (height - base_height)

    def block(self, height):
        return digest("PROT/TEST-BLOCK", self.genesis + be(height, 8))

    def first_at(self, moment):
        low, high = 0, 1
        while self.time(high) < moment:
            high *= 2
        while low < high:
            middle = (low + high) // 2
            low, high = (middle + 1, high) if self.time(middle) < moment else (low, middle)
        return low

    def current(self, height):
        best = None
        for rule_hash, rule in self.rules.items():
            if rule.activation <= height and (best is None or rule.activation > best[1].activation):
                best = (rule_hash, rule)
        return best[0] if best else None


NEW_OBLIGATIONS = {1, 2, 3, 4, 14, 16, 17, 18}
EVIDENCE = {6, 7, 8, 9, 10, 11}
CAPS_PER_HEIGHT = {1: ("admission", 16), 2: ("admission", 16), 4: ("admission", 16),
                   10: ("dispute", 24), 14: ("pause", 1)}


class Gate:
    def __init__(self, cx):
        self.cx = cx
        self.accepted = set()
        self.enrollments, self.enroll_seq, self.request_seq = {}, {}, {}
        self.requests, self.waiting = {}, {}
        self.sessions = {}
        self.assignments, self.needs = {}, {}
        self.slot_rule, self.slot_jobs, self.lanes = {}, {}, {}
        self.challenges, self.seals, self.deliveries = {}, {}, {}
        self.coverage, self.disputes, self.outcomes = {}, {}, {}
        self.summaries, self.credit_ids = {}, set()
        self.pauses, self.registry, self.decisions = {}, 0, {}
        self.packages, self.bindings, self.events = set(), set(), {}
        self.recoveries, self.recovery_keys, self.holders = {}, {}, {}
        self.counter_height, self.counters = None, {}
        self.transcript = digest("PROT/GATE-TRANSCRIPT")

    # helpers -------------------------------------------------------------
    def slot_start(self, slot):
        return self.cx.origin + SLICE * slot

    def slot_of(self, moment):
        return (moment - self.cx.origin) // SLICE

    def anchor_fresh(self, r, h, t):
        return (r.anchor_height < h and self.cx.block(r.anchor_height) == r.anchor_id
                and self.cx.time(r.anchor_height) >= t - 600)

    def live_work_key(self, ben, key, t):
        return any(e.ben == ben and e.work_key == key and e.expiry > t
                   for e in self.enrollments.values())

    def enrolled_ever(self, ben, key):
        return any(e.ben == ben and e.work_key == key for e in self.enrollments.values())

    def session_end(self, session):
        last = session.cycles[max(session.cycles)]
        return last.start + CYCLE

    def stopped_before(self, assignment, moment):
        session = self.sessions[assignment.session]
        return session.stopped is not None and session.stopped < moment

    def paused(self, binding, h):
        return binding is not None and any(v == binding and effective <= h
                                           for (_, v), effective in self.pauses.items())

    def all_paths_paused(self, a, h):
        return a.profile == 2 and self.paused(a.verifier.raw, h) and (
            a.fallback is None or self.paused(a.fallback.raw, h))

    def cycle_status(self, session_id, cycle, t):
        session = self.sessions[session_id]
        record = session.cycles[cycle]
        end = record.start + CYCLE
        if session.stopped is not None and session.stopped < end:
            return "failed"
        covered, gap = True, False
        for slot in range(record.first_slot, record.first_slot + 60):
            jobs = [a for a in self.slot_jobs.get(slot, [])
                    if a.session == session_id and a.cycle == cycle]
            if any(self.outcomes.get(a.id) and self.outcomes[a.id].disposition == 1 for a in jobs):
                continue
            covered = False
            if t >= self.slot_start(slot) + SLICE + GRACE and all(a.id in self.outcomes for a in jobs):
                gap = True
        if covered:
            return "qualified"
        return "failed" if gap else "unresolved"

    def effective_end(self, session):
        end = self.session_end(session)
        return end if session.stopped is None else min(end, session.stopped)

    def bump(self, r, h):
        if self.counter_height != h:
            self.counter_height, self.counters = h, {}
        if r.kind in CAPS_PER_HEIGHT:
            name = CAPS_PER_HEIGHT[r.kind][0]
            self.counters[name] = self.counters.get(name, 0) + 1
        if r.kind == 3 and self.requests[r.request].kind == 1:
            self.counters["start"] = self.counters.get("start", 0) + 1

    def over(self, name, limit, h):
        if self.counter_height != h:
            self.counter_height, self.counters = h, {}
        return self.counters.get(name, 0) >= limit

    # entry ------------------------------------------------------------------
    def apply(self, h, data):
        try:
            r = decode_record(data)
        except Malformed:
            code, ident = "MALFORMED", digest("PROT/REJECTED", data)
        else:
            ident = r.id
            try:
                self.admit(r, h, self.cx.time(h))
                code = "ACCEPTED"
            except Decision as decision:
                code = decision.code
        self.transcript = digest("PROT/GATE-TRANSCRIPT", self.transcript + be(h, 8)
                                 + be(CODES.index(code), 1) + ident)
        return code

    def admit(self, r, h, t):
        cx = self.cx
        rule = None
        if r.kind != 15:
            deny(r.chain != cx.chain or r.genesis != cx.genesis, "WRONG_NETWORK")
            rule = cx.rules.get(r.rule)
            deny(rule is None, "UNKNOWN_RULES")
            deny(r.profile != rule.profile, "WRONG_PROFILE")
            deny(rule.activation > h, "INACTIVE")
            current = cx.current(h)
            if r.kind in NEW_OBLIGATIONS:
                deny(r.rule != current, "INACTIVE")
            elif r.kind == 5:
                pinned = self.slot_rule.get(r.slot)
                deny(r.rule != (pinned if pinned is not None else current), "INACTIVE")
            elif r.kind in EVIDENCE:
                known = self.assignments.get(r.assignment)
                deny(known is not None and known.rule != r.rule, "INACTIVE")
            elif r.kind in (12, 13):
                pinned = self.slot_rule.get(r.slot)
                deny(pinned is not None and pinned != r.rule, "INACTIVE")
        deny(r.id in self.accepted, "DUPLICATE")
        getattr(self, "kind_%d" % r.kind)(r, rule, h, t)
        self.bump(r, h)
        self.accepted.add(r.id)

    # participants ---------------------------------------------------------------
    def kind_1(self, r, rule, h, t):
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        deny(not self.anchor_fresh(r, h, t), "STALE")
        deny(not t < r.expiry <= self.cx.time(r.anchor_height) + 2_592_000, "STALE")
        ben = account(r.ben_key)
        deny(r.sequence <= self.enroll_seq.get(ben, 0), "REPLAYED")
        deny(any(e.work_key == r.work_key and e.ben != ben and e.expiry > t
                 for e in self.enrollments.values()), "CONFLICT")
        deny(self.over("admission", 16, h), "LIMIT")
        self.enrollments[r.id] = Obj(ben=ben, work_key=r.work_key, expiry=r.expiry)
        self.enroll_seq[ben] = r.sequence

    def waiting_request(self, ben, t):
        request_id = self.waiting.get(ben)
        if request_id is None:
            return None
        request = self.requests[request_id]
        return request if request.state == "waiting" and t <= request.expiry else None

    def kind_2(self, r, rule, h, t):
        enrollment = self.enrollments.get(r.enrollment)
        deny(enrollment is None, "UNKNOWN_REFERENCE")
        session = self.sessions.get(r.session) if r.request_kind == 2 else None
        deny(r.request_kind == 2 and session is None, "UNKNOWN_REFERENCE")
        deny(enrollment.ben != r.ben or enrollment.work_key != r.work_key, "BINDING_MISMATCH")
        deny(session is not None and session.ben != r.ben, "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        deny(not self.anchor_fresh(r, h, t) or enrollment.expiry <= t, "STALE")
        deny(session is not None and session.stopped is not None, "STALE")
        if session is not None:
            end = self.session_end(session)
            deny(not end - SLICE <= t < end, "OUTSIDE_WINDOW")
        deny(r.sequence <= self.request_seq.get(r.ben, 0), "REPLAYED")
        deny(self.waiting_request(r.ben, t) is not None, "CONFLICT")
        if r.request_kind == 1:
            deny(any(s.ben == r.ben and s.stopped is None and self.session_end(s) > t
                     for s in self.sessions.values()), "CONFLICT")
        deny(self.over("admission", 16, h), "LIMIT")
        deny(sum(1 for q in self.requests.values() if q.state == "waiting" and t <= q.expiry) >= 64,
             "LIMIT")
        deny(session is not None and r.cycle != max(session.cycles) + 1, "INCONSISTENT")
        expiry = t + SLICE if session is None else self.session_end(session)
        self.requests[r.id] = Obj(ben=r.ben, work_key=r.work_key, kind=r.request_kind,
                                  session=r.session, cycle=r.cycle, mask=r.mask, size=r.size,
                                  jobs=r.jobs, expiry=expiry, state="waiting", rule=r.rule)
        self.waiting[r.ben] = r.id
        self.request_seq[r.ben] = r.sequence

    def kind_3(self, r, rule, h, t):
        cx = self.cx
        request = self.requests.get(r.request)
        deny(request is None, "UNKNOWN_REFERENCE")
        expected_session = r.request if request.kind == 1 else request.session
        deny(request.ben != r.ben or request.work_key != r.work_key or request.cycle != r.cycle
             or r.session != expected_session, "BINDING_MISMATCH")
        deny(request.state == "waiting" and t > request.expiry, "STALE")
        session = self.sessions.get(r.session) if request.kind == 2 else None
        deny(session is not None and session.stopped is not None, "STALE")
        deny(request.state != "waiting", "CONFLICT")
        deny(request.kind == 1 and self.over("start", 8, h), "LIMIT")
        if request.kind == 1:
            first = -(-(t - cx.origin) // SLICE)
            deny(r.first_slot != first or r.cycle_start != cx.origin + SLICE * first,
                 "INCONSISTENT")
            deny(any(s.ben == r.ben and self.effective_end(s) > r.cycle_start
                     for s in self.sessions.values()), "INCONSISTENT")
        else:
            previous = session.cycles[max(session.cycles)]
            deny(r.cycle_start != previous.start + CYCLE or
                 r.first_slot != (r.cycle_start - cx.origin) // SLICE or r.cycle_start < t,
                 "INCONSISTENT")
        cycle = Obj(start=r.cycle_start, first_slot=r.first_slot, mask=request.mask,
                    size=request.size, jobs=request.jobs)
        if session is None:
            self.sessions[r.session] = Obj(ben=r.ben, work_key=r.work_key, stopped=None,
                                           cycles={0: cycle})
        else:
            session.cycles[r.cycle] = cycle
        request.state = "started"
        self.waiting.pop(r.ben, None)

    def kind_4(self, r, rule, h, t):
        session = self.sessions.get(r.session)
        deny(session is None, "UNKNOWN_REFERENCE")
        deny(session.ben != r.ben, "BINDING_MISMATCH")
        deny(r.role == 1 and account(r.signer) != r.ben, "BINDING_MISMATCH")
        deny(r.role == 2 and not self.live_work_key(r.ben, r.signer, t), "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        deny(not self.anchor_fresh(r, h, t), "STALE")
        deny(session.stopped is not None or self.session_end(session) <= t, "STALE")
        deny(self.over("admission", 16, h), "LIMIT")
        session.stopped = t
        request = self.waiting_request(r.ben, t)
        if request is not None and request.kind == 2 and request.session == r.session:
            request.state = "canceled"
            self.waiting.pop(r.ben, None)

    # system records -------------------------------------------------------------
    def kind_5(self, r, rule, h, t):
        session = self.sessions.get(r.session)
        deny(session is None or r.cycle not in session.cycles, "UNKNOWN_REFERENCE")
        cycle = session.cycles[r.cycle]
        policy = rule.services.get(r.service)
        deny(session.ben != r.ben, "BINDING_MISMATCH")
        deny(not cycle.first_slot <= r.slot < cycle.first_slot + 60, "BINDING_MISMATCH")
        deny(not self.enrolled_ever(r.ben, r.work_key), "BINDING_MISMATCH")
        deny(not cycle.mask >> (r.service - 1) & 1, "BINDING_MISMATCH")
        deny(policy is None or not policy.enabled or policy.program != r.program,
             "BINDING_MISMATCH")
        if r.profile == 2:
            deny(policy.verifier != r.verifier.raw, "BINDING_MISMATCH")
            deny(policy.fallback != (r.fallback.raw if r.fallback else None), "BINDING_MISMATCH")
            deny(account(r.checker) == r.ben or self.enrolled_ever(r.ben, r.checker),
                 "BINDING_MISMATCH")
        deny(session.stopped is not None, "STALE")
        deny(not self.live_work_key(r.ben, r.work_key, t), "STALE")
        deny(t >= self.slot_start(r.slot), "OUTSIDE_WINDOW")
        # 3.21 retention: a need older than 129,600 slices cannot reopen.
        deny(r.slot > r.original + 129_600, "OUTSIDE_WINDOW")
        need = self.needs.get(r.need_id)
        rounds = need.rounds if need else {}
        live = self.lanes.get((r.slot, r.lane))
        deny(live is not None, "CONFLICT")
        this_round = rounds.get(r.round)
        attempts = this_round.attempts if this_round else []
        deny(any(a not in self.outcomes for a in attempts), "CONFLICT")
        previous = rounds.get(r.round - 1) if r.round >= 1 else None
        deny(previous is not None and any(a not in self.outcomes for a in previous.attempts),
             "CONFLICT")
        deny(need is not None and need.consumed, "CONSUMED")
        deny(r.max_input > (1 << 19) << cycle.size, "LIMIT")
        deny(len(attempts) >= 3, "LIMIT")
        jobs = [a for a in self.slot_jobs.get(r.slot, []) if a.ben == r.ben and
                not (a.id in self.outcomes and self.outcomes[a.id].disposition == 7)]
        deny(len(jobs) >= cycle.jobs, "LIMIT")
        if r.profile == 2:
            deny(self.paused(r.verifier.raw, h), "PAUSED")
        if r.round >= 1 and this_round is None:
            prior_trigger = previous.trigger if previous else r.original
            prior_attempts = previous.attempts if previous else []
            deny(len(prior_attempts) < 3 and self.slot_of(t) < prior_trigger + 121, "PREMATURE")
        age = self.slot_of(t) - r.trigger
        deny(age < 0, "INCONSISTENT")
        deny(r.weight != policy.weight * (2 if age >= 60 else 1), "INCONSISTENT")
        deny(r.attempt != len(attempts) + 1, "INCONSISTENT")
        if need is not None:
            deny(r.original != need.original, "INCONSISTENT")
            deny(r.round < need.max_round or r.round > need.max_round + 1, "INCONSISTENT")
        else:
            deny(r.round > 1, "INCONSISTENT")
        if this_round is not None:
            deny(r.trigger != this_round.trigger, "INCONSISTENT")
        elif r.round >= 1:
            deny(previous is None and r.round != 1, "INCONSISTENT")
            prior_trigger = previous.trigger if previous else r.original
            prior_attempts = previous.attempts if previous else []
            closure = (self.slot_of(self.assignments[prior_attempts[2]].time)
                       if len(prior_attempts) == 3 else prior_trigger + 121)
            dispositions = [self.slot_of(self.outcomes[a].time) for a in prior_attempts]
            close = max([closure] + dispositions)
            deny(r.trigger < close + 120, "INCONSISTENT")
        r.time, r.height = t, h
        self.assignments[r.id] = r
        self.slot_rule.setdefault(r.slot, r.rule)
        self.slot_jobs.setdefault(r.slot, []).append(r)
        self.lanes[(r.slot, r.lane)] = r.id
        if need is None:
            need = self.needs[r.need_id] = Obj(consumed=False, rounds={}, max_round=r.round,
                                               original=r.original)
        need.max_round = max(need.max_round, r.round)
        need.rounds.setdefault(r.round, Obj(trigger=r.trigger, attempts=[])).attempts.append(r.id)

    def window(self, a):
        s = self.slot_start(a.slot)
        return s, s + SLICE

    def kind_6(self, r, rule, h, t):
        cx = self.cx
        a = self.assignments.get(r.assignment)
        deny(a is None, "UNKNOWN_REFERENCE")
        deny(rule.services[a.service].generator != r.generator, "BINDING_MISMATCH")
        s, e = self.window(a)
        deny(cx.block(r.opening_height) != r.opening_id or
             cx.time(r.opening_height) != r.opening_time, "STALE")
        deny(self.stopped_before(a, e) or a.id in self.outcomes, "STALE")
        deny(r.opening_height >= h, "OUTSIDE_WINDOW")
        deny(not s <= r.opening_time < s + 20, "OUTSIDE_WINDOW")
        deny(r.opening_height > 0 and cx.time(r.opening_height - 1) >= s, "OUTSIDE_WINDOW")
        deny(t >= e, "OUTSIDE_WINDOW")
        deny(a.id in self.challenges, "CONFLICT")
        seed = digest("PROT/CHALLENGE-SEED", r.generator + r.opening_id + r.assignment)
        self.challenges[a.id] = Obj(id=r.id, height=h, seed=seed)

    def same_job(self, r, a):
        return (r.ben == a.ben and r.work_key == a.work_key and r.session == a.session
                and r.cycle == a.cycle and r.slot == a.slot)

    def kind_7(self, r, rule, h, t):
        a = self.assignments.get(r.assignment)
        deny(a is None or a.id not in self.challenges, "UNKNOWN_REFERENCE")
        chal = self.challenges[a.id]
        deny(chal.id != r.challenge or not self.same_job(r, a), "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        s, e = self.window(a)
        deny(self.stopped_before(a, e) or a.id in self.outcomes, "STALE")
        deny(chal.height >= h or not s + 40 <= t < e, "OUTSIDE_WINDOW")
        deny(a.id in self.seals, "CONFLICT")
        self.seals[a.id] = Obj(id=r.id, height=h, answer=r.answer, output=r.output)

    def kind_8(self, r, rule, h, t):
        a = self.assignments.get(r.assignment)
        deny(a is None or a.id not in self.seals, "UNKNOWN_REFERENCE")
        sealed = self.seals[a.id]
        ev = r.evidence
        deny(sealed.id != r.seal or not self.same_job(r, a), "BINDING_MISMATCH")
        deny(digest("PROT/ANSWER", ev.raw) != sealed.answer, "BINDING_MISMATCH")
        deny(ev.inputs != digest("PROT/PUBLIC-INPUTS", a.inputs.raw) or ev.program != a.program
             or ev.output != sealed.output, "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        s, e = self.window(a)
        deny(self.stopped_before(a, e) or a.id in self.outcomes, "STALE")
        deny(sealed.height >= h or t > e + 60, "OUTSIDE_WINDOW")
        deny(a.id in self.deliveries, "CONFLICT")
        seed = self.challenges[a.id].seed
        expected = []
        if a.service in (1, 5):
            try:
                expected = choose(seed, a.inputs.population, a.inputs.count)
            except Malformed:
                raise Decision("INCONSISTENT") from None
        deny(ev.selection != expected, "INCONSISTENT")
        self.deliveries[a.id] = Obj(id=r.id, height=h, output=ev.output)

    def kind_9(self, r, rule, h, t):
        a = self.assignments.get(r.assignment)
        deny(a is None or a.id not in self.deliveries, "UNKNOWN_REFERENCE")
        delivered = self.deliveries[a.id]
        deny(delivered.id != r.delivery or r.slot != a.slot, "BINDING_MISMATCH")
        deny(r.checker == a.work_key or account(r.checker) == a.ben or
             self.enrolled_ever(a.ben, r.checker), "BINDING_MISMATCH")
        if r.profile == 1:
            deny(r.verifier != a.program, "BINDING_MISMATCH")
        else:
            deny(r.checker != a.checker, "BINDING_MISMATCH")
            pinned = a.verifier.raw if r.path == 1 else (a.fallback.raw if a.fallback else None)
            deny(pinned != r.verifier, "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        s, e = self.window(a)
        deny(self.stopped_before(a, e) or a.id in self.outcomes, "STALE")
        deny(delivered.height >= h or t > e + GRACE, "OUTSIDE_WINDOW")
        proofs = self.coverage.get(a.id, {})
        deny((r.checker, r.path) in proofs, "CONFLICT")
        deny(r.profile == 2 and self.paused(r.verifier, h), "PAUSED")
        deny(r.checked != delivered.output, "INCONSISTENT")
        self.coverage.setdefault(a.id, {})[(r.checker, r.path)] = Obj(
            result=r.result, verifier=r.verifier, path=r.path)

    def kind_10(self, r, rule, h, t):
        a = self.assignments.get(r.assignment)
        deny(a is None or a.id not in self.deliveries, "UNKNOWN_REFERENCE")
        delivered = self.deliveries[a.id]
        deny(delivered.id != r.delivery or r.disputant == a.work_key, "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        s, e = self.window(a)
        deny(self.stopped_before(a, e) or a.id in self.outcomes, "STALE")
        deny(delivered.height >= h or t > e + GRACE, "OUTSIDE_WINDOW")
        claims = self.disputes.get(a.id, {})
        deny(r.disputant in claims, "CONFLICT")
        deny(len(claims) >= 4 or self.over("dispute", 24, h), "LIMIT")
        self.disputes.setdefault(a.id, {})[r.disputant] = r.id

    def kind_11(self, r, rule, h, t):
        a = self.assignments.get(r.assignment)
        deny(a is None, "UNKNOWN_REFERENCE")
        deny(r.slot != a.slot, "BINDING_MISMATCH")
        deny(a.id in self.outcomes, "CONFLICT")
        s, e = self.window(a)
        disposition = r.disposition
        if self.stopped_before(a, e):
            deny(not (disposition == 7 and r.cause == 2), "INCONSISTENT")
        elif self.all_paths_paused(a, h):
            deny(disposition != 8, "PAUSED")
        elif disposition == 7:
            deny(r.cause != 1 or a.id in self.challenges or t >= s + 20, "INCONSISTENT")
        else:
            deny(t < e + GRACE, "PREMATURE")
            confirmed = [p for p in self.coverage.get(a.id, {}).values() if p.result == 1]
            usable = [p for p in confirmed if not (a.profile == 2 and self.paused(p.verifier, h))]
            if a.id not in self.challenges:
                stage = {2}
            elif a.id not in self.seals:
                stage = {3}
            elif a.id not in self.deliveries:
                stage = {4}
            else:
                stage = {1 if usable else 5}
                if self.disputes.get(a.id):
                    stage.add(6)
            if disposition == 1 and 1 not in stage and confirmed and a.id in self.deliveries:
                raise Decision("PAUSED")
            deny(disposition not in stage, "INCONSISTENT")
            deny(disposition == 1 and r.weight != a.weight, "INCONSISTENT")
            deny(disposition == 6 and r.refutation not in self.disputes[a.id].values(),
                 "INCONSISTENT")
        self.outcomes[a.id] = Obj(id=r.id, disposition=disposition, weight=r.weight, time=t,
                                  height=h)
        if disposition == 1:
            self.needs[a.need_id].consumed = True
        if disposition == 7:
            self.lanes.pop((a.slot, a.lane), None)

    def kind_12(self, r, rule, h, t):
        jobs = self.slot_jobs.get(r.slot)
        deny(r.slot not in self.slot_rule, "UNKNOWN_REFERENCE")
        record = self.summaries.get(r.slot) or Obj(provisional=None, final=None)
        if r.qualified is None:
            deny(record.provisional is not None or record.final is not None, "CONFLICT")
        else:
            deny(record.final is not None, "CONFLICT")
        deny(t < self.slot_start(r.slot) + SLICE + GRACE, "PREMATURE")
        deny(any(a.id not in self.outcomes for a in jobs), "PREMATURE")
        weights = {}
        for a in jobs:
            outcome = self.outcomes[a.id]
            if outcome.disposition == 1:
                key = (a.session, a.cycle)
                weights[key] = weights.get(key, 0) + outcome.weight
        statuses = {key: self.cycle_status(key[0], key[1], t) for key in weights}
        deny(r.qualified is not None and "unresolved" in statuses.values(), "PREMATURE")
        deny(r.budget != slot_budget(r.slot) or r.target != rule.target, "INCONSISTENT")
        deny(r.accepted != sum(weights.values()), "INCONSISTENT")
        ordered = sorted(jobs, key=lambda a: a.id)
        deny(r.root != merkle([self.outcomes[a.id].id for a in ordered]), "INCONSISTENT")
        if r.qualified is not None:
            deny(r.qualified != sum(w for key, w in weights.items()
                                    if statuses[key] == "qualified"), "INCONSISTENT")
        entry = Obj(id=r.id, accepted=r.accepted, released=r.released, qualified=r.qualified,
                    height=h, weights=weights)
        if r.qualified is None:
            record.provisional = entry
        else:
            record.final = entry
        self.summaries[r.slot] = record

    def identity(self, r, phase):
        year = r.slot // 525_600 + 1
        source = digest("PROT/SOURCE", be(len(r.chain), 4) + r.chain + r.genesis + r.rule
                        + b"\x01" + be(year, 4) + be(r.slot, 8))
        return digest("PROT/CREDIT", be(len(r.chain), 4) + r.chain + r.genesis + r.rule
                      + be(r.slot, 8) + source + r.ben + r.session + be(r.cycle, 8) + be(phase, 1))

    def kind_13(self, r, rule, h, t):
        record = self.summaries.get(r.slot)
        session = self.sessions.get(r.session)
        deny(record is None or session is None or r.cycle not in session.cycles,
             "UNKNOWN_REFERENCE")
        deny(session.ben != r.ben, "BINDING_MISMATCH")
        first, second = self.identity(r, 1), self.identity(r, 2)
        spent = {1: [first], 2: [second], 3: [first, second]}[r.phase]
        deny(any(i in self.credit_ids for i in spent), "CONSUMED")
        status = self.cycle_status(r.session, r.cycle, t)
        deny(status == "unresolved", "PREMATURE")
        deny(status == "failed", "INCONSISTENT")
        deny(r.phase != 1 and record.final is None, "PREMATURE")
        end = session.cycles[r.cycle].start + CYCLE
        ready = self.cx.first_at(end + GRACE)
        deny(ready > h, "PREMATURE")
        summary = record.final or record.provisional
        weight = summary.weights.get((r.session, r.cycle), 0)
        base = summary.released * 100 * weight // summary.accepted if summary.accepted else 0
        deny(r.phase == 2 and base > 0 and first not in self.credit_ids, "PREMATURE")
        deny(weight == 0, "INCONSISTENT")
        known = record.final is not None and record.final.height <= ready
        if r.phase == 1:
            deny(known, "INCONSISTENT")
            deny(r.readiness != ready or r.base != base, "INCONSISTENT")
        else:
            final = record.final
            total = final.released * 100 * weight // final.qualified
            base = final.released * 100 * weight // final.accepted
            if r.phase == 2:
                deny(known or r.readiness != max(ready, final.height), "INCONSISTENT")
                deny(r.extra != total - base, "INCONSISTENT")
            else:
                deny(not known or r.readiness != ready, "INCONSISTENT")
                deny(r.base != base or r.extra != total - base, "INCONSISTENT")
        self.credit_ids.update(spent)

    # profile 2 --------------------------------------------------------------------
    def kind_14(self, r, rule, h, t):
        cx = self.cx
        policy = rule.services.get(r.service)
        deny(policy is None or not policy.enabled or
             r.verifier not in (policy.verifier, policy.fallback), "UNKNOWN_REFERENCE")
        deny(any(v not in cx.validators for v, _ in r.approvals), "UNKNOWN_REFERENCE")
        deny(not all(signed("PROT/SIGN/PAUSE", r.preimage, cx.validators[v].key, s)
                     for v, s in r.approvals), "BAD_SIGNATURE")
        binding = (r.service, r.verifier)
        decision = self.decisions.get(digest("PROT/PAUSE-DECISION", r.preimage))
        approvers = {v for v, _ in r.approvals}
        deny(r.parent_height >= h or r.parent_id != cx.block(r.parent_height), "STALE")
        deny(binding in self.pauses or (decision is not None and decision.approved), "STALE")
        deny(r.registry <= self.registry, "STALE")
        deny(h >= r.effective, "OUTSIDE_WINDOW")
        deny(decision is not None and bool(approvers & decision.counted), "CONFLICT")
        deny(decision is None and any(d.binding == binding and not d.approved and h < d.effective
                                      for d in self.decisions.values()), "CONFLICT")
        deny(self.over("pause", 1, h), "LIMIT")
        deny(r.registry > self.registry + 1, "INCONSISTENT")
        if decision is None:
            decision = self.decisions[digest("PROT/PAUSE-DECISION", r.preimage)] = Obj(
                binding=binding, effective=r.effective, counted=set(), approved=False)
        decision.counted |= approvers
        total = sum(v.weight for v in cx.validators.values())
        approved = sum(cx.validators[v].weight for v in decision.counted)
        operators = {cx.validators[v].operator for v in decision.counted}
        if approved * 3 > total * 2 and len(operators) >= 2:
            decision.approved = True
            self.pauses[binding] = r.effective
            self.registry = r.registry

    def kind_15(self, r, rule, h, t):
        deny(any(d not in self.packages for d in r.dependencies), "UNKNOWN_REFERENCE")
        self.packages.add(r.id)

    def kind_16(self, r, rule, h, t):
        deny(r.package not in self.packages, "UNKNOWN_REFERENCE")
        deny((r.event, r.event_id, r.package) in self.bindings, "CONFLICT")
        deny(r.event_height > h, "PREMATURE")
        state = self.events.get((r.package, r.version), set())
        if r.event in (3, 4):
            deny(2 not in state or ({3, 4} & state), "INCONSISTENT")
        self.bindings.add((r.event, r.event_id, r.package))
        self.events.setdefault((r.package, r.version), set()).add(r.event)

    def kind_17(self, r, rule, h, t):
        recovered = self.recoveries.get(r.recovery)
        deny(recovered is None, "UNKNOWN_REFERENCE")
        deny((recovered.klass, recovered.object, recovered.position) !=
             (r.klass, r.object, r.position) or recovered.provider != r.to_operator,
             "BINDING_MISMATCH")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        holder = self.holders.get((r.klass, r.object, r.position))
        deny(not self.anchor_fresh(r, h, t) or (holder is not None and holder != r.from_operator),
             "STALE")
        deny(recovered.height >= h, "PREMATURE")
        deny(recovered.result != 1, "INCONSISTENT")
        self.holders[(r.klass, r.object, r.position)] = r.to_operator

    def kind_18(self, r, rule, h, t):
        deny(r.klass == 3 and r.object not in self.packages, "UNKNOWN_REFERENCE")
        deny(not signatures_valid(r), "BAD_SIGNATURE")
        deny(not self.anchor_fresh(r, h, t), "STALE")
        key = (r.klass, r.object, r.position, r.provider, r.anchor_height)
        deny(key in self.recovery_keys, "CONFLICT")
        self.recovery_keys[key] = r.id
        self.recoveries[r.id] = Obj(klass=r.klass, object=r.object, position=r.position,
                                    provider=r.provider, result=r.result, height=h)


# --- checks ------------------------------------------------------------------------

def run_codec(vectors):
    failures = []
    for v in vectors["codec"]:
        data = bytes.fromhex(v["hex"])
        try:
            r = decode_record(data)
            ok = True
        except Malformed:
            ok = False
        if ok != v["valid"]:
            failures.append(f"codec {v['name']}: expected valid={v['valid']}")
            continue
        if ok:
            if r.id.hex() != v["id"]:
                failures.append(f"codec {v['name']}: record ID")
            if r.kind != 14 and not signatures_valid(r):
                failures.append(f"codec {v['name']}: signature")
    for v in vectors["inputs"]:
        try:
            decode_inputs(bytes.fromhex(v["hex"]))
            ok = True
        except Malformed:
            ok = False
        if ok != v["valid"]:
            failures.append(f"inputs {v['name']}: expected valid={v['valid']}")
    for v in vectors["selection"]:
        if choose(bytes.fromhex(v["seed"]), v["population"], v["count"]) != v["positions"]:
            failures.append(f"selection {v['seed'][:8]}")
    for v in vectors["budgets"]:
        if slot_budget(v["slot"]) != v["budget"]:
            failures.append(f"budget slot {v['slot']}")
    return failures


def run_scenarios(vectors, verbose=False):
    failures, counts = [], {}
    for scenario in vectors["scenarios"]:
        gate = Gate(Context(scenario["context"]))
        last = 0
        for index, step in enumerate(scenario["steps"]):
            if step["height"] < last:
                failures.append(f"{scenario['name']}: heights must not decrease")
                break
            last = step["height"]
            code = gate.apply(step["height"], bytes.fromhex(step["hex"]))
            counts[code] = counts.get(code, 0) + 1
            if code != step["expect"]:
                failures.append(f"{scenario['name']} step {index} at {step['height']}: got {code}, "
                                f"expected {step['expect']} ({step.get('note', '')})")
        if gate.transcript.hex() != scenario["transcript"]:
            failures.append(f"{scenario['name']}: transcript")
        if verbose:
            print(f"{scenario['name']}: {len(scenario['steps'])} steps")
    return failures, counts


def boundaries(vectors):
    """V1 and the development runtime keep closed registries."""
    failures = []
    spec = VECTORS.parent
    v1 = (spec / "protocol-v1.md").read_text(encoding="utf-8")
    if "PROT/" in v1:
        failures.append("protocol-v1.md mentions a successor domain")
    for record in vectors["codec"][:31]:
        data = bytes.fromhex(record["hex"])
        if data[4:6] in (b"\x00\x01", b"\x00\x00"):
            failures.append("successor record uses a V1 or runtime prefix")
    return failures


def probe(binary, vectors):
    rng = random.Random(214)
    cases = []
    for v in vectors["codec"]:
        data = bytes.fromhex(v["hex"])
        cases.append(("R", data))
        if not v["valid"]:
            continue
        for _ in range(64):
            mutated = bytearray(data)
            choice = rng.randrange(4)
            if choice == 0:
                mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
            elif choice == 1:
                del mutated[rng.randrange(len(mutated)):]
            elif choice == 2:
                mutated.insert(rng.randrange(len(mutated) + 1), rng.randrange(256))
            else:
                at = rng.randrange(8, len(mutated))
                mutated[at:at + 4] = rng.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x00",
                                                 b"\x00\x00\x00\x01", b"\x00\x00\x01\x00"])
            cases.append(("R", bytes(mutated)))
    for v in vectors["inputs"]:
        data = bytes.fromhex(v["hex"])
        cases.append(("I", data))
        for _ in range(16):
            mutated = bytearray(data)
            mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
            cases.append(("I", bytes(mutated)))
    payload = "".join(f"{mode} {data.hex() or '-'}\n" for mode, data in cases)
    output = subprocess.run([str(binary)], input=payload, capture_output=True, text=True,
                            check=True).stdout.split("\n")
    failures = []
    for (mode, data), line in zip(cases, output):
        if mode == "R":
            try:
                r = decode_record(data)
                mine = f"1 {int(r.kind == 14 or signatures_valid(r))}"
            except Malformed:
                mine = "0 0"
        else:
            try:
                decode_inputs(data)
                mine = "1 1"
            except Malformed:
                mine = "0 0"
        if line.strip() != mine:
            failures.append(f"probe {mode} {data.hex()[:48]}...: C++ {line.strip()!r}, "
                            f"Python {mine!r}")
    if len(output) < len(cases):
        failures.append("probe output is incomplete")
    decodable = sum(1 for line in output if line.startswith("1"))
    if decodable * 10 < len(cases):
        failures.append("probe mutations rarely reach the decoder's accepting paths")
    return failures, len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--probe", type=Path, help="C++ nodo_protection_probe executable")
    args = parser.parse_args()
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    if vectors["codes"] != CODES:
        raise SystemExit("decision codes differ from the specification")
    failures = run_codec(vectors)
    scenario_failures, counts = run_scenarios(vectors, args.verbose)
    failures += scenario_failures + boundaries(vectors)
    probed = 0
    if args.probe:
        probe_failures, probed = probe(args.probe, vectors)
        failures += probe_failures
    for failure in failures[:40]:
        print("FAIL", failure)
    if failures:
        raise SystemExit(f"{len(failures)} failures")
    steps = sum(counts.values())
    print(f"verified {len(vectors['codec'])} records, {len(vectors['inputs'])} public inputs, "
          f"{len(vectors['scenarios'])} scenarios with {steps} decisions "
          f"({counts.get('ACCEPTED', 0)} accepted)" + (f", {probed} probe cases" if probed else ""))


if __name__ == "__main__":
    sys.setrecursionlimit(10000)
    main()
