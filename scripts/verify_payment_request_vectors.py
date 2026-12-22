#!/usr/bin/env python3
"""Independent check of the roadmap 2.16 payment request vectors.

This standard-library implementation follows docs/spec/payment-requests.md.
It shares no code with the vector writer or the C++ node. It has its own
carrier, base32, document and decimal decoders, request register, evidence
verifier, matcher and acknowledgement checks. V1 objects inside evidence are
decoded and verified with scripts/verify_v1_vectors.py, the independent V1
implementation with its own Ed25519 verifier. It reads the committed
expectations and never rewrites them. With --probe it compares carrier and
document decoding with the C++ codec on deterministic mutations.
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
from pathlib import Path

import verify_v1_vectors as v1

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "docs" / "spec" / "payment-request-vectors.json"
VERSION = 0x5201
NAMES = {1: "REQUEST", 2: "ACKNOWLEDGEMENT", 3: "EVIDENCE"}
CAP = {1: 2048, 2: 2048, 3: 4194304}
V1_CAPS = {2: 262144, 3: 4096, 5: 65536, 8: 1048576, 10: 1048576}
CARRIER_BYTES = 4096
TEXT_PREFIX = b"NODO-PAY:"
ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
MAX_AMOUNT = 2 ** 63 - 1
ZERO = bytes(32)
H = v1.h


class Malformed(Exception):
    pass


def check(condition, rule="malformed"):
    if not condition:
        raise Malformed(rule)


def be(value, width):
    return value.to_bytes(width, "big")


class Cursor:
    def __init__(self, data):
        self.data, self.at = data, 0

    def raw(self, size):
        check(0 <= size <= len(self.data) - self.at, "truncated")
        self.at += size
        return self.data[self.at - size:self.at]

    def uint(self, width):
        return int.from_bytes(self.raw(width), "big")

    def hash(self, size=32):
        value = self.raw(size)
        check(any(value), "zero identifier")
        return value

    def chain(self):
        value = self.raw(self.uint(4))
        check(1 <= len(value) <= 64 and all(c in b"abcdefghijklmnopqrstuvwxyz0123456789-_"
                                            for c in value), "chain ID")
        return value

    def blob(self):
        return self.raw(self.uint(4))

    def end(self):
        check(self.at == len(self.data), "trailing bytes")


class Obj:
    def __init__(self, **fields):
        self.__dict__.update(fields)


def v1_object(raw, kind):
    check(len(raw) >= 8 and raw[6:8] == be(kind, 2) and len(raw) <= V1_CAPS[kind], "V1 kind")
    try:
        return v1.top_level(raw, only=kind)
    except v1.Reject as error:
        raise Malformed(f"V1 object: {error}") from error


def proof(c):
    index, count = c.uint(4), c.uint(4)
    size = c.uint(4)
    check(size <= 64 and size * 32 <= len(c.data) - c.at, "siblings")
    siblings = [c.hash() for _ in range(size)]
    check(index < count, "proof index")
    return Obj(index=index, count=count, siblings=siblings)


def decode(data, expected=None):
    check(len(data) >= 8 and data[:4] == b"NODO", "magic")
    check(int.from_bytes(data[4:6], "big") == VERSION, "version")
    kind = int.from_bytes(data[6:8], "big")
    check(kind in NAMES and (expected is None or kind == expected), "kind")
    check(len(data) <= CAP[kind], "cap")
    c = Cursor(data)
    c.raw(8)
    r = Obj(kind=kind, data=data, id=H("PAY/ID/" + NAMES[kind], data))
    if kind == 1:
        r.version, r.purpose, r.profile = c.uint(2), c.uint(1), c.uint(1)
        r.chain, r.genesis, r.asset = c.chain(), c.hash(), c.uint(1)
        r.destination, r.amount, r.request_id = c.hash(), c.uint(8), c.hash(16)
        r.opening, r.opening_id, r.last = c.uint(8), c.hash(), c.uint(8)
        r.issuer, r.signature = c.hash(), c.raw(64)
        c.end()
        check(r.version == 1 and r.purpose == 1 and r.profile in (1, 2) and r.asset == 1,
              "version, purpose, profile or asset")
        check(1 <= r.amount <= MAX_AMOUNT, "amount")
        check(r.opening < r.last and r.last - r.opening <= 120, "window")
        check(r.destination not in (H("TREASURY", b""), H("ACCOUNT", r.issuer)),
              "destination")
        r.preimage = data[:-64]
    elif kind == 2:
        r.version, r.purpose, r.profile = c.uint(2), c.uint(1), c.uint(1)
        r.chain, r.genesis, r.issuer = c.chain(), c.hash(), c.hash()
        r.request, r.transaction_id, r.output_id = c.hash(), c.hash(), c.hash()
        r.height, r.amount, r.status, r.revision = c.uint(8), c.uint(8), c.uint(1), c.uint(4)
        flag = c.uint(1)
        check(flag in (0, 1), "optional flag")
        r.previous = c.hash() if flag else None
        r.signature = c.raw(64)
        c.end()
        check(r.version == 1 and r.purpose == 1 and r.profile in (1, 2), "version or purpose")
        check(r.height >= 1 and 1 <= r.amount <= MAX_AMOUNT and r.status in (1, 2),
              "height, amount or status")
        check(r.revision >= 1 and (r.previous is None) == (r.revision == 1), "revision")
        r.preimage = data[:-64]
    else:
        r.version, r.profile = c.uint(2), c.uint(1)
        r.chain, r.genesis = c.chain(), c.hash()
        r.anchor_height, r.anchor_id = c.uint(8), c.hash()
        count = c.uint(4)
        check(1 <= count <= 120 and count * 4 <= len(c.data) - c.at, "header count")
        r.header_bytes = [c.blob() for _ in range(count)]
        r.certificate_bytes, r.set_bytes = c.blob(), c.blob()
        r.transaction_bytes = c.blob()
        r.transaction_proof = proof(c)
        r.receipt_bytes = c.blob()
        r.receipt_proof = proof(c)
        r.leaf_bytes = c.blob()
        r.leaf_proof = proof(c)
        c.end()
        check(r.version == 1 and r.profile == 1, "version or profile")
        r.headers = [v1_object(x, 3) for x in r.header_bytes]
        r.certificate = v1_object(r.certificate_bytes, 8)
        r.set = v1_object(r.set_bytes, 10)
        r.transaction = v1_object(r.transaction_bytes, 2)
        r.receipt = v1_object(r.receipt_bytes, 5)
        try:
            r.leaf = v1.state_leaf(r.leaf_bytes)
        except v1.Reject as error:
            raise Malformed(f"state leaf: {error}") from error
    return r


def signed(domain, r):
    return v1.ed25519_verify(r.issuer, H(domain, r.preimage), r.signature)


# --- carriers and decimal entry --------------------------------------------------------

def base32(payload):
    check(payload and len(payload) % 8 not in (1, 3, 6), "base32 length")
    bits = value = 0
    out = bytearray()
    for char in payload:
        index = ALPHABET.find(bytes([char]))
        check(index >= 0, "base32 alphabet")
        value, bits = (value << 5) | index, bits + 5
        if bits >= 8:
            bits -= 8
            out.append((value >> bits) & 0xFF)
    check(value & ((1 << bits) - 1) == 0, "base32 tail bits")
    return bytes(out)


def to_text(document):
    bits = value = 0
    out = bytearray(TEXT_PREFIX)
    for byte in document:
        value, bits = (value << 8) | byte, bits + 8
        while bits >= 5:
            bits -= 5
            out.append(ALPHABET[(value >> bits) & 31])
    if bits:
        out.append(ALPHABET[(value << (5 - bits)) & 31])
    return bytes(out)


def open_carrier(kind, data):
    """('OK', document) or a rejection code."""
    if len(data) > CARRIER_BYTES:
        return "CARRIER", None
    if kind == "FILE":
        document = data
    else:
        if not data.startswith(TEXT_PREFIX):
            return "CARRIER", None
        try:
            document = base32(data[len(TEXT_PREFIX):])
        except Malformed:
            return "CARRIER", None
    try:
        decode(document, 1)
    except Malformed:
        return "MALFORMED", None
    return "OK", document


def parse_decimal(text_value):
    if len(text_value) > 20 or not text_value.isascii():
        return None
    whole, dot, fraction = text_value.partition(".")
    digits = "0123456789"
    if not whole or any(c not in digits for c in whole) or (len(whole) > 1 and whole[0] == "0"):
        return None
    if dot and (not 1 <= len(fraction) <= 8 or any(c not in digits for c in fraction)):
        return None
    value = int(whole) * 100_000_000 + int((fraction or "0").ljust(8, "0"))
    return value if 1 <= value <= MAX_AMOUNT else None


# --- opening a request --------------------------------------------------------------------

class Register:
    def __init__(self, context):
        self.profile, self.chain = context["profile"], context["chain_id"].encode()
        self.genesis = bytes.fromhex(context["genesis_hash"])
        self.issuers = {bytes.fromhex(k): v for k, v in context["issuers"].items()}
        self.tip = context["tip"]
        self.history = {int(k): bytes.fromhex(v) for k, v in context["history"].items()}
        self.opened = {}

    def open(self, kind, data):
        status, document = open_carrier(kind, data)
        if status != "OK":
            return status
        r = decode(document, 1)
        if (r.profile, r.chain, r.genesis) != (self.profile, self.chain, self.genesis):
            return "WRONG_NETWORK"
        if not signed("PAY/SIGN/REQUEST", r):
            return "BAD_SIGNATURE"
        if not self.issuers:
            return "UNKNOWN_ISSUER"
        if self.issuers.get(r.issuer) == "revoked":
            return "REVOKED_KEY"
        if r.issuer not in self.issuers:
            return "CHANGED_KEY"
        known = self.opened.get((r.issuer, r.request_id))
        if known is not None:
            return "DUPLICATE" if known == document else "CONFLICT"
        if r.opening > self.tip:
            return "STALE_VIEW"
        if self.history.get(r.opening) != r.opening_id:
            return "ANCHOR_MISMATCH"
        if self.tip >= r.last:
            return "EXPIRED"
        self.opened[(r.issuer, r.request_id)] = document
        return "ACCEPTED"


# --- evidence ------------------------------------------------------------------------------

def merkle_verify(kind, root, p, element):
    """V1 inclusion proof, siblings from the leaf upwards."""
    sides, first, last = [], 0, p.count
    while last - first > 1:
        split = 1
        while split * 2 < last - first:
            split *= 2
        if p.index < first + split:
            sides.append(True)  # the path goes left; the sibling is on the right
            last = first + split
        else:
            sides.append(False)
            first = first + split
    if len(sides) != len(p.siblings):
        return False
    node = H("MERKLE-LEAF/" + kind, be(p.index, 4) + element)
    for left, sibling in zip(reversed(sides), p.siblings):
        node = H("MERKLE-NODE/" + kind, node + sibling if left else sibling + node)
    return H("MERKLE-ROOT/" + kind, be(p.count, 4) + node) == root


def transfer_fields(raw):
    c = Cursor(raw)
    c.raw(8)
    c.chain()
    c.raw(32)
    kind = c.uint(1)
    key = c.raw(32)
    c.raw(16)
    amount = c.uint(8)
    c.raw(8)
    c.raw(32 * c.uint(4))
    payload = c.blob()
    return kind, key, amount, payload


def verify_evidence(data, context):
    """(code, facts) under pinned network and trusted set root."""
    try:
        e = decode(data, 3)
    except Malformed:
        return "MALFORMED", None
    pins = (context["profile"], context["chain_id"].encode(),
            bytes.fromhex(context["genesis_hash"]))
    nested = e.headers + [e.certificate, e.transaction]
    if (e.profile, e.chain, e.genesis) != pins or any(
            (x["chain"].encode(), x["genesis"]) != (e.chain, e.genesis) for x in nested):
        return "WRONG_NETWORK", None
    last = e.headers[-1]
    set_root = H("VALSET", e.set_bytes)
    if set_root != bytes.fromhex(context["trusted_set_root"]) or last["set_root"] != set_root:
        return "UNTRUSTED", None
    parent = e.anchor_id
    for offset, header in enumerate(e.headers, 1):
        if header["height"] != e.anchor_height + offset or header["parent"] != parent:
            return "BAD_CONTINUITY", None
        parent = header["id"]
    qc = e.certificate
    weights = {entry[0]: (entry[1], entry[2]) for entry in e.set}
    if not (qc["step"] == 2 and qc["height"] == last["height"] and qc["block"] == last["id"]
            and qc["set_root"] == set_root and qc["round"] >= last["round"]
            and all(voter in weights for voter, _, _ in qc["votes"])
            and qc["total"] == sum(w for w, _ in weights.values())
            and qc["signed"] == sum(weights[v][0] for v, _, _ in qc["votes"])
            and all(v1.verify_domain("SIGN/VOTE", v1.vote_preimage(qc, voter, time),
                                     weights[voter][1], signature)
                    for voter, time, signature in qc["votes"])):
        return "BAD_CERTIFICATE", None
    txid = H("TXID", e.transaction_bytes)
    if not (merkle_verify("tx", last["tx_root"], e.transaction_proof, e.transaction_bytes)
            and merkle_verify("receipt", last["receipt_root"], e.receipt_proof,
                              e.receipt_bytes)
            and e.receipt_proof.index == e.transaction_proof.index
            and e.receipt["id"] == txid):
        return "BAD_INCLUSION", None
    kind, key, amount, recipient = transfer_fields(e.transaction_bytes)
    if kind != 1 or not v1.verify_domain("SIGN/TX", e.transaction_bytes[:-64], key,
                                         e.transaction_bytes[-64:]):
        return "BAD_TRANSFER", None
    domain, lot_key, value, _ = e.leaf
    output = H("LOT", txid + be(0, 4))
    key_bytes = e.leaf_bytes[:1 + 4 + len(lot_key)]
    ok = domain == 2 and lot_key == output
    if ok:
        origin, owner = value[:32], value[32:64]
        lot_amount = int.from_bytes(value[64:72], "big")
        created, status = int.from_bytes(value[72:80], "big"), value[80]
        ok = (origin == txid and owner == recipient and lot_amount == amount
              and created == last["height"] and status == 1
              and H("EFFECT", key_bytes) in e.receipt["effects"]
              and merkle_verify("state", e.receipt["root"], e.leaf_proof, e.leaf_bytes))
    if not ok:
        return "BAD_EFFECT", None
    return "ACCEPTED", Obj(profile=e.profile, chain=e.chain, genesis=e.genesis,
                           anchor_height=e.anchor_height, anchor_id=e.anchor_id,
                           height=last["height"], txid=txid, output=output,
                           recipient=recipient, amount=amount)


def match(request_doc, evidence_doc, root):
    r = decode(request_doc, 1)
    if not signed("PAY/SIGN/REQUEST", r):
        raise SystemExit("match vectors need a valid request")
    context = {"profile": r.profile, "chain_id": r.chain.decode(),
               "genesis_hash": r.genesis.hex(), "trusted_set_root": root}
    code, facts = verify_evidence(evidence_doc, context)
    if code != "ACCEPTED" or facts.recipient != r.destination:
        return "REJECTED", r, facts
    if (facts.anchor_height, facts.anchor_id) != (r.opening, r.opening_id):
        return "UNRESOLVED", r, facts
    if facts.amount != r.amount or not r.opening < facts.height <= r.last:
        return "REVIEW", r, facts
    return "PAID", r, facts


def verify_acknowledgement(ack_doc, request_doc, evidence_doc, root, previous_doc):
    try:
        a = decode(ack_doc, 2)
    except Malformed:
        return "MALFORMED"
    if not signed("PAY/SIGN/ACKNOWLEDGEMENT", a):
        return "BAD_SIGNATURE"
    result, r, facts = match(request_doc, evidence_doc, root)
    if a.issuer != r.issuer:
        return "WRONG_ISSUER"
    if facts is None or (a.profile, a.chain, a.genesis) != (r.profile, r.chain, r.genesis) \
            or a.request != r.id or (a.transaction_id, a.output_id, a.height, a.amount) != (
                facts.txid, facts.output, facts.height, facts.amount):
        return "MISMATCH"
    if (a.status, result) not in ((1, "PAID"), (2, "REVIEW")):
        return "WRONG_STATUS"
    if a.revision > 1:
        if previous_doc is None:
            return "BROKEN_CHAIN"
        p = decode(previous_doc, 2)
        if not (signed("PAY/SIGN/ACKNOWLEDGEMENT", p) and p.id == a.previous
                and p.issuer == a.issuer and p.request == a.request
                and p.revision + 1 == a.revision):
            return "BROKEN_CHAIN"
    return "ACCEPTED"


# --- runs ------------------------------------------------------------------------------------

def run(vectors):
    failures, counts = [], {}
    library = {k: bytes.fromhex(v) for k, v in vectors["library"].items()}

    def tally(group, got, expected, name):
        counts[group] = counts.get(group, 0) + 1
        if got != expected:
            failures.append(f"{group} {name}: got {got}, expected {expected}")

    for d in vectors["documents"]:
        data = bytes.fromhex(d["hex"])
        try:
            r = decode(data)
            ok = True
        except Malformed:
            ok = False
        tally("documents", ok, d["valid"], d["name"])
        if ok and d["valid"] and r.id.hex() != d["id"]:
            failures.append(f"documents {d['name']}: ID")
        if ok and r.kind in (1, 2):
            domain = "PAY/SIGN/REQUEST" if r.kind == 1 else "PAY/SIGN/ACKNOWLEDGEMENT"
            if not signed(domain, r):
                failures.append(f"documents {d['name']}: signature")
    for c in vectors["carriers"]:
        status, document = open_carrier(c["carrier"], bytes.fromhex(c["hex"]))
        tally("carriers", status, c["expect"], c["name"])
        if status == "OK" and document.hex() != c.get("document"):
            failures.append(f"carriers {c['name']}: document bytes")
    for scenario in vectors["openings"]:
        register = Register(scenario["context"])
        for index, step in enumerate(scenario["steps"]):
            tally("openings", register.open(step["carrier"], bytes.fromhex(step["hex"])),
                  step["expect"], f"{scenario['name']} step {index}")
    for e in vectors["evidence"]:
        tally("evidence", verify_evidence(bytes.fromhex(e["hex"]), e["context"])[0],
              e["expect"], e["name"])
    for m in vectors["matches"]:
        tally("matches", match(library[m["request"]], library[m["evidence"]],
                               m["trusted_set_root"])[0], m["expect"], m["name"])
    for a in vectors["acknowledgements"]:
        previous = library[a["previous"]] if a["previous"] else None
        tally("acknowledgements", verify_acknowledgement(
            bytes.fromhex(a["hex"]), library[a["request"]], library[a["evidence"]],
            a["trusted_set_root"], previous), a["expect"], a["name"])
    for text_value, expected in vectors["decimals"]:
        tally("decimals", parse_decimal(text_value), expected, repr(text_value))
    return failures, counts


def boundaries(vectors):
    """V1 registries stay closed and no document authorizes a debit."""
    failures = []
    if "PAY/" in (ROOT / "docs" / "spec" / "protocol-v1.md").read_text(encoding="utf-8"):
        failures.append("protocol-v1.md mentions a payment document domain")
    if any(d.startswith("PAY/") for d in v1.SIGN_DOMAINS):
        failures.append("the V1 registry knows a payment domain")
    for name, raw in vectors["library"].items():
        data = bytes.fromhex(raw)
        try:
            v1.top_level(data)
            failures.append(f"{name}: the V1 decoder accepted a payment document")
        except v1.Reject:
            pass
        r = decode(data)
        if r.kind == 3:
            continue
        for domain in sorted(v1.SIGN_DOMAINS):
            if v1.ed25519_verify(r.issuer, H(domain, r.preimage), r.signature):
                failures.append(f"{name}: its signature verifies under {domain}")
        other = "PAY/SIGN/ACKNOWLEDGEMENT" if r.kind == 1 else "PAY/SIGN/REQUEST"
        if signed(other, r):
            failures.append(f"{name}: its signature verifies under {other}")
        if r.kind == 1 and r.destination == H("ACCOUNT", r.issuer):
            failures.append(f"{name}: the request key controls the destination")
    return failures


def probe(binary, vectors):
    rng = random.Random(216)
    cases = []
    sources = [("D", bytes.fromhex(d["hex"])) for d in vectors["documents"]]
    sources += [({"LINK": "L", "QR": "Q", "FILE": "F"}[c["carrier"]], bytes.fromhex(c["hex"]))
                for c in vectors["carriers"]]
    for mode, data in sources:
        cases.append((mode, data))
        if not data or len(data) > 8192:
            continue
        for _ in range(16):
            mutated = bytearray(data)
            choice = rng.randrange(4)
            if choice == 0:
                mutated[rng.randrange(len(mutated))] ^= 1 << rng.randrange(8)
            elif choice == 1:
                del mutated[rng.randrange(len(mutated)):]
            elif choice == 2:
                mutated.insert(rng.randrange(len(mutated) + 1),
                               rng.choice(ALPHABET) if mode in "LQ" else rng.randrange(256))
            else:
                at = rng.randrange(len(mutated))
                mutated[at:at + 1] = rng.choice([b"a", b"=", b"%", b"\n", b"\0", b"1"])
            cases.append((mode, bytes(mutated)))
    # Signatures are not decoding rules, so changing one keeps a request or
    # acknowledgement decodable and reaches the accepting paths with new bytes.
    for d in vectors["documents"]:
        data = bytes.fromhex(d["hex"])
        if not d["valid"] or int.from_bytes(data[6:8], "big") == 3:
            continue
        for _ in range(12):
            mutated = bytearray(data)
            mutated[len(data) - 1 - rng.randrange(64)] ^= 1 << rng.randrange(8)
            mutated = bytes(mutated)
            cases.append(("D", mutated))
            if mutated[6:8] == b"\0\1":
                cases += [("L", to_text(mutated)), ("Q", to_text(mutated)), ("F", mutated)]
    payload = "".join(f"{mode} {data.hex() or '-'}\n" for mode, data in cases)
    output = subprocess.run([str(binary)], input=payload, capture_output=True, text=True,
                            check=True).stdout.split("\n")
    failures = []
    for (mode, data), line in zip(cases, output):
        if mode == "D":
            try:
                mine = "1 " + decode(data).id.hex()
            except Malformed:
                mine = "0"
        else:
            status, document = open_carrier({"L": "LINK", "Q": "QR", "F": "FILE"}[mode], data)
            mine = "1 " + document.hex() if status == "OK" else "0 " + status
        if line.strip() != mine:
            failures.append(f"probe {mode} {data.hex()[:40]}...: C++ {line.strip()[:60]!r}, "
                            f"Python {mine[:60]!r}")
    if len(output) < len(cases):
        failures.append("probe output is incomplete")
    decoded = sum(1 for line in output if line.startswith("1"))
    if decoded * 10 < len(cases):
        failures.append("probe mutations rarely reach the accepting paths")
    return failures, (len(cases), decoded)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, help="C++ nodo_payment_probe executable")
    args = parser.parse_args()
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    failures, counts = run(vectors)
    failures += boundaries(vectors)
    probed = None
    if args.probe:
        probe_failures, probed = probe(args.probe, vectors)
        failures += probe_failures
    for failure in failures[:40]:
        print("FAIL", failure)
    if failures:
        raise SystemExit(f"{len(failures)} failures")
    summary = ", ".join(f"{count} {group}" for group, count in counts.items())
    print(f"verified {summary}"
          + (f", {probed[0]} probe cases ({probed[1]} decoded)" if probed else ""))


if __name__ == "__main__":
    sys.setrecursionlimit(10000)
    main()
