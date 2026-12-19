"""Verify the published v1 vectors with a second, independent implementation.

This file implements docs/spec/protocol-v1.md and ADR 0008. It uses only the
Python standard library, shares no code with the vector generators or the C++
node, and contains its own strict decoder and its own Ed25519 verifier
(RFC 8032, slow and not constant time: for public test vectors only).

With --probe it also compares accept/reject decisions with the C++ codec on
deterministic mutations of the encoding fixtures and the canonical bytes from
accepted transition cases, as protocol v1 section 7 requires.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import subprocess
import unicodedata
from pathlib import Path

SPEC = Path(__file__).resolve().parent.parent / "docs" / "spec"
U32_MAX, U64_MAX = 2 ** 32 - 1, 2 ** 64 - 1
DAY = 86400
MAX_LIST = 1048576
CAPS = {1: 1048576, 2: 262144, 3: 4096, 4: 1048576, 5: 65536, 6: 1024,
        7: 4194304, 8: 1048576, 9: 262144, 10: 1048576, 11: 1048576,
        12: 4194304, 13: 524288, 14: 4194304, 15: 721}
MAX_SET = 9619  # Largest kind 10 object below its 1 MiB cap.
# What a 4 MiB envelope leaves after framing, a header and two maximal QCs.
BODY_AND_RECEIPTS = CAPS[14] - 262 - 8 - 569 - 2 * CAPS[8]
MAX_STATE_VALUE = 68 + 52 * MAX_SET  # Domain 13 with a full set.
MAX_STATE_LEAF = 1 + 4 + 64 + 4 + MAX_STATE_VALUE
PAGE_BYTES = 262144  # Framed leaves of a page that holds more than one.
MAX_RANGE_PROOF = 64
SIGN_DOMAINS = {"SIGN/TX", "SIGN/VOTE", "SIGN/PROPOSAL", "SIGN/ENVELOPE",
                "SIGN/HANDSHAKE", "SIGN/PEER"}


class Reject(Exception):
    """The input is not a canonical v1 object."""


def need(condition: bool, rule: str) -> None:
    if not condition:
        raise Reject(rule)


def inner(kind: int) -> int:
    """A nested object omits the eight-byte prefix that its cap includes."""
    return CAPS[kind] - 8


def h(domain: str, data: bytes) -> bytes:
    return hashlib.sha256(
        b"NODO/V1/" + domain.encode("ascii") + b"\0" + data).digest()


def merkle_root(kind: str, values: list[bytes]) -> bytes:
    if not values:
        return h(f"MERKLE-EMPTY/{kind}", b"")

    def subtree(first: int, last: int) -> bytes:
        if last - first == 1:
            return h(f"MERKLE-LEAF/{kind}",
                     first.to_bytes(4, "big") + values[first])
        split = 1
        while split * 2 < last - first:
            split *= 2
        return h(f"MERKLE-NODE/{kind}",
                 subtree(first, first + split) + subtree(first + split, last))

    return h(f"MERKLE-ROOT/{kind}",
             len(values).to_bytes(4, "big") + subtree(0, len(values)))


def range_root(kind: str, count: int, first: int, values: list[bytes],
               proof: list[bytes]) -> bytes:
    """Root of a `count`-leaf tree from one leaf range and its complement."""
    used, last = 0, first + len(values)
    need(0 <= first < last <= count, "leaf range")

    def subtree(low: int, high: int) -> bytes:
        nonlocal used
        if high <= first or last <= low:
            need(used < len(proof), "range proof is complete")
            used += 1
            return proof[used - 1]
        if high - low == 1:
            return h(f"MERKLE-LEAF/{kind}",
                     low.to_bytes(4, "big") + values[low - first])
        middle = low + (1 << ((high - low - 1).bit_length() - 1))
        left = subtree(low, middle)
        return h(f"MERKLE-NODE/{kind}", left + subtree(middle, high))

    tree = subtree(0, count)
    need(used == len(proof), "range proof has no extra hashes")
    return h(f"MERKLE-ROOT/{kind}", count.to_bytes(4, "big") + tree)


# --- Ed25519 verification (RFC 8032 section 5.1.7) -------------------------

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def point_add(a, b):
    e = (a[1] - a[0]) * (b[1] - b[0]) % P
    f = (a[1] + a[0]) * (b[1] + b[0]) % P
    g, k = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    x, y, z, t = f - e, k - g, k + g, f + e
    return x * y % P, z * t % P, y * z % P, x * t % P


def point_multiply(scalar: int, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def point_decode(raw: bytes):
    value = int.from_bytes(raw, "little")
    sign, y = value >> 255, value & (2 ** 255 - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = point_decode((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    a, r = point_decode(public_key), point_decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if len(signature) != 64 or a is None or r is None or s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(
        signature[:32] + public_key + message).digest(), "little") % L
    left, right = point_multiply(s, BASE), point_add(r, point_multiply(k, a))
    return ((left[0] * right[2] - right[0] * left[2]) % P == 0
            and (left[1] * right[2] - right[1] * left[2]) % P == 0)


def verify_domain(domain: str, preimage: bytes, key: bytes,
                  signature: bytes) -> bool:
    return domain in SIGN_DOMAINS and ed25519_verify(
        key, h(domain, preimage), signature)


# --- Strict reader ----------------------------------------------------------

class Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        need(len(self.data) - self.at >= size, "truncated input")
        self.at += size
        return self.data[self.at - size:self.at]

    def uint(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def u8(self) -> int:
        return self.uint(1)

    def u16(self) -> int:
        return self.uint(2)

    def u32(self) -> int:
        return self.uint(4)

    def u64(self) -> int:
        return self.uint(8)

    def i64(self) -> int:
        return int.from_bytes(self.take(8), "big", signed=True)

    def id(self) -> bytes:
        return self.take(32)

    def sig(self) -> bytes:
        return self.take(64)

    def blob(self, limit: int) -> bytes:
        size = self.u32()
        need(size <= limit, "byte field over its cap")
        return self.take(size)

    def optional(self, read):
        flag = self.u8()
        need(flag <= 1, "optional flag is not 0 or 1")
        return read() if flag else None

    def items(self, limit: int, read) -> list:
        count = self.u32()
        need(count <= min(limit, MAX_LIST), "list over its cap")
        # Every element takes at least one byte, so this bounds the work.
        need(count <= len(self.data) - self.at, "list count over the input")
        return [read() for _ in range(count)]

    def ids(self, limit: int) -> list[bytes]:
        return self.items(limit, self.id)

    def nested(self, limit: int, decode):
        return decode(self.blob(limit))

    def chain(self) -> str:
        raw = self.blob(64)
        need(len(raw) > 0 and all(c in b"abcdefghijklmnopqrstuvwxyz0123456789_-"
                                  for c in raw), "chain_id alphabet")
        return raw.decode("ascii")

    def text(self, limit: int) -> str:
        try:
            value = self.blob(limit).decode("utf-8")
        except UnicodeDecodeError as error:
            raise Reject("string is not UTF-8") from error
        need("\0" not in value, "string contains NUL")
        need(unicodedata.is_normalized("NFC", value), "string is not NFC")
        return value

    def end(self) -> None:
        need(self.at == len(self.data), "trailing bytes")


def ascending(values: list) -> bool:
    return all(a < b for a, b in zip(values, values[1:]))


def top(kind: int, payload: bytes) -> bytes:
    return b"NODO" + (1).to_bytes(2, "big") + kind.to_bytes(2, "big") + payload


def reader(decode):
    """Wraps a schema so that it must consume its whole input."""
    def run(raw: bytes):
        r = Reader(raw)
        value = decode(r, raw)
        r.end()
        return value
    return run


# --- Objects ------------------------------------------------------------------

def governance_action(kind: int, raw: bytes) -> None:
    r = Reader(raw)
    if kind == 1:
        tag, value, epoch = r.u8(), r.u64(), r.u64()
        low, high = {1: (0, U64_MAX), 2: (1, U64_MAX), 3: (428, 262144),
                     4: (64462, 1048576), 5: (44552, 4194304),
                     6: (5000000, 16777216), 7: (1, U64_MAX)}.get(tag, (1, 0))
        need(low <= value <= high and epoch > 0, "parameter out of range")
    elif kind == 2:
        r.id()
        need(r.u64() > 0, "spend amount is positive")
    elif kind == 4:
        need(r.u16() > 1 and r.u64() > 0, "upgrade version or height")
        r.take(96)
    elif kind == 5:
        need(r.u64() > 0, "cancel height is positive")
        r.id()
    else:
        need(kind == 3, "unknown governance action")
    r.end()


def transaction_payload(kind: int, amount: int, raw: bytes) -> None:
    need(1 <= kind <= 13, "unknown transaction type")
    need((amount > 0) == (kind <= 6 or kind == 11), "amount for type")
    r = Reader(raw)
    if kind == 11:
        action = r.u8()
        r.id()
        body = r.blob(len(raw))
        r.u64()
        governance_action(action, body)
    elif kind == 12:
        r.id()
        need(1 <= r.u8() <= 3, "unknown vote choice")
        r.id()
    else:
        r.take({2: 0, 7: 64, 10: 72}.get(kind, 32))
    r.end()


@reader
def transaction(r: Reader, raw: bytes) -> dict:
    tx = {"chain": r.chain(), "genesis": r.id(), "type": r.u8(), "key": r.id()}
    nonce, expiry, amount, fee = r.u64(), r.u64(), r.u64(), r.u64()
    tx["fee"] = fee
    lots = r.ids(128)
    payload = r.blob(65536)
    tx["signature"] = r.sig()
    need(nonce > 0 and expiry > 0, "nonce and expiry are positive")
    need(ascending(lots), "input lots are sorted and unique")
    transaction_payload(tx["type"], amount, payload)
    need(bool(lots) or (fee == 0 and (amount == 0 or tx["type"] in (4, 5))),
         "a debit needs an input lot")
    need(len(raw) + 8 <= CAPS[2], "transaction over its cap")
    return tx


@reader
def header(r: Reader, raw: bytes) -> dict:
    v = {"chain": r.chain(), "genesis": r.id(), "height": r.u64(),
         "version": r.u16(), "rules": r.id(), "next_version": r.u16(),
         "next_rules": r.id(), "round": r.u64(), "parent": r.id(),
         "time": r.i64(), "proposer": r.id(), "set_root": r.id(),
         "next_set_root": r.id(), "parameter_root": r.id(), "fee": r.u64(),
         "parent_qc": r.id(), "body_root": r.id(), "tx_root": r.id(),
         "receipt_root": r.id(), "evidence_root": r.id(),
         "state_root": r.id(), "body_bytes": r.u32(), "units": r.u64()}
    need(v["version"] == 1 and any(v["rules"]) and v["time"] > 0,
         "v1 header version, rules and time")
    need((v["next_version"] == 1 and v["next_rules"] == v["rules"])
         or (v["height"] > 0 and v["next_version"] == 2),
         "header must retain its rules or announce the immediate successor")
    need(v["height"] != 0 or not any(v["parent"] + v["parent_qc"]),
         "genesis has no parent or parent QC")
    need(v["height"] != 1 or v["parent_qc"] == bytes(32),
         "height 1 has no parent QC")
    v["id"] = h("BLOCK", top(3, raw))
    return v


@reader
def upgrade_value(r: Reader, raw: bytes) -> dict:
    before, after = r.u16(), r.u16()
    previous, successor = r.id(), r.id()
    r.take(96)  # Rule bundle, vectors and migration.
    status = r.u8()
    need(before > 0 and after == before + 1 and 1 <= status <= 3,
         "upgrade schedule")
    return {"version": after, "previous": previous, "rules": successor,
            "status": status}


@reader
def system_record(r: Reader, raw: bytes) -> tuple:
    tag, affected = r.u8(), r.id()
    r.id()
    need(1 <= tag <= 10, "system record tag")
    if tag == 8:
        upgrade_value(r.blob(165))
    else:
        need(len(r.blob(32)) == 32, "system record next-value hash")
    return tag, affected


@reader
def vote(r: Reader, raw: bytes) -> dict:
    v = {"chain": r.chain(), "genesis": r.id(), "height": r.u64(),
         "round": r.u64(), "step": r.u8(), "block": r.optional(r.id),
         "validator": r.id(), "time": r.i64(), "signature": r.sig()}
    need(v["height"] > 0 and v["step"] in (1, 2) and v["time"] > 0,
         "vote height, step and time")
    return v


@reader
def quorum_certificate(r: Reader, raw: bytes) -> dict:
    qc = {"chain": r.chain(), "genesis": r.id(), "height": r.u64(),
          "round": r.u64(), "step": r.u8(), "block": r.optional(r.id),
          "set_root": r.id()}

    @reader
    def entry(e: Reader, _: bytes) -> tuple:
        return e.id(), e.i64(), e.sig()

    votes = r.items(MAX_SET, lambda: r.nested(104, entry))
    total, signed, required = r.u64(), r.u64(), r.u64()
    need(qc["height"] > 0 and qc["step"] in (1, 2) and bool(votes),
         "QC height, step and votes")
    need(total > 0 and required == 2 * total // 3 + 1
         and required <= signed <= total, "strict two-thirds quorum")
    need(all(time > 0 for _, time, _ in votes), "vote times are positive")
    need(ascending([v[0] for v in votes]), "voters sorted and unique")
    return qc | {"votes": votes, "total": total, "signed": signed,
                 "id": h("QC", top(8, raw))}


def vote_preimage(qc: dict, voter: bytes, time: int) -> bytes:
    """The unsigned kind 6 bytes that a certificate entry stands for."""
    block = qc["block"]
    chain = qc["chain"].encode("ascii")
    return top(6, b"".join((
        len(chain).to_bytes(4, "big"), chain, qc["genesis"],
        qc["height"].to_bytes(8, "big"), qc["round"].to_bytes(8, "big"),
        bytes([qc["step"]]), b"\0" if block is None else b"\1" + block,
        voter, time.to_bytes(8, "big", signed=True))))


def same_network(a: dict, b: dict) -> bool:
    return (a["chain"], a["genesis"]) == (b["chain"], b["genesis"])


def parent_certificate(head: dict, qc: dict | None) -> None:
    """Object-level binding of the exact parent PRECOMMIT certificate."""
    need((qc is None) == (head["height"] == 1),
         "every height above 1 carries its parent QC")
    need(qc is None or (same_network(qc, head) and qc["step"] == 2
                        and qc["height"] == head["height"] - 1
                        and qc["block"] == head["parent"]
                        and qc["id"] == head["parent_qc"]), "parent QC")


def value_certificate(head: dict, qc: dict, step: int) -> None:
    """A QC for this header, which cannot precede the value's own round."""
    need(same_network(qc, head) and qc["step"] == step
         and qc["height"] == head["height"] and qc["block"] == head["id"]
         and qc["set_root"] == head["set_root"]
         and qc["round"] >= head["round"], "certificate for this value")


@reader
def evidence(r: Reader, raw: bytes) -> dict:
    kind, first, second = r.u8(), r.blob(CAPS[9]), r.blob(CAPS[9])
    need(first < second, "signed objects are sorted and distinct")
    if kind == 1:
        a, b = top_level(first, 6), top_level(second, 6)
        same = ("chain", "genesis", "height", "round", "step", "validator")
        need(a["block"] != b["block"], "votes do not conflict")
    else:
        need(kind == 2, "unknown evidence kind")
        a, b = top_level(first, 15), top_level(second, 15)
        # The signer and its round, not the creator of the reproposed value.
        same = ("chain", "genesis", "height", "round", "proposer")
        need(a["block"] != b["block"], "proposals do not conflict")
    need(all(a[k] == b[k] for k in same), "evidence for different positions")
    return {"id": h("EVIDENCE", top(9, raw)), "kind": kind,
            "first": a, "objects": (first, second)}


@reader
def body(r: Reader, raw: bytes) -> dict:
    txs, proofs = [], []

    def read_tx():
        txs.append(r.blob(inner(2)))
        return transaction(txs[-1])

    def read_evidence():
        proofs.append(r.blob(inner(9)))
        return evidence(proofs[-1])

    r.items(4096, read_tx)
    found = r.items(32, read_evidence)
    record_bytes = r.items(4096, lambda: r.blob(234))
    records = [system_record(raw_record) for raw_record in record_bytes]
    need(len(set(txs)) == len(txs), "duplicate transaction")
    need(ascending([e["id"] for e in found]), "evidence sorted by ID")
    need(len(records) == len(set(records)), "duplicate system record")
    # Tags 5, 7 and 8 follow execution order in the transaction list.
    phases = {1: 1, 4: 2, 5: 3, 7: 3, 8: 3, 6: 4, 2: 5, 3: 6, 10: 7, 9: 8}
    order = [(phases[tag], b"" if tag in (5, 7, 8) else affected)
             for tag, affected in records]
    need(order == sorted(order), "system transition order")
    complete = top(4, raw)
    need(len(complete) <= CAPS[4], "body over its cap")
    transactions = [top(2, tx) for tx in txs]
    evidence_bytes = [top(9, e) for e in proofs]
    return {"root": h("BODY", complete), "size": len(complete),
            "transactions": transactions, "evidence": evidence_bytes,
            "records": record_bytes, "tx_root": merkle_root("tx", transactions),
            "evidence_root": merkle_root("evidence", evidence_bytes)}


def commitments(head: dict, content: dict) -> None:
    need(head["height"] > 0 and head["body_bytes"] == content["size"]
         and head["body_root"] == content["root"]
         and head["tx_root"] == content["tx_root"]
         and head["evidence_root"] == content["evidence_root"],
         "the header commits to the body")


@reader
def receipt(r: Reader, raw: bytes) -> dict:
    return {"id": r.id(), "units": r.u64(), "fee": r.u64(),
            "effects": r.ids(256), "root": r.id()}


def authorization(head: dict, round_: int, proposer: bytes,
                  valid_round: int | None) -> dict:
    """The round-specific signature context of one immutable header."""
    need(head["height"] > 0, "proposal height is positive")
    if valid_round is None:
        need((head["round"], head["proposer"]) == (round_, proposer),
             "a new value belongs to this round and proposer")
    else:
        need(head["round"] <= valid_round < round_,
             "the valid round lies between creation and reproposal")
    return {"chain": head["chain"], "genesis": head["genesis"],
            "height": head["height"], "round": round_, "proposer": proposer,
            "valid_round": valid_round, "block": head["id"], "header": head}


@reader
def signed_proposal_header(r: Reader, raw: bytes) -> dict:
    need(len(raw) == inner(15), "fixed signed proposal header length")
    head_bytes = r.blob(564)
    head = header(head_bytes)
    need(not any(r.take(564 - len(head_bytes))), "header padding is zero")
    round_, proposer = r.u64(), r.id()
    has_round, valid_round, qc_hash = r.u8(), r.u64(), r.id()
    need(has_round <= 1, "valid round presence is boolean")
    need(has_round == any(qc_hash) and (has_round or valid_round == 0),
         "proof fields are present together")
    r.sig()
    return authorization(head, round_, proposer,
                         valid_round if has_round else None)


@reader
def proposal_fields(r: Reader, raw: bytes) -> dict:
    """Canonical fields of kind 7, before any certificate or body binding."""
    head_bytes = r.blob(inner(3))
    head = header(head_bytes)
    content = r.nested(inner(4), body)
    round_, proposer = r.u64(), r.id()
    parent = r.optional(lambda: r.nested(inner(8), quorum_certificate))
    valid_round = r.optional(r.u64)
    lock = r.optional(lambda: r.nested(inner(8), quorum_certificate))
    need((valid_round is None) == (lock is None), "proof of lock is complete")
    signed = authorization(head, round_, proposer, valid_round)
    preimage = top(15, b"".join((
        len(head_bytes).to_bytes(4, "big"), head_bytes,
        bytes(564 - len(head_bytes)), round_.to_bytes(8, "big"), proposer,
        bytes([lock is not None]), (valid_round or 0).to_bytes(8, "big"),
        lock["id"] if lock else bytes(32))))
    return signed | {"body": content, "parent": parent, "lock": lock,
                     "preimage": preimage, "signature": r.sig()}


def proposal(raw: bytes) -> dict:
    p = proposal_fields(raw)
    commitments(p["header"], p["body"])
    parent_certificate(p["header"], p["parent"])
    if p["lock"] is not None:
        value_certificate(p["header"], p["lock"], 1)
        need(p["lock"]["round"] == p["valid_round"], "proof of lock round")
    return p


@reader
def finalized_artifact(r: Reader, raw: bytes) -> dict:
    head = r.nested(inner(3), header)
    commitments(head, r.nested(inner(4), body))
    receipts = r.items(8192, lambda: r.blob(inner(5)))
    need(head["body_bytes"] + sum(4 + len(item) for item in receipts)
         <= BODY_AND_RECEIPTS, "finalized artifact reserve")
    for item in receipts:
        receipt(item)
    need(head["receipt_root"] == merkle_root(
        "receipt", [top(5, item) for item in receipts]), "receipt root")
    parent = r.optional(lambda: r.nested(inner(8), quorum_certificate))
    parent_certificate(head, parent)
    value_certificate(head, r.nested(inner(8), quorum_certificate), 2)
    return {"height": head["height"]}


@reader
def validator_set(r: Reader, raw: bytes) -> list:
    @reader
    def entry(e: Reader, _: bytes):
        validator, _owner, key = e.id(), e.id(), e.id()
        weight, status = e.u64(), e.u8()
        need(weight > 0 and 1 <= status <= 5
             and bytes(32) not in (validator, key), "validator entry")
        return validator, weight, key, status

    entries = r.items(MAX_SET, lambda: r.nested(105, entry))
    need(bool(entries) and ascending([e[0] for e in entries])
         and len(entries) == len({e[2] for e in entries})
         and sum(e[1] for e in entries) <= U64_MAX, "validator set")
    return entries


@reader
def parameter_set(r: Reader, raw: bytes) -> tuple[int, int]:
    length, target, stake = r.u64(), r.u64(), r.u64()
    tx_bytes, block_bytes = r.u32(), r.u32()
    block_units, tx_units, base, unit, deposit, spend, timelock = (
        r.u64() for _ in range(7))
    churn, delay, unbonding, age, subjectivity, skew = (
        r.u16(), r.u64(), r.u64(), r.u64(), r.u64(), r.u64())
    vote_slash, proposal_slash, jail = r.u16(), r.u16(), r.u64()
    need(1 <= target <= 300 and DAY <= length * target <= 7 * DAY,
         "epoch duration")
    need(min(stake, unit, deposit, spend, timelock) > 0, "positive parameters")
    need(1 <= churn <= 3333 and delay >= 2, "churn and activation delay")
    need(0 < age <= 21 * DAY and unbonding >= 28 * DAY and unbonding > age
         and jail >= unbonding and 0 < subjectivity <= 14 * DAY
         and 0 < skew <= 30, "accountability windows")
    # Jail is at least as long as unbonding, so its deadline bounds both.
    latest_genesis = 2**63 - 1 - delay * length * target - jail
    need(latest_genesis >= 1, "no positive genesis time permits a valid deadline")
    need(1 <= vote_slash <= 10000 and 1 <= proposal_slash <= 10000, "slashes")
    need(428 <= tx_bytes <= 262144 and tx_bytes + 64034 <= block_bytes <= 1048576,
         "byte limits")
    need(5000000 <= block_units <= 16777216
         and tx_bytes + 44124 <= tx_units <= min(4194304, block_units // 2),
         "unit limits")
    need(base + unit * tx_units <= U64_MAX, "fee overflow")
    return stake, latest_genesis


@reader
def genesis(r: Reader, raw: bytes) -> dict:
    chain = r.chain()
    timestamp = r.i64()
    need(timestamp > 0, "timestamps are positive")
    rules = r.id()
    need(rules != bytes(32), "rule_set_hash is nonzero")
    minimum_stake, latest_genesis = r.nested(142, parameter_set)
    need(timestamp <= latest_genesis, "first settlement deadline exceeds i64")
    frozen = r.blob(inner(10))
    validators = validator_set(frozen)
    need(len(validators) >= 4 and all(
        status == 2 and validator == h("VALIDATOR", key)
        for validator, _, key, status in validators), "genesis validators")
    accounts = r.ids(MAX_LIST)
    need(ascending([h("ACCOUNT", key) for key in accounts]), "accounts sorted")

    @reader
    def lot(x: Reader, _: bytes):
        key = x.id()
        x.take(64)
        amount, status = x.u64(), x.u8()
        need(amount > 0 and status in (1, 2, 4), "genesis lot")
        return key, amount

    @reader
    def stake(x: Reader, _: bytes):
        key = x.id()
        x.take(64)
        lots = x.ids(128)
        need(bool(lots) and ascending(lots), "stake lots")
        return key

    @reader
    def issuance(x: Reader, _: bytes):
        first, last, units = x.u64(), x.u64(), x.u64()
        need(0 < first <= last and units > 0, "issuance range")
        return first, last, units

    lots = r.items(MAX_LIST, lambda: r.nested(105, lot))
    need(ascending([key for key, _ in lots]), "lots sorted")
    need(ascending(r.items(MAX_LIST, lambda: r.nested(100 + 32 * 128, stake))),
         "stakes sorted")
    ranges = r.items(MAX_LIST, lambda: r.nested(24, issuance))
    need(all(a[1] < b[0] for a, b in zip(ranges, ranges[1:])),
         "ranges sorted and disjoint")
    supply = (sum(amount for _, amount in lots)
              + sum((last - first + 1) * units for first, last, units in ranges))
    need(supply <= U64_MAX, "the complete issuance schedule fits u64")
    # Every active entry needs this much distinct live stake (ADR 0001).
    need(supply // minimum_stake <= MAX_SET, "membership bound")
    return {"chain": chain, "rules": rules, "set_root": h("VALSET", top(10, frozen))}


def state_value(domain: int, key: bytes, raw: bytes) -> tuple[bytes, ...]:
    r = Reader(raw)
    validator_keys = ()
    sizes = {6: 64, 9: 8, 11: 8}
    need(1 <= domain <= 13 and len(key) == sizes.get(domain, 32),
         "state domain or key length")
    need(domain not in (8, 12, 13) or key == bytes(32), "singleton key")

    def entries(limit: int, read):
        values = r.items(limit, lambda: r.nested(48, reader(read)))
        need(bool(values) and ascending([v[0] for v in values]),
             "entries sorted and unique")
        return values

    if domain == 1:
        nonce, _balance, pubkey = r.u64(), r.u64(), r.id()
        need(nonce == 0 if pubkey == bytes(32) else h("ACCOUNT", pubkey) == key,
             "account key")
    elif domain == 2:
        r.take(64)
        need(r.u64() > 0, "lot amount")
        r.u64()
        need(1 <= r.u8() <= 7 and r.i64() >= 0, "lot status and unlock time")
    elif domain == 3:
        r.take(64)
        locked = r.ids(256)
        unbonding = r.ids(256 - len(locked))
        need(ascending(locked) and ascending(unbonding)
             and not set(locked) & set(unbonding), "stake lots")
        r.u64()
        need(bool(r.u64()) == bool(r.u64()), "unlock amount and epoch")
    elif domain == 4:
        r.id()
        current = r.id()
        need(bytes(32) not in (key, current) and 1 <= r.u8() <= 5, "validator")
        r.take(16)
        need(r.i64() >= 0, "jail time")
        _position, pending, rotation = r.id(), r.id(), r.u64()
        need(current != pending and (pending == bytes(32)) == (rotation == 0),
             "pending key and rotation epoch")
        validator_keys = (current, pending) if rotation else (current,)
    elif domain == 5:
        kind, body_bytes = r.u8(), r.blob(1024)
        governance_action(kind, body_bytes)
        r.id()
        need(r.u64() <= r.u64() <= r.u64() and 1 <= r.u8() <= 5, "proposal")
    elif domain == 6:
        need(1 <= r.u8() <= 3 and r.u64() > 0, "governance vote")
    elif domain == 7:
        r.id()
        need(r.u64() > 0, "treasury amount")
        r.u64()
    elif domain == 8:
        created, minted, burned, slashed = (r.u64() for _ in range(4))
        need(created > 0 and burned + slashed <= created + minted, "supply")
    elif domain == 9:
        top_level(r.take(len(raw)), 11)
    elif domain == 10:
        need(r.u64() > 0, "inclusion height")
        r.id()
        r.u64()  # Exhausted collateral can leave a zero slash.
    elif domain == 11:
        need(key != bytes(8), "upgrade activation height")
        upgrade_value(r.take(len(raw)))
    elif domain == 12:
        r.take(40)
        need(r.u64() > 0, "total weight")
        entries(MAX_SET, lambda e, _: (e.id(), e.take(16)))
    else:
        r.take(48)
        observed, total = r.u64(), r.u64()
        values = entries(MAX_SET, lambda e, _: (e.id(), e.u64(), e.u64()))
        need(sum(v[1] for v in values) == total <= U64_MAX
             and all(v[1] > 0 and v[2] <= observed for v in values),
             "liveness window")
    r.end()
    return validator_keys


@reader
def state_leaf(r: Reader, raw: bytes) -> tuple:
    domain, key, value = r.u8(), r.blob(64), r.blob(MAX_STATE_VALUE)
    return domain, key, value, state_value(domain, key, value)


def sorted_leaves(leaves: list[bytes]) -> tuple[dict, list[bytes]]:
    """Values by (domain, key), and every consensus key they reserve."""
    parsed = [state_leaf(leaf) for leaf in leaves]
    need(ascending([fields[:2] for fields in parsed]), "leaves sorted")
    keys = [key for _, _, _, validator_keys in parsed for key in validator_keys]
    need(len(keys) == len(set(keys)), "duplicate validator key in state")
    return {(domain, key): value for domain, key, value, _ in parsed}, keys


def validate_leaves(leaves: list[bytes], root: bytes) -> dict:
    values, _ = sorted_leaves(leaves)
    need(root == merkle_root("state", leaves), "state root")
    return values


@reader
def state_snapshot(r: Reader, raw: bytes) -> dict:
    """One page: consecutive leaves proven against a finalized header."""
    head = r.nested(inner(3), header)
    count, first = r.u32(), r.u32()
    start = r.at + 4
    leaves = r.items(MAX_LIST, lambda: r.blob(MAX_STATE_LEAF))
    size = r.at - start
    proof = r.ids(MAX_RANGE_PROOF)
    need(head["height"] > 0 and bool(leaves), "page height and leaves")
    need(len(leaves) == 1 or size <= PAGE_BYTES, "page over its cap")
    values, keys = sorted_leaves(leaves)
    need(head["state_root"] == range_root("state", count, first, leaves, proof),
         "state range proof")
    return {"header": head, "count": count, "first": first, "size": size,
            "leaves": list(values), "keys": keys,
            "first_size": len(leaves[0]) + 4}


@reader
def peer_record(r: Reader, raw: bytes) -> dict:
    r.chain()
    r.id()
    peer, endpoint, key = r.id(), r.text(256), r.id()
    need(r.i64() > 0 and len(endpoint) > 0 and peer == h("PEER", key),
         "peer record")
    return {"key": key, "preimage": b"NODO/V1/PEER\0" + raw[:-64],
            "signature": r.sig()}


def network_payload(kind: int, raw: bytes) -> None:
    r = Reader(raw)
    if kind in (1, 2, 3, 20, 21):
        r.take({1: 100, 2: 128, 3: 128, 20: 8, 21: 8}[kind])
    elif kind == 4:
        r.take(104)
        active = r.u16(), r.id()
        activation, following = r.u64(), (r.u16(), r.id())
        versions = r.items(32, r.u16)
        need(active[0] > 0 and following[0] > 0, "status versions")
        need(activation > 0 or following == active, "no pending upgrade")
        need(bool(versions) and versions[0] > 0 and ascending(versions),
             "supported versions")
    elif kind in (5, 15):
        need(bool(r.ids(128 if kind == 5 else 64)), "empty inventory")
    elif kind == 6:
        r.u64()
        need(bool(r.ids(128)), "empty request")
    elif kind in (7, 13, 16):
        r.u64()
        limit, schema, cap = {7: (128, transaction, inner(2)),
                              13: (4, finalized_artifact, inner(12)),
                              16: (64, evidence, inner(9))}[kind]
        values = r.items(limit, lambda: r.nested(cap, schema))
        need(bool(values), "empty response")
        need(kind != 13 or all(b["height"] == a["height"] + 1
                               for a, b in zip(values, values[1:])),
             "contiguous heights")
    elif kind in (8, 9, 10, 11):
        top_level(r.take(len(raw)), {8: 7, 9: 6, 10: 8, 11: 12}[kind])
    elif kind == 12:
        r.u64()
        need(r.u64() > 0 and 1 <= r.u8() <= 4, "block range")
    elif kind == 14:
        head, members = r.nested(inner(3), header), r.blob(inner(10))
        qc = r.nested(inner(8), quorum_certificate)
        weights = {entry[0]: entry[1] for entry in validator_set(members)}
        need(head["height"] > 0
             and head["set_root"] == h("VALSET", top(10, members)),
             "checkpoint validator set")
        value_certificate(head, qc, 2)
        need(all(vote[0] in weights for vote in qc["votes"])
             and qc["total"] == sum(weights.values())
             and qc["signed"] == sum(weights[v[0]] for v in qc["votes"]),
             "checkpoint weight")
    elif kind == 17:
        r.u64()
        need(r.nested(inner(3), header)["height"] > 0, "manifest height")
        leaves, pages = r.u32(), r.u32()
        need(1 <= pages <= leaves, "manifest pages")
    elif kind == 18:
        r.take(12)
        r.nested(inner(13), state_snapshot)
    elif kind == 19:
        need(bool(r.items(32, lambda: r.nested(8192, peer_record))), "no peers")
    else:
        raise Reject("unknown message type")
    r.end()


@reader
def network_envelope(r: Reader, raw: bytes) -> dict:
    r.chain()
    r.id()
    kind, sender = r.u16(), r.id()
    r.u64()
    created, ttl = r.i64(), r.u32()
    payload, digest = r.blob(CAPS[14]), r.id()
    r.sig()
    need(created > 0 and 1 <= ttl <= 300, "envelope time")
    need(digest == h("NET-PAYLOAD", payload), "payload hash")
    need(kind not in (1, 2) or len(raw) + 8 <= 4096, "handshake cap")
    network_payload(kind, payload)
    return {"type": kind, "sender": sender}


SCHEMAS = {1: genesis, 2: transaction, 3: header, 4: body, 5: receipt, 6: vote,
           7: proposal, 8: quorum_certificate, 9: evidence, 10: validator_set,
           11: parameter_set, 12: finalized_artifact, 13: state_snapshot,
           14: network_envelope, 15: signed_proposal_header}


def top_level(raw: bytes, only: int | None = None):
    need(raw[:6] == b"NODO\0\1" and len(raw) >= 8, "magic and version")
    kind = int.from_bytes(raw[6:8], "big")
    need(kind in SCHEMAS and only in (None, kind), "object kind")
    need(len(raw) <= CAPS[kind], "object over its cap")
    return SCHEMAS[kind](raw[8:])


DECODERS = {"top_level": top_level, "state_leaf": state_leaf,
            "system_record": system_record, "peer_record": peer_record}


def accepts(schema: str, raw: bytes) -> bool:
    try:
        DECODERS[schema](raw)
        return True
    except Reject:
        return False


# --- Vector files -------------------------------------------------------------

def check(condition: bool, what: str) -> None:
    if not condition:
        raise SystemExit(f"V1 vector mismatch: {what}")


def verify_proposal_signers(objects: dict, vectors: dict) -> None:
    """Bind the complete proposal, compact proof and conflict to genesis slots."""
    def encoded(name):
        return bytes.fromhex(objects["vectors"][name]["bytes_hex"])

    members = encoded("validator_set")
    order = sorted(top_level(members, 10), key=lambda m: (-m[1], m[0]))
    root = h("VALSET", members)
    genesis_hash = h("GENESIS", encoded("genesis"))
    check(root == top_level(encoded("genesis"), 1)["set_root"], "genesis validator set")
    key = bytes.fromhex(objects["proposal_signer_public_key_hex"])

    def verify_header(signed: bytes):
        fields = top_level(signed, 15)
        head = fields["header"]
        signer = order[fields["round"] % len(order)]
        check(head["height"] == 1 and head["set_root"] == root
              and head["genesis"] == head["parent"] == genesis_hash
              and head["proposer"] == order[head["round"] % len(order)][0]
              and fields["proposer"] == signer[0] and key == signer[2]
              and verify_domain("SIGN/PROPOSAL", signed[:-64], key, signed[-64:]),
              "genesis proposer, creator and signature")

    proposal = top_level(encoded("proposal"), 7)
    compact = encoded("signed_proposal_header")
    check(proposal["header"] == top_level(encoded("header"), 3)
          and compact == proposal["preimage"] + proposal["signature"]
          and proposal["signature"].hex() == objects["signatures_hex"]["proposal"],
          "one signed header in kinds 3, 7 and 15")
    verify_header(compact)
    for v in vectors["double_proposal_evidence"]:
        proof = top_level(bytes.fromhex(v["bytes_hex"]), 9)
        check(proof["id"].hex() == v["id_hex"] and compact in proof["objects"],
              "double-proposal evidence ID and signed header")
        for signed in proof["objects"]:
            verify_header(signed)
    signatures = [v for v in vectors["signatures"] if v["name"] == "proposal"]
    check(len(signatures) == 1 and signatures[0]["public_key_hex"] == key.hex()
          and signatures[0]["preimage_hex"] + signatures[0]["signature_hex"]
          == compact.hex(), "proposal signing fixture")


def verify_files(objects: dict, vectors: dict) -> list[tuple[str, bytes]]:
    """Checks both files; returns every valid (schema, bytes) pair."""
    x = bytes.fromhex
    valid = [("top_level", x(v["bytes_hex"]))
             for v in objects["vectors"].values()]
    valid += [("top_level", x(objects["handshake_transcript"][name]))
              for name in ("initiator_hello_hex", "responder_challenge_hex")]
    valid.append(("peer_record", x(objects["signed_peer_record"]["record_hex"])))
    valid += [("top_level", x(v["transaction_hex"]))
              for v in vectors["transactions"]]
    valid += [("state_leaf", x(v["leaf_hex"])) for v in vectors["state_leaves"]]
    valid += [("system_record", x(v["record_hex"]))
              for v in vectors["system_records"]]
    valid += [("top_level", x(v["envelope_hex"]))
              for v in vectors["network_messages"]]
    valid += [("top_level", x(v["bytes_hex"]))
              for v in vectors["double_proposal_evidence"]]
    for schema, raw in valid:
        try:
            DECODERS[schema](raw)
        except Reject as error:
            check(False, f"valid {schema} rejected ({error}): {raw.hex()[:80]}")
    for v in vectors["invalid"]:
        check(not accepts(v["schema"], x(v["bytes_hex"])),
              f"invalid vector accepted: {v['name']}")

    for name, v in objects["vectors"].items():
        raw = x(v["bytes_hex"])
        check(len(raw) == v["size"]
              and hashlib.sha256(raw).hexdigest() == v["sha256_hex"], name)
    for v in vectors["hashes"]:
        check(h(v["domain"], x(v["input_hex"])).hex() == v["digest_hex"],
              f"hash {v['domain']}")
    for v in vectors["merkle_roots"]:
        check(merkle_root(v["kind"], [x(e) for e in v["elements_hex"]]).hex()
              == v["root_hex"], f"Merkle root {v['kind']}")
    for v in vectors["identities"]:
        key = x(v["public_key_hex"])
        check(all(h(domain, key).hex() == v[field] for domain, field in (
            ("ACCOUNT", "account_id_hex"), ("VALIDATOR", "validator_id_hex"),
            ("PEER", "peer_id_hex"))), "identity")
    for v in vectors["object_ids"]:
        raw = x(objects["vectors"][v["object"]]["bytes_hex"])
        check(h(v["domain"], raw).hex() == v["id_hex"], f"ID of {v['object']}")
    for v in vectors["transactions"]:
        raw = x(v["transaction_hex"])
        tx = top_level(raw, 2)
        check(h("TXID", raw).hex() == v["txid_hex"]
              and verify_domain("SIGN/TX", raw[:-64], tx["key"],
                                tx["signature"]), f"transaction {v['name']}")
    for v in vectors["state_leaves"]:
        r = Reader(x(v["leaf_hex"]))
        r.u8(), r.blob(64)
        check(h("STATE-VALUE", r.blob(MAX_STATE_VALUE)).hex() == v["value_hash_hex"],
              f"state value {v['name']}")
    for v in vectors["system_records"]:
        check(h("RECORD", x(v["record_hex"])).hex() == v["record_id_hex"],
              f"system record {v['name']}")
    verify_proposal_signers(objects, vectors)
    signer = x(objects["signer_public_key_hex"])
    for v in vectors["network_messages"]:
        raw, payload = x(v["envelope_hex"]), x(v["payload_hex"])
        check(h("NET-PAYLOAD", payload).hex() == v["payload_hash_hex"]
              and payload in raw and top_level(raw, 14)["type"] == v["type"]
              and verify_domain("SIGN/ENVELOPE", raw[:-64], signer, raw[-64:]),
              f"network message {v['name']}")
    for v in vectors["signatures"]:
        preimage = x(v["preimage_hex"])
        check(h(v["domain"], preimage).hex() == v["digest_hex"]
              and verify_domain(v["domain"], preimage, x(v["public_key_hex"]),
                                x(v["signature_hex"])), f"signature {v['name']}")
    for v in vectors["invalid_signatures"]:
        check(not verify_domain(v["domain"], x(v["preimage_hex"]),
                                x(v["public_key_hex"]), x(v["signature_hex"])),
              f"invalid signature accepted: {v['name']}")
    record = peer_record(x(objects["signed_peer_record"]["record_hex"]))
    check(verify_domain("SIGN/PEER", record["preimage"], record["key"],
                        record["signature"]), "peer record signature")
    return valid


def transition_objects(vectors: dict) -> list[tuple[str, bytes]]:
    """Check canonical inputs, outputs and commitments independently of replay."""
    objects = set()
    x = bytes.fromhex

    def complete(kind: int, raw: bytes):
        objects.add(("top_level", raw))
        return top_level(raw, kind)

    def state(encoded: list[str], root: str) -> dict:
        leaves = list(map(x, encoded))
        objects.update(("state_leaf", leaf) for leaf in leaves)
        fields = validate_leaves(leaves, x(root))
        for (domain, _), value in fields.items():
            if domain == 9:
                complete(11, value)

        # Frozen weights are in the liveness window. The registry supplies
        # owners and current keys, which can differ from registration keys.
        window = Reader(fields[13, bytes(32)])
        committed = window.id()
        window.take(32)
        entries = window.items(MAX_SET, lambda: window.blob(48))
        window.end()
        payload = bytearray(len(entries).to_bytes(4, "big"))
        for entry in entries:
            validator, weight = entry[:32], entry[32:40]
            owner_and_key = fields[4, validator][:64]
            member = validator + owner_and_key + weight + b"\x02"
            payload.extend(len(member).to_bytes(4, "big") + member)
        active = top(10, bytes(payload))
        complete(10, active)
        need(committed == h("VALSET", active) == fields[12, bytes(32)][:32],
             "validator set commitment")
        return fields

    def signed_evidence(raw: bytes, claimed: dict, context: dict, length: int):
        proof = complete(9, raw)
        need(proof["id"].hex() == claimed["id"] and len(raw) == claimed["size"]
             and proof["kind"] == claimed["kind"], "evidence ID, size or kind")
        # The evidence decoder already checks that both positions match.
        position = proof["first"]
        is_vote = proof["kind"] == 1
        validator = position["validator" if is_vote else "proposer"].hex()
        need(validator == claimed["validator"] and position["height"] == claimed["height"]
             and position["chain"] == context["chain"]
             and position["genesis"].hex() == context["genesis"], "evidence position")
        epoch = (position["height"] - 1) // length
        key = x(context["history"][str(epoch)][validator][1])
        domain = "SIGN/VOTE" if is_vote else "SIGN/PROPOSAL"
        for signed in proof["objects"]:
            complete(6 if is_vote else 15, signed)
            need(verify_domain(domain, signed[:-64], key, signed[-64:]),
                 "historical evidence signature")

    for case in vectors["cases"]:
        result = case["result"]
        if result["error"]:
            continue  # Rejected inputs may be malformed or fail only in execution.
        context = vectors["contexts"][case["context"]]
        block = case["block"]
        try:
            genesis_bytes = x(context["genesis_bytes"])
            network = complete(1, genesis_bytes)
            need(h("GENESIS", genesis_bytes).hex() == context["genesis"]
                 and network["chain"] == context["chain"]
                 and network["rules"].hex() == context["rules"], "genesis binding")
            before = state(context["pre_leaves"], context["pre_root"])
            length = int.from_bytes(before[9, bytes(8)][8:16], "big")
            need(context["pre_root"] == result["pre_root"], "pre-state root")
            contents = complete(4, x(result["body"]))
            txs = list(map(x, block["transactions"]))
            proofs = [x(ev["bytes"]) for ev in block["evidence"]]
            records = list(map(x, result["records"]))
            need(contents["transactions"] == txs and contents["evidence"] == proofs
                 and contents["records"] == records, "body contents")
            need(contents["tx_root"].hex() == result["tx_root"]
                 and contents["evidence_root"].hex() == result["evidence_root"]
                 and contents["root"].hex() == result["body_root"], "body commitments")
            fees = []
            for raw in txs:
                tx = complete(2, raw)
                need(tx["chain"] == context["chain"]
                     and tx["genesis"].hex() == context["genesis"]
                     and verify_domain("SIGN/TX", raw[:-64], tx["key"], tx["signature"]),
                     "signed transaction")
                fees.append(tx["fee"])
            for raw, ev in zip(proofs, block["evidence"]):
                signed_evidence(raw, ev, context, length)
            objects.update(("system_record", record) for record in records)
            receipts = list(map(x, result["receipts"]))
            need(contents["size"] + sum(len(item) - 4 for item in receipts)
                 <= BODY_AND_RECEIPTS, "transition artifact reserve")
            decoded = [complete(5, raw) for raw in receipts]
            ids = [h("TXID", tx) for tx in txs] + [h("RECORD", r) for r in records]
            need([r["id"] for r in decoded] == ids, "receipt order")
            need([r["fee"] for r in decoded[:len(txs)]] == fees, "receipt fees")
            need(sum(r["units"] for r in decoded) + sum(2560 + len(p) for p in proofs)
                 == result["units"], "block units")
            for record, rcpt in zip(records, decoded[len(txs):]):
                need(rcpt["effects"] == [record[1:33]] and rcpt["fee"] == 0,
                     "system receipt")
            need(merkle_root("receipt", receipts).hex() == result["receipt_root"],
                 "receipt root")
            fields = state(result["leaves"], result["root"])
            need(decoded and decoded[-1]["root"].hex() == result["root"],
                 "final receipt root")
            need(fields[13, bytes(32)][:32].hex() == result["next_set_root"],
                 "next set root")
            epoch = block["height"] // length
            key = max(k for tag, k in fields
                      if tag == 9 and int.from_bytes(k, "big") <= epoch)
            need(h("PARAMS", fields[9, key]).hex() == result["next_parameter_root"],
                 "next parameter root")
            need(0 < block["height"] < U64_MAX, "transition height")
            activation = (block["height"] + 1).to_bytes(8, "big")
            version, rules = 1, network["rules"]
            if (11, activation) in fields:
                upgrade = upgrade_value(fields[11, activation])
                if upgrade["status"] == 1:
                    need(upgrade["previous"] == rules, "previous rule set")
                    version, rules = upgrade["version"], upgrade["rules"]
            need(result["next_version"] == version and result["next_rules"] == rules.hex(),
                 "next protocol commitment")
        except (Reject, KeyError, TypeError, ValueError) as error:
            check(False, f"transition {case['name']}: {error}")
    check(bool(objects), "no accepted transitions")
    return sorted(objects)


def mutate(raw: bytes, rng: random.Random) -> bytes:
    """One deterministic change of the kind parsers get wrong."""
    data, at = bytearray(raw), rng.randrange(len(raw))
    choice = rng.randrange(7)
    if choice == 0:
        data[at] ^= 1 << rng.randrange(8)
    elif choice == 1:
        data[at] = rng.choice((0, 1, 2, 0x7f, 0x80, 0xff))
    elif choice == 2:
        data[at:at + 8] = rng.choice((0, 1, U32_MAX, U64_MAX)).to_bytes(8, "big")
    elif choice == 3:
        del data[at:at + rng.choice((1, 4, 8, 32))]
    elif choice == 4:
        data[at:at] = bytes(rng.choice((1, 4, 8, 32)))
    elif choice == 5:
        data[at:at] = data[at:at + rng.choice((4, 32, 36))]
    else:
        text = rng.choice(("e\u0301", "\u00e9", "x\u0302", "\u1100\u1161",
                           "\u0958", "\u212b", "\U0001f600", "\ud7ff"))
        data[at:at] = text.encode("utf-8")
    return bytes(data)


def endpoint_records(record: bytes, rng: random.Random) -> list[bytes]:
    """Peer records with other endpoints: the only free-form v1 string."""
    r = Reader(record)
    r.chain(), r.take(64)
    start = r.at
    r.text(256)
    samples = ["a\u0300", "\u00c0", "x\u0302", "\u1100\u1161", "\uac00",
               "\uac00\u11a8", "\u0958", "\u0915\u093c", "\u212b", "\u2126",
               "\uf900", "a\u0323\u0302", "a\u0302\u0323", "\u05d0\u05b7\u05bc",
               "\u3099", "\u304b\u3099", "\U0001d15e", "\U0002f800", "\u0344"]
    alphabet = [c for s in samples for c in s] + ["a", "e", "o", "1", ":"]
    samples += ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 6)))
                for _ in range(400)]
    return [record[:start] + len(s.encode()).to_bytes(4, "big") + s.encode()
            + record[r.at:] for s in samples]


def compare_with_probe(probe: str, valid: list, invalid: list,
                       rounds: int, seed: int, transitions: list) -> None:
    rng = random.Random(seed)
    cases = valid + transitions + [(v["schema"], bytes.fromhex(v["bytes_hex"]))
                                   for v in invalid]
    cases += [("peer_record", record) for schema, raw in valid
              if schema == "peer_record"
              for record in endpoint_records(raw, rng)]
    for schema, raw in valid:
        for _ in range(rounds):
            changed = raw
            for _ in range(rng.choice((1, 1, 1, 2, 3))):
                changed = mutate(changed, rng) if changed else changed
            cases.append((schema, changed))
    stdin = "".join(f"{schema} {raw.hex() or '-'}\n" for schema, raw in cases)
    result = subprocess.run([str(Path(probe).resolve())], input=stdin,
                            capture_output=True, text=True, check=False)
    decisions = result.stdout.split()
    check(result.returncode == 0 and len(decisions) == len(cases),
          f"probe failed ({result.returncode}): {result.stderr[-500:]}")
    accepted = 0
    for (schema, raw), decision in zip(cases, decisions):
        expected = accepts(schema, raw)
        accepted += expected
        check(decision == ("accept" if expected else "reject"),
              f"implementations disagree on {schema}: C++ {decision}s, "
              f"Python {'accepts' if expected else 'rejects'}: {raw.hex()}")
    print(f"C++ and Python agree on {len(cases)} inputs "
          f"({accepted} accepted, seed {seed}).")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--probe", metavar="PATH",
                        help="nodo_v1_probe executable to compare with")
    parser.add_argument("--rounds", type=int, default=200,
                        help="mutations of each vector (default: 200)")
    parser.add_argument("--seed", type=int, default=211)
    args = parser.parse_args()
    objects, vectors, transitions = (
        json.loads((SPEC / name).read_text(encoding="utf-8"))
        for name in ("v1-object-vectors.json", "v1-conformance-vectors.json",
                     "v1-transition-vectors.json"))
    valid = verify_files(objects, vectors)
    canonical = transition_objects(transitions)
    print(f"Verified {len(valid)} valid objects, {len(vectors['invalid'])} "
          f"rejections, {len(vectors['signatures'])} signing vectors and "
          f"{len(canonical)} distinct transition objects.")
    if args.probe:
        compare_with_probe(args.probe, valid, vectors["invalid"], args.rounds,
                           args.seed, canonical)


if __name__ == "__main__":
    main()
