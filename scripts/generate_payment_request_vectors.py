#!/usr/bin/env python3
"""Generate the roadmap 2.16 payment request vectors; requires `cryptography`.

This writer encodes and signs synthetic requests and acknowledgements,
builds standalone evidence from the published V1 node vectors and states
each expected decision by hand. It contains no verifier. The standard-library
checker scripts/verify_payment_request_vectors.py and the C++ tests decide the
same inputs independently.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import generate_v1_node_vectors as v1node
import v1_transition as v1state

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/spec/payment-request-vectors.json"
V1_NODE = ROOT / "docs/spec/v1-node-vectors.json"
VERSION = 0x5201
MAX_AMOUNT = 2 ** 63 - 1
TEXT_PREFIX = b"NODO-PAY:"


def H(domain, data=b""):
    return hashlib.sha256(b"NODO/V1/" + domain.encode() + b"\0" + data).digest()


def u8(v): return v.to_bytes(1, "big")
def u16(v): return v.to_bytes(2, "big")
def u32(v): return v.to_bytes(4, "big")
def u64(v): return v.to_bytes(8, "big")
def text(s): return u32(len(s)) + s.encode()
def blob(b): return u32(len(b)) + b
def hashes(values): return u32(len(values)) + b"".join(values)


def label(name):
    return H("PAY/TEST-LABEL", name.encode())


class Key:
    def __init__(self, name):
        self.private = Ed25519PrivateKey.from_private_bytes(H("PAY/TEST-KEY", name.encode()))
        self.public = self.private.public_key().public_bytes(serialization.Encoding.Raw,
                                                             serialization.PublicFormat.Raw)

    def sign(self, domain, preimage):
        return self.private.sign(H(domain, preimage))


def prefix(kind):
    return b"NODO" + u16(VERSION) + u16(kind)


def document_id(data):
    name = {1: "REQUEST", 2: "ACKNOWLEDGEMENT", 3: "EVIDENCE"}[int.from_bytes(data[6:8], "big")]
    return H("PAY/ID/" + name, data)


def account(key):
    return H("ACCOUNT", key)


def link(document):
    return TEXT_PREFIX + base64.b32encode(document).rstrip(b"=")


# --- documents --------------------------------------------------------------------------

def request(key, *, profile=1, chain="transition-test", genesis, destination, amount,
            request_id, opening, opening_id, last, version=1, purpose=1, asset=1,
            sign_domain="PAY/SIGN/REQUEST", signer=None, flip=False):
    body = (prefix(1) + u16(version) + u8(purpose) + u8(profile) + text(chain) + genesis
            + u8(asset) + destination + u64(amount) + request_id + u64(opening) + opening_id
            + u64(last) + key.public)
    signature = (signer or key).sign(sign_domain, body)
    if flip:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    return body + signature


def acknowledgement(key, *, profile=1, chain="transition-test", genesis, request_doc,
                    transaction_id, output_id, height, amount, status=1, revision=1,
                    previous=None, sign_domain="PAY/SIGN/ACKNOWLEDGEMENT", flip=False,
                    request_ref=None):
    body = (prefix(2) + u16(1) + u8(1) + u8(profile) + text(chain) + genesis + key.public
            + (request_ref or document_id(request_doc)) + transaction_id + output_id
            + u64(height) + u64(amount) + u8(status) + u32(revision)
            + (b"\0" if previous is None else b"\1" + previous))
    signature = key.sign(sign_domain, body)
    if flip:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    return body + signature


def proof(index, count, siblings):
    return u32(index) + u32(count) + hashes(siblings)


def evidence(*, profile=1, chain="transition-test", genesis, anchor_height, anchor_id,
             headers, certificate, validator_set, transaction, transaction_proof, receipt,
             receipt_proof, leaf, leaf_proof):
    return (prefix(3) + u16(1) + u8(profile) + text(chain) + genesis + u64(anchor_height)
            + anchor_id + u32(len(headers)) + b"".join(blob(x) for x in headers)
            + blob(certificate) + blob(validator_set) + blob(transaction) + transaction_proof
            + blob(receipt) + receipt_proof + blob(leaf) + leaf_proof)


# --- V1 Merkle proofs and object fields ------------------------------------------------------

def merkle_root(kind, elements):
    def tree(first, last):
        if last - first == 1:
            return H("MERKLE-LEAF/" + kind, u32(first) + elements[first])
        split = 1
        while split * 2 < last - first:
            split *= 2
        return H("MERKLE-NODE/" + kind, tree(first, first + split) + tree(first + split, last))
    return H("MERKLE-ROOT/" + kind, u32(len(elements)) + tree(0, len(elements)))


def prove(kind, elements, index):
    """Sibling hashes of one leaf, listed from the leaf upwards."""
    def tree(first, last):
        if last - first == 1:
            return H("MERKLE-LEAF/" + kind, u32(first) + elements[first])
        split = 1
        while split * 2 < last - first:
            split *= 2
        return H("MERKLE-NODE/" + kind, tree(first, first + split) + tree(first + split, last))

    siblings, first, last = [], 0, len(elements)
    while last - first > 1:
        split = 1
        while split * 2 < last - first:
            split *= 2
        if index < first + split:
            siblings.append(tree(first + split, last))
            last = first + split
        else:
            siblings.append(tree(first, first + split))
            first = first + split
    return list(reversed(siblings))


class Fields:
    """Minimal field access for the V1 objects that the writer packs."""

    def __init__(self, data):
        self.data, self.at = data, 8

    def take(self, n):
        self.at += n
        return self.data[self.at - n:self.at]

    def chain(self):
        return self.take(int.from_bytes(self.take(4), "big")).decode()

    def uint(self, n):
        return int.from_bytes(self.take(n), "big")


def header_fields(data):
    f = Fields(data)
    chain, genesis, height = f.chain(), f.take(32), f.uint(8)
    f.take(2 + 32 + 2 + 32 + 8)
    parent = f.take(32)
    f.take(8 + 32)
    set_root = f.take(32)
    f.take(32 + 32 + 8 + 32 + 32)
    tx_root, receipt_root = f.take(32), f.take(32)
    return {"chain": chain, "genesis": genesis, "height": height, "parent": parent,
            "set_root": set_root, "tx_root": tx_root, "receipt_root": receipt_root,
            "id": H("BLOCK", data)}


def transaction_fields(data):
    f = Fields(data)
    f.chain()
    f.take(32)
    kind = f.uint(1)
    f.take(32 + 8 + 8)
    amount = f.uint(8)
    f.take(8)
    f.take(32 * f.uint(4))
    payload = f.take(f.uint(4))
    return {"type": kind, "amount": amount, "payload": payload, "id": H("TXID", data)}


def lot_leaf_key(lot_id):
    return u8(2) + u32(32) + lot_id


def v1_fixture():
    """The published V1 blocks with the state after each block's first receipt."""
    captured = {}
    original = v1state.Block.receipt

    def receipt(self, identifier, units, fee, effects):
        original(self, identifier, units, fee, effects)
        if len(self.receipts) == 1:
            captured[self.height] = list(v1state.leaves(self.tree()))

    v1state.Block.receipt = receipt
    try:
        regenerated = v1node.make_vectors()
    finally:
        v1state.Block.receipt = original
    published = json.loads(V1_NODE.read_text(encoding="utf-8"))
    if regenerated["blocks"] != published["blocks"]:
        raise SystemExit("the V1 node vectors no longer reproduce")
    return published, captured


class V1Block:
    def __init__(self, block, post_leaves):
        raw = bytes.fromhex
        self.header = raw(block["header_hex"])
        self.certificate = raw(block["certificate_hex"])
        self.validator_set = raw(block["set_hex"])
        self.transaction = raw(block["transaction_hex"])
        self.receipts = [raw(r) for r in block["receipts"]]
        self.h = header_fields(self.header)
        self.tx = transaction_fields(self.transaction)
        assert merkle_root("tx", [self.transaction]) == self.h["tx_root"]
        assert merkle_root("receipt", self.receipts) == self.h["receipt_root"]
        assert self.receipts[0][8:40] == self.tx["id"]
        self.post_leaves = post_leaves
        assert merkle_root("state", post_leaves) == self.receipts[0][-32:]

    def leaf(self, output):
        key = lot_leaf_key(H("LOT", self.tx["id"] + u32(output)))
        index = next(i for i, leaf in enumerate(self.post_leaves) if leaf.startswith(key))
        return self.post_leaves[index], proof(index, len(self.post_leaves),
                                              prove("state", self.post_leaves, index))

    def account_leaf(self):
        index = 0
        return self.post_leaves[index], proof(index, len(self.post_leaves),
                                              prove("state", self.post_leaves, index))

    def tx_proof(self):
        return proof(0, 1, prove("tx", [self.transaction], 0))

    def receipt_proof(self, index=0):
        return proof(index, len(self.receipts), prove("receipt", self.receipts, index))


def flip_byte(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


# --- assembling the vectors ---------------------------------------------------------------

def make():
    published, captured = v1_fixture()
    genesis_doc = bytes.fromhex(published["genesis"][0]["genesis_hex"])
    G = H("GENESIS", genesis_doc)
    b1, b2, b3 = (V1Block(published["blocks"][i], captured[i + 1]) for i in range(3))
    assert b1.h["parent"] == G and b2.h["parent"] == b1.h["id"] and b3.h["parent"] == b2.h["id"]
    assert b1.tx["type"] == 1 and b2.tx["type"] == 1 and b3.tx["type"] == 10
    owner1, owner2 = b1.tx["payload"], b2.tx["payload"]
    amount = b1.tx["amount"]
    assert amount == b2.tx["amount"] == 500

    issuer, changed, revoked = Key("merchant-request"), Key("merchant-other"), Key("merchant-old")
    assert account(issuer.public) not in (owner1, owner2)
    library = {}

    def keep(name, data):
        assert name not in library
        library[name] = data.hex()
        return data

    rid = {n: H("PAY/TEST-ID", n.encode())[:16] for n in ("r1", "r2", "r3", "r4", "r5", "rs")}
    base = dict(genesis=G, destination=owner1, amount=amount, request_id=rid["r1"], opening=0,
                opening_id=G, last=10)
    r1 = keep("request-v1", request(issuer, **base))
    r1_more = keep("request-v1-501", request(issuer, **dict(base, amount=501)))
    r2_pay = keep("request-height-2", request(issuer, **dict(base, destination=owner2,
                                                             request_id=rid["r2"])))
    r2_late = keep("request-height-2-late", request(issuer, **dict(
        base, destination=owner2, request_id=rid["r3"], last=1)))
    r_dest = keep("request-other-destination", request(issuer, **dict(
        base, destination=owner2, request_id=rid["r4"])))
    r_open1 = keep("request-opening-1", request(issuer, **dict(
        base, destination=owner2, request_id=rid["r5"], opening=1, opening_id=b1.h["id"])))
    successor = dict(profile=2, chain="nodo-successor", genesis=label("successor-genesis"),
                     destination=label("successor-destination"), amount=250_000_000,
                     request_id=rid["rs"], opening=40, opening_id=label("successor-block-40"),
                     last=160)
    r_succ = keep("request-successor", request(issuer, **successor))
    r_max = keep("request-longest", request(issuer, **dict(successor, chain="c" * 64,
                                                           amount=MAX_AMOUNT)))

    # Evidence.
    leaf1, leaf1_proof = b1.leaf(0)
    e1_fields = dict(genesis=G, anchor_height=0, anchor_id=G, headers=[b1.header],
                     certificate=b1.certificate, validator_set=b1.validator_set,
                     transaction=b1.transaction, transaction_proof=b1.tx_proof(),
                     receipt=b1.receipts[0], receipt_proof=b1.receipt_proof(0),
                     leaf=leaf1, leaf_proof=leaf1_proof)
    e1 = keep("evidence-height-1", evidence(**e1_fields))
    leaf2, leaf2_proof = b2.leaf(0)
    e2_fields = dict(genesis=G, anchor_height=0, anchor_id=G, headers=[b1.header, b2.header],
                     certificate=b2.certificate, validator_set=b2.validator_set,
                     transaction=b2.transaction, transaction_proof=b2.tx_proof(),
                     receipt=b2.receipts[0], receipt_proof=b2.receipt_proof(0),
                     leaf=leaf2, leaf_proof=leaf2_proof)
    e2 = keep("evidence-height-2", evidence(**e2_fields))

    a1 = keep("ack-paid", acknowledgement(issuer, genesis=G, request_doc=r1,
                                          transaction_id=b1.tx["id"],
                                          output_id=H("LOT", b1.tx["id"] + u32(0)), height=1,
                                          amount=amount))
    ack_base = dict(genesis=G, request_doc=r1, transaction_id=b1.tx["id"],
                    output_id=H("LOT", b1.tx["id"] + u32(0)), height=1, amount=amount)
    a2 = keep("ack-correction", acknowledgement(issuer, **dict(ack_base, revision=2,
                                                               previous=document_id(a1))))

    # --- codec ------------------------------------------------------------------------
    documents = []

    def doc(name, data, valid, reason=""):
        entry = {"name": name, "hex": data.hex(), "valid": valid}
        if valid:
            entry["id"] = document_id(data).hex()
        else:
            entry["reason"] = reason
        documents.append(entry)

    r_high = request(issuer, **dict(base, opening=2 ** 64 - 100, last=2 ** 64 - 1))
    for name, data in (("request-v1", r1), ("request-successor", r_succ),
                       ("request-high-window", r_high),
                       ("request-longest", r_max), ("ack-paid", a1), ("ack-correction", a2),
                       ("evidence-height-1", e1), ("evidence-height-2", e2)):
        doc(name, data, True)
    for name, data in (("request", r1), ("ack", a1), ("evidence", e1)):
        doc(name + "-truncated", data[:-1], False, "truncated")
        doc(name + "-trailing", data + b"\0", False, "trailing byte")
    bad_requests = [
        ("request-version-2", dict(version=2), "version 2"),
        ("request-purpose-2", dict(purpose=2), "purpose 2"),
        ("request-profile-0", dict(profile=0), "the development profile has no request"),
        ("request-profile-3", dict(profile=3), "unknown profile"),
        ("request-asset-2", dict(asset=2), "not native NODO"),
        ("request-amount-zero", dict(amount=0), "zero amount"),
        ("request-amount-2-63", dict(amount=MAX_AMOUNT + 1), "amount above 2^63-1"),
        ("request-id-zero", dict(request_id=bytes(16)), "zero request ID"),
        ("request-genesis-zero", dict(genesis=bytes(32)), "zero genesis"),
        ("request-destination-zero", dict(destination=bytes(32)), "zero destination"),
        ("request-destination-treasury", dict(destination=H("TREASURY", b"")),
         "treasury destination"),
        ("request-destination-issuer", dict(destination=account(issuer.public)),
         "the request key controls the destination"),
        ("request-opening-zero-id", dict(opening_id=bytes(32)), "zero opening block"),
        ("request-empty-window", dict(last=0), "last equals opening"),
        ("request-window-121", dict(opening=5, last=126), "121 eligible heights"),
        ("request-chain-uppercase", dict(chain="Transition"), "uppercase chain ID"),
        ("request-chain-empty", dict(chain=""), "empty chain ID"),
        ("request-chain-65", dict(chain="c" * 65), "65-byte chain ID"),
    ]
    for name, override, reason in bad_requests:
        doc(name, request(issuer, **dict(base, **override)), False, reason)
    doc("request-window-overflow", request(issuer, **dict(base, opening=2 ** 64 - 1,
                                                         last=2 ** 64 - 1)), False,
        "opening at the u64 maximum")
    zero_key = request(issuer, **base)
    zero_key = zero_key[:-96] + bytes(32) + zero_key[-64:]
    doc("request-issuer-zero", zero_key, False, "zero issuer key")
    bad_acks = [
        ("ack-status-3", dict(status=3), "status 3"),
        ("ack-revision-0", dict(revision=0), "revision 0"),
        ("ack-first-with-previous", dict(previous=label("x")), "revision 1 with a previous"),
        ("ack-correction-without-previous", dict(revision=2), "revision 2 without a previous"),
        ("ack-amount-zero", dict(amount=0), "zero amount"),
        ("ack-height-zero", dict(height=0), "zero inclusion height"),
        ("ack-transaction-zero", dict(transaction_id=bytes(32)), "zero transaction ID"),
    ]
    for name, override, reason in bad_acks:
        doc(name, acknowledgement(issuer, **dict(ack_base, **override)), False, reason)
    flag = acknowledgement(issuer, **dict(ack_base, revision=2, previous=label("x")))
    at = len(flag) - 64 - 33
    doc("ack-optional-flag-2", flag[:at] + b"\2" + flag[at + 1:], False, "optional flag 2")
    bad_evidence = [
        ("evidence-profile-2", dict(profile=2), "no qualified successor proof rules"),
        ("evidence-no-headers", dict(headers=[]), "no header"),
        ("evidence-121-headers", dict(headers=[b1.header] * 121), "121 headers"),
        ("evidence-header-kind", dict(headers=[b1.certificate]), "a certificate as a header"),
        ("evidence-certificate-kind", dict(certificate=b1.header), "a header as a certificate"),
        ("evidence-set-kind", dict(validator_set=b1.header), "a header as a validator set"),
        ("evidence-transaction-kind", dict(transaction=b1.receipts[0]),
         "a receipt as the transaction"),
        ("evidence-receipt-kind", dict(receipt=b1.transaction), "a transaction as the receipt"),
        ("evidence-corrupt-header", dict(headers=[b1.header[:-1]]), "truncated nested header"),
        ("evidence-leaf", dict(leaf=leaf1 + b"\0"), "state leaf with a trailing byte"),
        ("evidence-index", dict(transaction_proof=proof(1, 1, [])), "index equals count"),
        ("evidence-65-siblings", dict(leaf_proof=proof(0, 1, [label("s")] * 65)),
         "65 siblings"),
        ("evidence-anchor-zero", dict(anchor_id=bytes(32)), "zero anchor block"),
    ]
    for name, override, reason in bad_evidence:
        doc(name, evidence(**dict(e1_fields, **override)), False, reason)
    doc("kind-4", r1[:6] + u16(4) + r1[8:], False, "kind 4")
    doc("kind-0", r1[:6] + u16(0) + r1[8:], False, "kind 0")
    doc("v1-prefix", r1[:4] + u16(1) + r1[6:], False, "the V1 prefix")
    doc("funding-prefix", r1[:4] + u16(0x5101) + r1[6:], False, "the funding prefix")
    doc("protection-prefix", r1[:4] + u16(0x5001) + r1[6:], False, "the protection prefix")
    doc("v1-transaction", b1.transaction, False, "a V1 transfer")

    # --- carriers ---------------------------------------------------------------------
    carriers = []

    def carrier(name, kind, data, expect, document=None):
        entry = {"name": name, "carrier": kind, "hex": data.hex(), "expect": expect}
        if document is not None:
            entry["document"] = document.hex()
        carriers.append(entry)

    text1 = link(r1)
    for kind, data in (("LINK", text1), ("QR", text1), ("FILE", r1)):
        carrier(f"request-{kind.lower()}", kind, data, "OK", r1)
    carrier("longest-link", "LINK", link(r_max), "OK", r_max)
    carrier("longest-qr", "QR", link(r_max), "OK", r_max)
    carrier("longest-file", "FILE", r_max, "OK", r_max)
    payload = text1[len(TEXT_PREFIX):]
    # The last character of a partial group carries 1-4 unused bits; set the lowest.
    assert len(payload) % 8 in (2, 4, 5, 7)
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    value = alphabet.index(payload[-1:]) | 1
    noncanonical = TEXT_PREFIX + payload[:-1] + alphabet[value:value + 1]
    bad_text = [
        ("lowercase-prefix", b"nodo-pay:" + payload),
        ("lowercase-payload", TEXT_PREFIX + payload.lower()),
        ("mixed-case", TEXT_PREFIX + payload[:10].lower() + payload[10:]),
        ("missing-prefix", payload),
        ("other-scheme", b"NODO:" + payload),
        ("authority", b"NODO-PAY://" + payload),
        ("query", text1 + b"?amount=1"),
        ("fragment", text1 + b"#x"),
        ("percent-encoding", TEXT_PREFIX + b"%41" + payload),
        ("padding", text1 + b"="),
        ("inner-space", TEXT_PREFIX + payload[:20] + b" " + payload[20:]),
        ("leading-space", b" " + text1),
        ("trailing-newline", text1 + b"\n"),
        ("crlf", text1 + b"\r\n"),
        ("byte-order-mark", b"\xef\xbb\xbf" + text1),
        ("digit-one", TEXT_PREFIX + b"1" + payload[1:]),
        ("length-1-mod-8", TEXT_PREFIX + b"A" * 9),
        ("https", b"https://pay.example/" + text1),
        ("javascript", b"javascript:alert(1)"),
        ("data", b"data:text/html;base64," + base64.b64encode(r1)),
        ("intent", b"intent://pay#Intent;scheme=nodo;end"),
        ("empty", b""),
        ("prefix-only", TEXT_PREFIX),
        ("over-4096", TEXT_PREFIX + b"A" * 4088),
        ("fullwidth", TEXT_PREFIX + "Ａ".encode() + payload[1:]),
    ]
    bad_text.append(("nonzero-tail-bits", noncanonical))
    for name, data in bad_text:
        for kind in ("LINK", "QR"):
            carrier(f"{name}-{kind.lower()}", kind, data, "CARRIER")
    carrier("file-text", "FILE", text1, "MALFORMED")
    carrier("file-over-4096", "FILE", r1 + bytes(4097 - len(r1)), "CARRIER")
    carrier("file-trailing", "FILE", r1 + b"\0", "MALFORMED")
    carrier("file-ack", "FILE", a1, "MALFORMED")
    for name, data in (("ack", a1), ("v1-transaction", b1.transaction),
                       ("protection-prefix", r1[:4] + u16(0x5001) + r1[6:]),
                       ("trailing-byte", r1 + b"\0")):
        carrier(f"link-{name}", "LINK", link(data), "MALFORMED")
    carrier("link-evidence", "LINK", link(e1), "CARRIER")

    # --- opening scenarios ------------------------------------------------------------
    history = {"0": G.hex(), "1": b1.h["id"].hex(), "2": b2.h["id"].hex(),
               "3": b3.h["id"].hex(), "4": label("v1-block-4").hex(),
               "5": label("v1-block-5").hex()}
    v1_context = {"profile": 1, "chain_id": "transition-test", "genesis_hash": G.hex(),
                  "issuers": {issuer.public.hex(): "active", revoked.public.hex(): "revoked"},
                  "tip": 5, "history": history}

    def steps(*rows):
        return [{"carrier": c, "hex": d.hex(), "expect": e, **({"note": n} if n else {})}
                for c, d, e, n in rows]

    q2 = request(issuer, **dict(base, request_id=rid["r2"]))
    openings = [
        {"name": "v1-wallet", "context": v1_context, "steps": steps(
            ("LINK", link(r1), "ACCEPTED", ""),
            ("QR", link(r1), "DUPLICATE", "the same request as a QR code"),
            ("FILE", r1, "DUPLICATE", "the same request as a file"),
            ("LINK", link(r1_more), "CONFLICT", "changed amount under the same ID"),
            ("LINK", link(request(issuer, **dict(base, chain="other-chain",
                                                request_id=rid["r2"]))), "WRONG_NETWORK",
             "another chain"),
            ("LINK", link(request(issuer, **dict(base, genesis=label("fork"),
                                                request_id=rid["r2"]))), "WRONG_NETWORK",
             "another genesis"),
            ("LINK", link(request(issuer, **dict(base, profile=2, request_id=rid["r2"]))),
             "WRONG_NETWORK", "successor namespace on a V1 network"),
            ("LINK", link(request(issuer, **dict(base, request_id=rid["r2"], flip=True))),
             "BAD_SIGNATURE", ""),
            ("LINK", link(request(issuer, **dict(base, request_id=rid["r2"],
                                                sign_domain="PAY/SIGN/ACKNOWLEDGEMENT"))),
             "BAD_SIGNATURE", "signed under the acknowledgement domain"),
            ("LINK", link(request(changed, **dict(base, request_id=rid["r2"]))),
             "CHANGED_KEY", "a key the merchant never confirmed"),
            ("LINK", link(request(revoked, **dict(base, request_id=rid["r2"]))),
             "REVOKED_KEY", ""),
            ("LINK", link(request(issuer, **dict(base, request_id=rid["r2"], opening=6,
                                                opening_id=label("v1-block-6"), last=20))),
             "STALE_VIEW", "opening above the verified tip"),
            ("LINK", link(request(issuer, **dict(base, request_id=rid["r2"], opening=2,
                                                opening_id=label("fork-block-2"), last=20))),
             "ANCHOR_MISMATCH", "another block at height 2"),
            ("LINK", link(request(issuer, **dict(base, request_id=rid["r2"], last=5))),
             "EXPIRED", "the tip equals the last height"),
            ("QR", link(request(issuer, **dict(base, request_id=rid["r3"], opening=3,
                                              opening_id=b3.h["id"], last=50))),
             "ACCEPTED", ""),
            ("LINK", link(q2).lower(), "CARRIER", "lowercase link"),
            ("FILE", link(q2), "MALFORMED", "text in a file carrier"),
            ("LINK", link(a1), "MALFORMED", "an acknowledgement is not a request"),
            ("FILE", q2, "ACCEPTED", ""),
        )},
        {"name": "first-contact", "context": dict(v1_context, issuers={}), "steps": steps(
            ("LINK", link(r1), "UNKNOWN_ISSUER", "no independently confirmed key"),
            ("LINK", link(request(issuer, **dict(base, flip=True))), "BAD_SIGNATURE", ""),
        )},
        {"name": "successor-wallet", "context": {
            "profile": 2, "chain_id": "nodo-successor",
            "genesis_hash": label("successor-genesis").hex(),
            "issuers": {issuer.public.hex(): "active"}, "tip": 100,
            "history": {"40": label("successor-block-40").hex()}}, "steps": steps(
            ("FILE", r_succ, "ACCEPTED", ""),
            ("LINK", link(r1), "WRONG_NETWORK", "a V1 request in a successor wallet"),
            ("QR", link(r_succ), "DUPLICATE", ""),
        )},
    ]

    # --- evidence ---------------------------------------------------------------------
    v1_pins = {"profile": 1, "chain_id": "transition-test", "genesis_hash": G.hex()}
    root1 = H("VALSET", b1.validator_set).hex()
    root2 = H("VALSET", b2.validator_set).hex()
    evidence_cases = []

    def ev(name, data, expect, root=root1, **pins):
        evidence_cases.append({"name": name, "hex": data.hex(), "expect": expect,
                               "context": dict(v1_pins, trusted_set_root=root, **pins)})

    def e1v(**override):
        return evidence(**dict(e1_fields, **override))

    leaf_change, leaf_change_proof = b1.leaf(1)
    leaf_account, leaf_account_proof = b1.account_leaf()
    l3, l3p = b3.post_leaves[0], proof(0, len(b3.post_leaves), prove("state", b3.post_leaves, 0))
    bad_qc = flip_byte(b1.certificate, len(b1.certificate) - 30)
    ev("height-1", e1, "ACCEPTED")
    ev("height-2", e2, "ACCEPTED", root2)
    ev("pinned-other-chain", e1, "WRONG_NETWORK", chain_id="other-chain")
    ev("pinned-other-genesis", e1, "WRONG_NETWORK", genesis_hash=label("fork").hex())
    ev("bundle-other-chain", e1v(chain="other-chain"), "WRONG_NETWORK", chain_id="other-chain")
    ev("untrusted-set", e1, "UNTRUSTED", label("other-set").hex())
    later_set = bytes.fromhex(published["epoch"][1]["set_hex"])
    assert later_set != b1.validator_set
    ev("set-of-another-epoch", e1v(validator_set=later_set), "UNTRUSTED",
       H("VALSET", later_set).hex())
    ev("skipped-header", evidence(**dict(e2_fields, headers=[b2.header])), "BAD_CONTINUITY",
       root2)
    ev("anchor-not-parent", evidence(**dict(e2_fields, anchor_id=label("fork"))),
       "BAD_CONTINUITY", root2)
    ev("reordered-headers", evidence(**dict(e2_fields, headers=[b2.header, b1.header])),
       "BAD_CONTINUITY", root2)
    ev("certificate-of-height-2", e1v(certificate=b2.certificate), "BAD_CERTIFICATE")
    ev("forged-vote", e1v(certificate=bad_qc), "BAD_CERTIFICATE")
    ev("transaction-sibling", e1v(transaction_proof=proof(0, 2, [label("sibling")])),
       "BAD_INCLUSION")
    ev("receipt-sibling", e1v(receipt_proof=proof(0, 3, [label("a"), label("b")])),
       "BAD_INCLUSION")
    ev("system-receipt", e1v(receipt=b1.receipts[1], receipt_proof=b1.receipt_proof(1)),
       "BAD_INCLUSION")
    rotate = dict(genesis=G, anchor_height=0, anchor_id=G,
                  headers=[b1.header, b2.header, b3.header], certificate=b3.certificate,
                  validator_set=b3.validator_set, transaction=b3.transaction,
                  transaction_proof=b3.tx_proof(), receipt=b3.receipts[0],
                  receipt_proof=b3.receipt_proof(0), leaf=l3, leaf_proof=l3p)
    ev("key-rotation", evidence(**rotate), "BAD_TRANSFER", H("VALSET", b3.validator_set).hex())
    ev("change-output", e1v(leaf=leaf_change, leaf_proof=leaf_change_proof), "BAD_EFFECT")
    ev("account-leaf", e1v(leaf=leaf_account, leaf_proof=leaf_account_proof), "BAD_EFFECT")
    ev("leaf-sibling", e1v(leaf_proof=flip_byte(leaf1_proof, len(leaf1_proof) - 1)),
       "BAD_EFFECT")
    ev("malformed", e1v(profile=2), "MALFORMED")

    # --- matching and acknowledgements ------------------------------------------------
    e_bad = e1v(certificate=bad_qc)
    library["evidence-forged-vote"] = e_bad.hex()
    matches = [
        {"name": "paid", "request": "request-v1", "evidence": "evidence-height-1",
         "trusted_set_root": root1, "expect": "PAID"},
        {"name": "paid-height-2", "request": "request-height-2", "evidence": "evidence-height-2",
         "trusted_set_root": root2, "expect": "PAID"},
        {"name": "overpaid-request", "request": "request-v1-501",
         "evidence": "evidence-height-1", "trusted_set_root": root1, "expect": "REVIEW"},
        {"name": "late", "request": "request-height-2-late", "evidence": "evidence-height-2",
         "trusted_set_root": root2, "expect": "REVIEW"},
        {"name": "other-destination", "request": "request-other-destination",
         "evidence": "evidence-height-1", "trusted_set_root": root1, "expect": "REJECTED"},
        {"name": "other-network", "request": "request-successor",
         "evidence": "evidence-height-1", "trusted_set_root": root1, "expect": "REJECTED"},
        {"name": "other-anchor", "request": "request-opening-1",
         "evidence": "evidence-height-2", "trusted_set_root": root2, "expect": "UNRESOLVED"},
        {"name": "invalid-evidence", "request": "request-v1", "evidence": "evidence-forged-vote",
         "trusted_set_root": root1, "expect": "REJECTED"},
    ]
    output1 = H("LOT", b1.tx["id"] + u32(0))
    review_ack = keep("ack-review", acknowledgement(issuer, **dict(ack_base, request_doc=r1_more,
                                                                   status=2)))
    acks = []

    def ack_case(name, data, expect, request_name="request-v1", previous=None,
                 evidence_name="evidence-height-1"):
        acks.append({"name": name, "hex": data.hex(), "request": request_name,
                     "evidence": evidence_name, "trusted_set_root": root1,
                     "previous": previous, "expect": expect})

    ack_case("paid", a1, "ACCEPTED")
    ack_case("correction", a2, "ACCEPTED", previous="ack-paid")
    ack_case("review", review_ack, "ACCEPTED", request_name="request-v1-501")
    ack_case("correction-missing-previous", a2, "BROKEN_CHAIN")
    ack_case("correction-wrong-previous", acknowledgement(issuer, **dict(
        ack_base, revision=2, previous=label("other"))), "BROKEN_CHAIN", previous="ack-paid")
    ack_case("revision-skipped", acknowledgement(issuer, **dict(
        ack_base, revision=3, previous=document_id(a1))), "BROKEN_CHAIN", previous="ack-paid")
    ack_case("status-review-for-paid", acknowledgement(issuer, **dict(ack_base, status=2)),
             "WRONG_STATUS")
    ack_case("status-paid-for-review", acknowledgement(issuer, **dict(
        ack_base, request_doc=r1_more)), "WRONG_STATUS", request_name="request-v1-501")
    ack_case("other-key", acknowledgement(changed, **ack_base), "WRONG_ISSUER")
    ack_case("bad-signature", acknowledgement(issuer, **dict(ack_base, flip=True)),
             "BAD_SIGNATURE")
    ack_case("request-domain", acknowledgement(issuer, **dict(
        ack_base, sign_domain="PAY/SIGN/REQUEST")), "BAD_SIGNATURE")
    ack_case("amount", acknowledgement(issuer, **dict(ack_base, amount=499)), "MISMATCH")
    ack_case("transaction", acknowledgement(issuer, **dict(
        ack_base, transaction_id=b2.tx["id"])), "MISMATCH")
    ack_case("output", acknowledgement(issuer, **dict(
        ack_base, output_id=H("LOT", b1.tx["id"] + u32(1)))), "MISMATCH")
    ack_case("height", acknowledgement(issuer, **dict(ack_base, height=2)), "MISMATCH")
    ack_case("request-reference", acknowledgement(issuer, **dict(
        ack_base, request_ref=label("other-request"))), "MISMATCH")
    ack_case("network", acknowledgement(issuer, **dict(ack_base, chain="other-chain")),
             "MISMATCH")
    ack_case("malformed", acknowledgement(issuer, **dict(ack_base, revision=2)), "MALFORMED")
    assert output1 == ack_base["output_id"]

    # --- decimal entry ----------------------------------------------------------------
    decimals = [["0.00000001", 1], ["1", 100_000_000], ["2.5", 250_000_000],
                ["0.1", 10_000_000], ["12345678.9", 1_234_567_890_000_000],
                ["92233720368.54775807", MAX_AMOUNT], ["5.00000000", 500_000_000],
                ["0", None], ["0.0", None], ["0.00000000", None],
                ["92233720368.54775808", None], ["100000000000", None], ["00.1", None],
                ["01", None], [".5", None], ["5.", None], ["1.000000001", None],
                ["+1", None], ["-1", None], [" 1", None], ["1 ", None], ["1,5", None],
                ["1e8", None], ["\uff11", None], ["1.5.0", None], ["", None],
                ["123456789012345678901", None], ["0x10", None], ["1_000", None],
                ["922337203685.4775807", None]]
    return {"description": "Roadmap 2.16 payment requests, carriers, acknowledgements and "
                           "evidence. Synthetic keys and test networks only. No document "
                           "authorizes a debit.",
            "library": library, "documents": documents, "carriers": carriers,
            "openings": openings, "evidence": evidence_cases, "matches": matches,
            "acknowledgements": acks, "decimals": decimals}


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
