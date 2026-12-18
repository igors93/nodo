"""Regenerate the vectors of the nodo/0.x runtime profile (ADR 0016).

The runtime encodes its own objects with the v1 binary rules under version 0 of
the object prefix. These vectors are computed here from the written rules, with
the Python standard library only, so the C++ encoders are checked against an
independent implementation and cannot change a byte unnoticed.

They are not v1 vectors: no v1 decoder may accept any of them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "spec" / "runtime-profile-vectors.json"
TIME = 1900000000
ED25519, BLS12_381 = 1, 3
# Published test keys: the first two identities of the v1 conformance vectors.
KEYS = json.loads((ROOT / "docs" / "spec" / "v1-conformance-vectors.json")
                  .read_text(encoding="utf-8"))["identities"]


def u8(value: int) -> bytes:
    return value.to_bytes(1, "big")


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def i64(value: int) -> bytes:
    return value.to_bytes(8, "big", signed=True)


def blob(value: bytes) -> bytes:
    return u32(len(value)) + value


def text(value: str) -> bytes:
    return blob(value.encode("ascii"))


def h(domain: str, value: bytes) -> bytes:
    return hashlib.sha256(b"NODO/V1/" + domain.encode("ascii") + b"\0" + value).digest()


def label(value: str) -> bytes:
    """A 32-byte test value for a name."""
    return hashlib.sha256(value.encode("ascii")).digest()


def obj(kind: int, body: bytes) -> bytes:
    return b"NODO" + u16(0) + u16(kind) + body


def optional(value: bytes | None) -> bytes:
    return u8(0) if value is None else u8(1) + value


def merkle(kind: str, elements: list[bytes]) -> bytes:
    if not elements:
        return h("MERKLE-EMPTY/" + kind, b"")

    def tree(hashes: list[bytes]) -> bytes:
        if len(hashes) == 1:
            return hashes[0]
        split = 1
        while split * 2 < len(hashes):
            split *= 2
        return h("MERKLE-NODE/" + kind, tree(hashes[:split]) + tree(hashes[split:]))

    leaves = [h("MERKLE-LEAF/" + kind, u32(index) + element)
              for index, element in enumerate(elements)]
    return h("MERKLE-ROOT/" + kind, u32(len(elements)) + tree(leaves))


def address(algorithm: int, key: bytes) -> tuple[bytes, str]:
    payload = h("ACCOUNT", u8(algorithm) + blob(key))[:20]
    checksum = h("ADDRESS-CHECKSUM", b"nodo1" + payload)[:4]
    return payload, "nodo1" + payload.hex() + checksum.hex()


def make_vectors() -> dict[str, object]:
    keys = [bytes.fromhex(identity["public_key_hex"]) for identity in KEYS[:2]]
    accounts = [address(ED25519, key) for key in keys]
    sender, recipient = (u8(1) + payload for payload, _ in accounts)

    def transaction(kind: int, target: bytes, amount: int, lots: list[bytes],
                    data: bytes) -> bytes:
        return obj(2, text("nodo-localnet-1") + u8(kind) + sender + target
                   + u64(7) + i64(TIME) + i64(amount) + i64(25) + u32(len(lots))
                   + b"".join(lots) + blob(data))

    transfer = transaction(1, recipient, 1000, [label("lot-a"), label("lot-b")], b"")
    # A governance vote names its proposal in the target: 2 || the 32-byte ID.
    vote_data = obj(298, label("proposal") + sender + u8(0))
    governance = transaction(12, u8(2) + label("proposal"), 0, [], vote_data)

    work = obj(260, u8(0) + text("validator-a") + u64(3) + u8(4) + u8(1)
               + label("target") + label("evidence") + u32(2) + i64(TIME))
    mint = obj(257, label("mint") + label("authorization") + recipient + i64(5000)
               + u8(0) + u64(1) + u64(9) + label("source-block") + i64(TIME))

    def record(tag: int, source: bytes, payload: bytes) -> bytes:
        return obj(256, u8(tag) + source + i64(TIME) + blob(payload))

    work_record = record(3, h("VALIDATION-WORK", work), work)
    mint_record = record(1, label("mint"), mint)
    records = [work_record, mint_record]
    header = obj(3, u64(1) + label("parent") + i64(TIME) + u32(len(records))
                 + merkle("record", records) + optional(label("state"))
                 + optional(label("receipts")))
    block = obj(4, blob(header) + b"".join(blob(item) for item in records))

    def proposal_preimage(block_header: bytes, valid_round: int | None) -> bytes:
        return obj(318, blob(block_header) + bytes(158 - len(block_header))
                   + label("genesis") + accounts[0][0] + u64(2) + i64(TIME) + u8(valid_round is not None)
                   + u64(valid_round or 0) + (label("prevote-qc") if valid_round else bytes(32)))

    # Synthetic BLS key and signature bytes exercise framing independently.
    bundle = obj(267, u32(1) + u8(3) + u8(3) + blob(bytes([0x8a]) * 48)
                 + blob(bytes([0x9b]) * 96))
    alternate_header = header[:48] + i64(TIME + 1) + header[56:]
    first_preimage = proposal_preimage(header, 1)
    signed_header = first_preimage + bundle
    other_signed_header = proposal_preimage(alternate_header, None) + bundle
    proof = obj(269, b"".join(sorted((signed_header, other_signed_header),
                                   key=lambda raw: h("BLOCK", raw[12:170]))))

    def vote(block_id: bytes | None, decision: int) -> bytes:
        return obj(6, u64(12) + optional(block_id) + optional(label("parent"))
                   + u64(2) + u8(decision) + text("vote-reason") + i64(TIME))

    envelope_header = (text("localnet") + text("nodo-localnet-1")
                       + text("nodo/0.13") + u8(1) + text("node-a") + i64(TIME)
                       + u32(60))
    payload = b"\0payload\xff"
    envelope = obj(14, envelope_header + blob(payload))
    envelope_body = obj(14, envelope_header + h("NET-PAYLOAD", payload))

    def example(name: str, kind: int, encoded: bytes, domain: str,
                digest: bytes | None = None) -> dict[str, object]:
        return {"name": name, "kind": kind, "bytes_hex": encoded.hex(),
                "domain": domain, "id_hex": (digest or h(domain, encoded)).hex()}

    invalid = [
        ("trailing_byte", "input must be fully consumed", work_record + b"\0"),
        ("truncated", "every field must be present", work_record[:-1]),
        ("v1_version", "version 1 is the v1 protocol, not the runtime",
         work_record[:5] + b"\1" + work_record[6:]),
        ("unknown_kind", "the kind must be the expected one",
         work_record[:6] + u16(999) + work_record[8:]),
        ("unknown_record_type", "the record type must be known",
         record(99, label("source"), b"x")),
        ("hex_source_id", "an ID is 32 raw bytes, never hex",
         obj(256, u8(3) + label("source").hex().encode() + i64(TIME) + blob(b"x"))),
        ("legacy_text", "text objects of nodo/0.11 are another format",
         b"LedgerRecord{id=" + b"0" * 64 + b";type=VALIDATION_WORK;sourceId=a;"
         b"payloadHash=" + b"0" * 64 + b";timestamp=1;payload=x}"),
    ]
    return {
        "format": "nodo-runtime-profile-vectors-1",
        "note": "Encodings of the nodo/0.13 development runtime (ADR 0016). "
                "They are not v1 objects.",
        "merkle_roots": [
            {"kind": kind, "elements_hex": [item.hex() for item in elements],
             "root_hex": merkle(kind, elements).hex()}
            for kind in ("record", "receipt", "state-domain")
            for elements in ([], [b"a"], [b"a", b"b", b"c"],
                             [bytes([n]) for n in range(7)])
        ],
        "accounts": [
            {"public_key_hex": key.hex(), "payload_hex": account[0].hex(),
             "address": account[1]}
            for key, account in zip(keys, accounts)
        ],
        "objects": [
            example("transfer", 2, transfer, "TXID"),
            example("governance_vote", 2, governance, "TXID"),
            example("validation_work", 260, work, "VALIDATION-WORK"),
            example("work_record", 256, work_record, "RECORD"),
            example("mint_record", 256, mint_record, "RECORD"),
            example("block_header", 3, header, "BLOCK"),
            example("signed_proposal_header", 318, signed_header, "PROPOSAL-HEADER"),
            example("double_proposal_evidence", 269, proof + i64(TIME + 2), "EVIDENCE",
                    h("EVIDENCE", proof)),
            # A block is identified by its header.
            example("block", 4, block, "BLOCK", h("BLOCK", header)),
            example("network_envelope", 14, envelope, "NET-MESSAGE",
                    h("NET-MESSAGE", envelope_body)),
        ],
        "signing_digests": [
            {"name": name, "domain": domain, "preimage_hex": preimage.hex(),
             "digest_hex": h(domain, preimage).hex()}
            for name, domain, preimage in (
                ("transfer", "SIGN/TX", transfer),
                ("precommit", "SIGN/VOTE", vote(label("block"), 3)),
                ("nil_prevote", "SIGN/VOTE", vote(None, 2)),
                ("proposal", "SIGN/PROPOSAL", first_preimage),
            )
        ],
        "invalid_records": [
            {"name": name, "rule": rule, "bytes_hex": encoded.hex()}
            for name, rule, encoded in invalid
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail if the committed file differs")
    arguments = parser.parse_args()
    rendered = json.dumps(make_vectors(), indent=2) + "\n"
    if not arguments.check:
        OUTPUT.write_bytes(rendered.encode("utf-8"))
        return 0
    if OUTPUT.read_text(encoding="utf-8") != rendered:
        print("runtime-profile-vectors.json is not what this script generates")
        return 1
    print("runtime profile vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
