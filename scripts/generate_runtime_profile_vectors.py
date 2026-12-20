"""Regenerate the vectors of the nodo/0.x runtime profile (ADR 0016).

The runtime encodes its own objects with the v1 binary rules under version 0 of
the object prefix. This generator uses the written rules, hashlib and py-ecc.
The C++ implementation uses BLST. Both implementations sign and verify the
published test-only BLS messages, proofs and certificates.

They are not v1 vectors: no v1 decoder may accept any of them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from py_ecc.bls import G2ProofOfPossession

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


class VoteBLS(G2ProofOfPossession):
    DST = b"NODO_BLS12381G2_XMD:SHA-256_SSWU_RO_NODO_VALIDATOR_VOTE_V1"
    POP_TAG = b"NODO_BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_V1"


class ProposalBLS(VoteBLS):
    DST = b"NODO_BLS12381G2_XMD:SHA-256_SSWU_RO_NODO_VALIDATOR_BLOCK_PROPOSAL_V1"


def require(ok: bool, detail: str) -> None:
    if not ok:
        raise ValueError("Invalid runtime BLS vector: " + detail)


def bls_vectors(header: bytes, alternate: bytes, body_records: bytes, slot: int) -> dict[str, list[dict]]:
    # These public seeds reproduce the runtime test key generator. Never use
    # these keys outside the fixtures. Bitmap indices follow address order.
    validators, scalars, entries = [], {}, []
    for i in range(4):
        seed = f"nodo-runtime-vector-{i}"
        ikm = label("NODO_BLS12381_TEST_KEY_SEED_V1|" + seed)
        sk = VoteBLS.KeyGen(ikm, b"NODO_BLS12381_KEYGEN_V1")
        public = VoteBLS.SkToPk(sk)
        proof = VoteBLS.PopProve(sk)
        require(VoteBLS.PopVerify(public, proof), "proof of possession")
        payload, account = address(BLS12_381, public)
        scalars[account] = sk
        validators.append(dict(seed=seed, address=account, payload_hex=payload.hex(),
                               public_key_hex=public.hex(), pop_hex=proof.hex()))
    validators.sort(key=lambda row: row["address"])
    require(len(scalars) == len(validators), "unique public keys")
    require(not VoteBLS.PopVerify(bytes.fromhex(validators[0]["public_key_hex"]),
                                  bytes.fromhex(validators[-1]["pop_hex"])),
            "proof from another key accepted")
    for i, member in enumerate(validators):
        weight = (4 - i) * 1_000_000
        record = obj(272, u8(1) + bytes.fromhex(member["payload_hex"])
                     + u8(BLS12_381) + blob(bytes.fromhex(member["public_key_hex"]))
                     + u64(1) + text("runtime-vector") + i64(TIME - 1)
                     + blob(bytes.fromhex(member["pop_hex"])))
        member.update(weight=weight, registration_hex=record.hex())
        entries.append(blob(u8(2) + i64(TIME - 1) + u64(weight) + u64(0) + u64(0)
                            + text(member["address"]) + blob(record)))
    registry = obj(10, u32(len(entries)) + b"".join(entries))
    root = h("VALSET", registry)
    total = sum(row["weight"] for row in validators)
    required = (2 * total) // 3 + 1

    def bundle(tag: int, public: bytes, signature: bytes) -> bytes:
        return obj(267, u32(1) + u8(tag) + u8(BLS12_381) + blob(public) + blob(signature))

    votes, certificates, proposals = [], [], []
    target = h("BLOCK", header)
    for name, decision, qc_kind, round_number, bitmap, times in (
        ("prevote", 2, 319, 1, 0x0d, [TIME + 1, TIME + 2, TIME + 1]),
        ("precommit", 3, 8, 2, 0x0b, [TIME + 4, TIME + 5, TIME + 6]),
    ):
        # The first aggregate contains two equal messages. The second has
        # three distinct timestamps. Every participating key passed PoP.
        reason = "runtime-block-pipeline-" + name
        signed = 0
        public_keys, digests, signatures = [], [], []
        for i, member in enumerate(validators):
            if not bitmap & (1 << i):
                continue
            signed += member["weight"]
            public = bytes.fromhex(member["public_key_hex"])
            at = times[len(signatures)]
            preimage = obj(6, u64(1) + optional(target) + optional(label("parent"))
                           + u64(round_number) + u8(decision) + text(reason) + i64(at))
            digest = h("SIGN/VOTE", preimage)
            sig = VoteBLS.Sign(scalars[member["address"]], digest)
            require(VoteBLS.Verify(public, digest, sig), "vote signature")
            public_keys.append(public)
            digests.append(digest)
            signatures.append(sig)
            wrapped = bundle(2, public, sig)
            wire = (preimage + u8(1) + bytes.fromhex(member["payload_hex"])
                    + u8(BLS12_381) + blob(public) + blob(wrapped))
            votes.append(dict(name=name, decision=decision, address=member["address"],
                              round=round_number, vote_time=at, reason=reason,
                              preimage_hex=preimage.hex(), digest_hex=digest.hex(),
                              signature_hex=sig.hex(), bundle_hex=wrapped.hex(),
                              bytes_hex=wire.hex(), id_hex=h("VOTE", wire).hex()))
        require(required <= signed <= total, "quorum weight")
        aggregate = VoteBLS.Aggregate(signatures)
        require(VoteBLS.AggregateVerify(public_keys, digests, aggregate), "aggregate " + name)
        require(not VoteBLS.AggregateVerify(public_keys, digests[1:] + digests[:1], aggregate),
                "misassigned vote timestamps accepted")
        qc = obj(qc_kind, u64(1) + target + label("parent") + u64(round_number)
                 + u64(required) + u64(total) + u64(signed) + root
                 + blob(u8(bitmap)) + u32(len(times)) + b"".join(map(i64, times))
                 + text(reason) + blob(aggregate))
        certificates.append(dict(name=name, kind=qc_kind, round=round_number, decision=decision,
                                 bitmap_hex=u8(bitmap).hex(), signed_weight=signed,
                                 aggregate_hex=aggregate.hex(), bytes_hex=qc.hex(),
                                 id_hex=h("QC", qc).hex()))

    # The runtime schedule draws a weighted ticket per (chain, height, round).
    selection = h("PROPOSER-TICKET", text("nodo-localnet-1") + u64(1) + u64(2))
    ticket = int.from_bytes(selection[:8], "big") % total
    require(ticket < validators[0]["weight"], "unexpected scheduled validator")
    creator = validators[0]
    public = bytes.fromhex(creator["public_key_hex"])
    prevote = bytes.fromhex(certificates[0]["bytes_hex"])
    for name, value, proof in (("reproposal", header, prevote), ("alternate", alternate, b"")):
        qc_hash = h("QC", proof) if proof else bytes(32)
        preimage = obj(318, blob(value) + bytes(slot - len(value))
                       + label("genesis") + bytes.fromhex(creator["payload_hex"])
                       + u64(2) + i64(TIME + 3) + u8(bool(proof))
                       + u64(1 if proof else 0) + qc_hash)
        digest = h("SIGN/PROPOSAL", preimage)
        signature = ProposalBLS.Sign(scalars[creator["address"]], digest)
        require(ProposalBLS.Verify(public, digest, signature), "proposal signature")
        signed_header = preimage + bundle(3, public, signature)
        justification = obj(268, optional(blob(proof) if proof else None))
        body = obj(4, blob(value) + body_records)
        proposal = obj(7, signed_header + blob(justification) + blob(body))
        proposals.append(dict(name=name, address=creator["address"], preimage_hex=preimage.hex(),
                              digest_hex=digest.hex(), signature_hex=signature.hex(),
                              header_hex=signed_header.hex(), prevote_qc_hex=proof.hex(),
                              block_hex=body.hex(), bytes_hex=proposal.hex()))
    require(not ProposalBLS.Verify(public, bytes.fromhex(proposals[0]["digest_hex"]),
                                   bytes.fromhex(proposals[1]["signature_hex"])),
            "conflicting header signature accepted")
    return {
        "bls_validators": validators,
        "bls_registry": [dict(bytes_hex=registry.hex(), root_hex=root.hex(),
                              total_weight=total, required_weight=required)],
        "bls_votes": votes,
        "bls_certificates": certificates,
        "bls_proposals": proposals,
    }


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

    def block_header(timestamp: int) -> bytes:
        return obj(3, u64(1) + label("parent") + i64(timestamp) + u32(len(records))
                   + merkle("record", records) + optional(label("state"))
                   + optional(label("receipts")))

    header, alternate = block_header(TIME), block_header(TIME + 1)
    body_records = b"".join(blob(item) for item in records)
    block = obj(4, blob(header) + body_records)
    bls = bls_vectors(header, alternate, body_records, 158)
    first, other = bls["bls_proposals"]
    first_preimage = bytes.fromhex(first["preimage_hex"])
    signed_header = bytes.fromhex(first["header_hex"])
    other_signed_header = bytes.fromhex(other["header_hex"])
    ordered = sorted([(h("BLOCK", header), signed_header),
                      (h("BLOCK", alternate), other_signed_header)])
    proof = obj(269, b"".join(signed for _, signed in ordered))

    def vote(block_id: bytes | None, decision: int) -> bytes:
        return obj(6, u64(12) + optional(block_id) + optional(label("parent"))
                   + u64(2) + u8(decision) + text("vote-reason") + i64(TIME))

    envelope_header = (text("localnet") + text("nodo-localnet-1")
                       + text("nodo/0.14") + u8(1) + text("node-a") + i64(TIME)
                       + u32(60))
    payload = b"\0payload\xff"
    envelope = obj(14, envelope_header + blob(payload))
    envelope_body = obj(14, envelope_header + h("NET-PAYLOAD", payload))

    # Retain the pre-meter bytes and signatures above for compatibility checks.
    # These are encoding samples, independent of state execution or a real QC.
    resources = u64(1) + u64(4567) + u64(0)
    metered_header, metered_other = header + resources, alternate + resources
    current_bls = bls_vectors(metered_header, metered_other, body_records, 182)
    require(current_bls["bls_registry"] == bls["bls_registry"], "metered validator set")
    metered_signed, other_signed = (bytes.fromhex(item["header_hex"])
                                    for item in current_bls["bls_proposals"])
    metered_order = sorted([(h("BLOCK", metered_header), metered_signed),
                            (h("BLOCK", metered_other), other_signed)])
    metered_proof = obj(269, b"".join(signed for _, signed in metered_order))
    metered_block = obj(4, blob(metered_header) + body_records)
    metered_receipt = obj(5, label("tx") + u8(0) + u8(0) + sender + recipient
                          + u64(1000) + u64(5000) + u64(6) + u64(7) + label("state")
                          + u32(2) + text("accounts") + text("coin_lots") + text("") + u64(2500))
    current = (text("localnet") + text("nodo-localnet-1") + text("nodo/0.17")
               + u8(1) + text("node-a") + i64(TIME) + u32(60))
    metered_envelope = obj(14, current + blob(payload))
    metered_message = obj(14, current + h("NET-PAYLOAD", payload))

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
        "note": "Development wire examples for nodo/0.17 and historical nodo/0.14 (ADR 0016). "
                "All published seeds are exclusively for testing.",
        **bls,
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
            example("double_proposal_evidence", 269, proof + i64(TIME + 7), "EVIDENCE",
                    h("EVIDENCE", proof)),
            # A block is identified by its header.
            example("block", 4, block, "BLOCK", h("BLOCK", header)),
            example("network_envelope", 14, envelope, "NET-MESSAGE",
                    h("NET-MESSAGE", envelope_body)),
        ],
        "metered_bls_votes": current_bls["bls_votes"],
        "metered_bls_certificates": current_bls["bls_certificates"],
        "metered_bls_proposals": current_bls["bls_proposals"],
        "metered_objects": [
            example("block_header", 3, metered_header, "BLOCK"),
            example("block", 4, metered_block, "BLOCK", h("BLOCK", metered_header)),
            example("receipt", 5, metered_receipt, "RECEIPT"),
            example("network_envelope", 14, metered_envelope, "NET-MESSAGE",
                    h("NET-MESSAGE", metered_message)),
            example("signed_proposal_header", 318, metered_signed, "PROPOSAL-HEADER"),
            example("double_proposal_evidence", 269, metered_proof + i64(TIME + 7), "EVIDENCE",
                    h("EVIDENCE", metered_proof)),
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
    print("Runtime profile vectors match. Verified 4 BLS PoPs, 12 votes, "
          "4 signed proposals and all PREVOTE and PRECOMMIT aggregates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
