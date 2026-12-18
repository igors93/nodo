"""Audit the signed evidence behind V1 execution inputs independently.

The fixtures use a fixed cadence, votes with block IDs and first-height
proposals without a valid-round proof. This checks those fixture assumptions.
Live historical authentication still requires the chain's finalized headers.
"""

import unittest
from copy import deepcopy
from hashlib import sha256
from struct import pack

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from v1_transition_cases import cases


def digest(domain, data):
    return sha256(b"NODO/V1/" + domain + b"\0" + data).digest()


def prefix(kind):
    return pack(">4sHH", b"NODO", 1, kind)


class Fields:
    """Read exact, bounded fields and reject incomplete objects."""

    def __init__(self, data):
        self.data = data

    def take(self, n):
        if n < 0 or n > len(self.data):
            raise ValueError("invalid field length")
        field, self.data = self.data[:n], self.data[n:]
        return field

    def number(self, n):
        return int.from_bytes(self.take(n), "big")

    def blob(self):
        return self.take(self.number(4))

    def expect(self, data):
        if self.take(len(data)) != data:
            raise ValueError("inconsistent signed field")

    def finish(self):
        if self.data:
            raise ValueError("trailing bytes")


def proof_pair(proof):
    frame = Fields(proof)
    frame.expect(prefix(9))
    tag, first, second = frame.number(1), frame.blob(), frame.blob()
    frame.finish()
    if tag not in (1, 2) or first >= second:
        raise ValueError("invalid evidence tag or order")
    return tag, (first, second)


def authenticate(context, evidence):
    proof = bytes.fromhex(evidence["bytes"])
    tag, pair = proof_pair(proof)
    if (
        evidence["kind"] != tag
        or evidence["size"] != len(proof)
        or evidence["id"] != digest(b"EVIDENCE", proof).hex()
    ):
        raise ValueError("projection disagrees with encoded evidence")

    genesis = bytes.fromhex(context["genesis_bytes"])
    network = digest(b"GENESIS", genesis)
    document = Fields(genesis)
    document.expect(prefix(1))
    chain, start, rules = document.blob(), document.number(8), document.take(32)
    if (
        chain != context["chain"].encode("ascii")
        or network.hex() != context["genesis"]
        or rules.hex() != context["rules"]
    ):
        raise ValueError("foreign genesis")
    parameters, validators = document.blob(), document.blob()
    cadence = Fields(parameters)
    length, seconds = cadence.number(8), cadence.number(8)
    height = evidence["height"]
    if height < 1 or evidence["parent_time"] != start + (height - 1) * seconds:
        raise ValueError("offense parent mismatch")
    epoch = (height - 1) // length
    history = context["history"].get(str(epoch), {})
    offender = evidence["validator"]
    if offender not in history or history[offender][2] <= 0:
        raise ValueError("unknown historical signer")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(history[offender][1]))
    if epoch == 0:
        # Genesis fixes the first proposer ranking, weights and public keys.
        entries = Fields(validators)
        entries.expect(pack(">I", len(history)))
        for vid, (owner, pub, weight) in sorted(history.items()):
            entry = bytes.fromhex(vid + owner + pub) + pack(">QB", weight, 2)
            if (
                entries.blob() != entry
                or digest(b"VALIDATOR", bytes.fromhex(pub)).hex() != vid
            ):
                raise ValueError("wrong genesis validator")
        entries.finish()

    def signed_object(data):
        domain = b"SIGN/VOTE" if tag == 1 else b"SIGN/PROPOSAL"
        key.verify(data[-64:], digest(domain, data[:-64]))
        message = Fields(data[:-64])
        if tag == 1:
            message.expect(prefix(6))
            body = message
        else:
            message.expect(prefix(15))
            header = message.blob()
            # These fixtures sign new values in round zero.
            message.expect(bytes(564 - len(header)) + bytes(8))
            message.expect(bytes.fromhex(offender) + bytes(41))
            message.finish()
            body = Fields(header)
        if body.blob() != chain:
            raise ValueError("wrong chain")
        body.expect(network + pack(">Q", height))
        if tag == 1:
            round_id, step = body.number(8), body.number(1)
            if step not in (1, 2):
                raise ValueError("invalid vote step")
            body.expect(b"\x01")
            target = body.take(32)
            body.expect(bytes.fromhex(offender))
            body.expect(pack(">q", start + height * seconds))
        else:
            body.expect((pack(">H", 1) + rules) * 2)
            round_id, step = body.number(8), None
            ranking = sorted(history, key=lambda vid: (-history[vid][2], vid))
            if height != 1 or offender != ranking[round_id % len(ranking)]:
                raise ValueError("unauthorized genesis proposer")
            body.expect(network + pack(">q", start + seconds) + bytes.fromhex(offender))
            body.expect(digest(b"VALSET", prefix(10) + validators) * 2)
            body.expect(digest(b"PARAMS", prefix(11) + parameters))
            body.take(8)  # Base fee.
            body.expect(bytes(32))  # Genesis has no parent QC.
            body.take(5 * 32 + 4 + 8)  # Roots, body size and units.
            target = digest(b"BLOCK", prefix(3) + header)
        body.finish()
        return (round_id, step), target

    slot, target = signed_object(pair[0])
    other_slot, other_target = signed_object(pair[1])
    if slot != other_slot or target == other_target:
        raise ValueError("no conflicting signatures in one round and step")


def repack(evidence, objects):
    """Recompute the ID after tampering so tests reach the inner checks."""
    proof = prefix(9) + bytes([evidence["kind"]])
    proof += b"".join(pack(">I", len(obj)) + obj for obj in objects)
    return dict(
        evidence,
        bytes=proof.hex(),
        size=len(proof),
        id=digest(b"EVIDENCE", proof).hex(),
    )


class TransitionEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = [
            (c["name"], c["input"], e)
            for c in cases()
            for e in c["input"]["block"]["evidence"]
        ]

    def test_all_signed_proofs(self):
        self.assertEqual({e["kind"] for _, _, e in self.inputs}, {1, 2})
        for name, context, evidence in self.inputs:
            with self.subTest(case=name):
                authenticate(context, evidence)

    def test_order_and_both_signatures(self):
        for name, context, evidence in self.inputs:
            _, pair = proof_pair(bytes.fromhex(evidence["bytes"]))
            with self.subTest(case=name):
                for invalid in (pair[::-1], (pair[0], pair[0])):
                    with self.assertRaisesRegex(ValueError, "order"):
                        authenticate(context, repack(evidence, invalid))
                for i in (0, 1):
                    corrupt = pair[i][:-1] + bytes([pair[i][-1] ^ 1])
                    changed = repack(evidence, sorted((pair[1 - i], corrupt)))
                    with self.assertRaises(InvalidSignature):
                        authenticate(context, changed)

    def test_projection_and_key_substitution(self):
        for name, context, evidence in self.inputs:
            with self.subTest(case=name):
                for field in (
                    "height",
                    "parent_time",
                    "kind",
                    "size",
                    "id",
                    "validator",
                ):
                    replacement = (
                        "00" * 32
                        if field in ("id", "validator")
                        else evidence[field] + 1
                    )
                    with self.assertRaises(ValueError):
                        authenticate(context, {**evidence, field: replacement})
                for field in ("genesis", "chain", "rules"):
                    with self.assertRaises(ValueError):
                        authenticate({**context, field: "00" * 32}, evidence)
                changed = deepcopy(context)
                for members in changed["history"].values():
                    signer = evidence["validator"]
                    members[signer][1] = next(
                        v[1] for k, v in members.items() if k != signer
                    )
                with self.assertRaises((InvalidSignature, ValueError)):
                    authenticate(changed, evidence)

    def test_two_valid_votes_at_different_heights(self):
        votes = {e["height"]: (c, e) for _, c, e in self.inputs if e["kind"] == 1}
        self.assertGreaterEqual(len(votes), 2)
        context, evidence = votes[1]
        objects = [
            proof_pair(bytes.fromhex(votes[h][1]["bytes"]))[1][0]
            for h in (1, max(votes))
        ]
        with self.assertRaisesRegex(ValueError, "signed field"):
            authenticate(context, repack(evidence, sorted(objects)))


if __name__ == "__main__":
    unittest.main()
