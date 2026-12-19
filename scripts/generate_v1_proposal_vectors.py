"""Regenerate the v1 proposal, certificate and size vectors; needs `cryptography`.

The proposal cases fix what a validator decides before PREVOTE at one height:
which exact parent PRECOMMIT certificate it needs, whose signatures count, and
the first rejection code. The round trace keeps one value through two
proposers. The limits are recipes, because their objects reach 4 MiB.

No value comes from the C++ code. scripts/verify_v1_proposal_vectors.py decides
every case again with the standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from generate_v1_object_vectors import (
    ZERO, blob, h, i64, items, make_vectors, merkle, nested, obj, optional,
    proposal_commitment, pubkey, quorum_certificate, u8, u16, u32, u64,
)
from v1_replay.settlement import advance_priorities, proposer_order

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "spec" / "v1-proposal-vectors.json"
LENGTH, SPACING, GENESIS_TIME = 1440, 60, 1000
MAX_SET = 9619
PAGE = 262144


def i128(value: int) -> bytes:
    return value.to_bytes(16, "big", signed=True)


def key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


class Member:
    """A validator keeps its registration ID when its consensus key rotates."""

    def __init__(self, seed: int, weight: int, consensus: int | None = None):
        registration = pubkey(key(seed))
        self.id = h("VALIDATOR", registration)
        self.owner = h("ACCOUNT", registration)
        self.key = key(consensus or seed)
        self.public = pubkey(self.key)
        self.weight = weight


def validator_set(members: list[Member]) -> bytes:
    return items([m.id + m.owner + m.public + u64(m.weight) + u8(2)
                  for m in sorted(members, key=lambda m: m.id)], structured=True)


def set_root(members: list[Member]) -> bytes:
    return h("VALSET", obj(10, validator_set(members)))


class Chain:
    """The synthetic network that every case shares."""

    def __init__(self) -> None:
        objects = make_vectors()["vectors"]
        self.chain = blob(b"test")
        self.genesis = h("GENESIS", bytes.fromhex(objects["genesis"]["bytes_hex"]))
        self.network = self.chain + self.genesis
        self.rules = h("RULESET", u16(1) + bytes([0x91]) * 32
                       + bytes([0x92]) * 32 + ZERO)
        self.parameters = bytes.fromhex(objects["parameter_set"]["bytes_hex"])
        self.parameter_root = h("PARAMS", self.parameters)
        self.body = bytes.fromhex(objects["block_body"]["bytes_hex"])[8:]
        self.tx_root = merkle("tx", [bytes.fromhex(
            objects["transaction"]["bytes_hex"])])

    def header(self, *, height: int, round_: int, parent: bytes, time: int,
               proposer: bytes, members: list[Member], following: list[Member],
               parent_qc: bytes, network: bytes | None = None,
               rules: bytes | None = None, parameter_root: bytes | None = None,
               body: bytes | None = None, root: bytes | None = None,
               state: bytes = bytes([0x62]) * 32) -> bytes:
        body = self.body if body is None else body
        rule_pair = u16(1) + (rules or self.rules)
        return b"".join((
            network or self.network, u64(height), rule_pair, rule_pair,
            u64(round_), parent, i64(time), proposer,
            root or set_root(members), set_root(following),
            parameter_root or self.parameter_root, u64(1), parent_qc,
            h("BODY", obj(4, body)),
            self.tx_root if body == self.body else merkle("tx", []),
            bytes([0x61]) * 32, merkle("evidence", []), state,
            u32(len(body) + 8), u64(100)))

    def certificate(self, signers: list[tuple[Member, int]], *, height: int,
                    round_: int, step: int, target: bytes | None,
                    members: list[Member], network: bytes | None = None,
                    root: bytes | None = None,
                    weights: tuple[int, int] | None = None) -> bytes:
        network = network or self.network
        votes = []
        for member, time in signers:
            unsigned = obj(6, network + u64(height) + u64(round_) + u8(step)
                           + optional(target) + member.id + i64(time))
            votes.append((member.id, time,
                          member.key.sign(h("SIGN/VOTE", unsigned))))
        total, signed = weights or (sum(m.weight for m in members),
                                    sum(m.weight for m, _ in signers))
        return quorum_certificate(network, height, round_, step, target,
                                  root or set_root(members), votes, total,
                                  signed)

    def proposal(self, header: bytes, round_: int, signer: Member, *,
                 parent: bytes | None, valid_round: int | None = None,
                 lock: bytes | None = None, body: bytes | None = None,
                 signing_key: Ed25519PrivateKey | None = None) -> bytes:
        unsigned = obj(15, proposal_commitment(header, round_, signer.id,
                                               valid_round, lock))
        signature = (signing_key or signer.key).sign(h("SIGN/PROPOSAL", unsigned))
        return obj(7, b"".join((
            nested(header), nested(self.body if body is None else body),
            u64(round_), signer.id,
            optional(None if parent is None else nested(parent)),
            optional(None if valid_round is None else u64(valid_round)),
            optional(None if lock is None else nested(lock)), signature)))


def ranked(members: list[Member], priorities: dict[bytes, int]) -> list[Member]:
    active = {m.id: m for m in members}
    return [active[vid] for vid in proposer_order(active, priorities)]


def advance(members: list[Member], priorities: dict[bytes, int],
            following: list[Member]) -> dict[bytes, int]:
    return advance_priorities({m.id: m for m in members}, priorities,
                              {m.id: m for m in following})


def schedule(members: list[Member], priorities: dict[bytes, int],
             height: int) -> bytes:
    return (set_root(members) + u64(height) + u64(sum(m.weight for m in members))
            + items([m.id + i128(priorities[m.id])
                     for m in sorted(members, key=lambda m: m.id)],
                    structured=True))


def qc_hash(qc: bytes) -> bytes:
    return h("QC", obj(8, qc))


def block_id(header: bytes) -> bytes:
    return h("BLOCK", obj(3, header))


def lower_median(signers: list[tuple[Member, int]]) -> int:
    total, seen = sum(m.weight for m, _ in signers), 0
    for time, weight in sorted((time, m.weight) for m, time in signers):
        seen += weight
        if 2 * seen >= total:
            return time
    raise AssertionError("empty certificate")


def proposal_cases(c: Chain) -> dict[str, list[dict]]:
    contexts, certificates, proposals = [], [], []

    def context(name: str, *, parent: bytes | None, before: list[Member] | None,
                members: list[Member], priorities: dict[bytes, int],
                height: int, usable: bool = True,
                parent_set: bytes | None = None) -> None:
        contexts.append({
            "name": name, "chain_id": "test", "genesis_hash_hex": c.genesis.hex(),
            "rule_set_hash_hex": c.rules.hex(), "genesis_time": GENESIS_TIME,
            "parent_header_hex": "" if parent is None else obj(3, parent).hex(),
            "parent_set_hex": ("" if before is None else
                               obj(10, parent_set or validator_set(before)).hex()),
            "active_set_hex": obj(10, validator_set(members)).hex(),
            "parameters_hex": c.parameters.hex(),
            "schedule_hex": schedule(members, priorities, height - 1).hex(),
            "usable": int(usable),
        })

    def case(name: str, where: str, rule: str, raw: bytes, outcome: str, *,
             decodes: bool, header: bytes | None = None, time: int = 0,
             signers: list[bytes] | None = None) -> None:
        proposals.append({
            "name": name, "context": where, "rule": rule, "outcome": outcome,
            "decodes": int(decodes),
            "block_id_hex": "" if header is None else block_id(header).hex(),
            "time": time,
            "parent_signers_hex": [x.hex() for x in sorted(signers or [])],
            "bytes_hex": raw.hex(),
        })

    # --- Height 1 follows genesis and has no certificate. ----------------------
    old = [Member(seed, 100) for seed in (1, 2, 3, 4)]
    level = {m.id: 0 for m in old}
    first = ranked(old, level)
    context("genesis_child", parent=None, before=None, members=old,
            priorities=level, height=1)
    one = c.header(height=1, round_=0, parent=c.genesis,
                   time=GENESIS_TIME + SPACING, proposer=first[0].id,
                   members=old, following=old, parent_qc=ZERO)
    case("height_one", "genesis_child", "height 1 uses the genesis time",
         c.proposal(one, 0, first[0], parent=None), "ADMITTED", decodes=True,
         header=one, time=GENESIS_TIME + SPACING)
    stray = c.certificate([(m, 1100) for m in old], height=1, round_=0, step=2,
                          target=c.genesis, members=old)
    case("height_one_with_parent_qc", "genesis_child",
         "height 1 has no parent certificate",
         c.proposal(one, 0, first[0], parent=stray), "B_QC", decodes=False)

    # --- An ordinary height with several valid parent certificates. -----------
    # Signers vote at 1200, 1260, 1320 and 1380. The floor is 1120 + 60.
    after_one = advance(old, level, old)
    parent_time = 1120
    parent = c.header(height=2, round_=0, parent=block_id(one), time=parent_time,
                      proposer=ranked(old, after_one)[0].id, members=old, following=old,
                      parent_qc=bytes([0x51]) * 32)
    parent_id = block_id(parent)
    votes = [(m, 1200 + 60 * n) for n, m in enumerate(old)]
    skew = advance(old, after_one, old)
    order = ranked(old, skew)
    context("epoch_interior", parent=parent, before=old, members=old,
            priorities=skew, height=3)

    def precommit(signers=votes, **changes) -> bytes:
        fields = {"height": 2, "round_": 0, "step": 2, "target": parent_id,
                  "members": old} | changes
        return c.certificate(signers, **fields)

    def child(qc: bytes, time: int, *, round_: int = 0,
              proposer: Member | None = None, **changes) -> bytes:
        fields = {"height": 3, "round_": round_, "parent": parent_id,
                  "time": time, "proposer": (proposer or order[round_ % len(order)]).id,
                  "members": old, "following": old,
                  "parent_qc": qc_hash(qc)} | changes
        return c.header(**fields)

    late = [(m, 1181) for m, _ in votes]
    early = [(m, parent_time) for m, _ in votes]
    for name, signers, round_ in (
            ("all_signers", votes, 0), ("without_first", votes[1:], 0),
            ("without_last", votes[:3], 0), ("other_times", late, 0),
            ("time_floor", early, 0), ("later_round", votes, 3)):
        qc = precommit(signers, round_=round_)
        time = max(parent_time + SPACING, lower_median(signers))
        certificates.append({
            "name": name, "context": "epoch_interior",
            "bytes_hex": obj(8, qc).hex(), "qc_hash_hex": qc_hash(qc).hex(),
            "median_time": lower_median(signers), "child_time": time,
            "signers_hex": [x.hex() for x in sorted(m.id for m, _ in signers)],
        })
        header = child(qc, time)
        case(f"parent_{name}", "epoch_interior",
             "any valid parent certificate fixes its own time and participants",
             c.proposal(header, 0, order[0], parent=qc), "ADMITTED",
             decodes=True, header=header, time=time,
             signers=[m.id for m, _ in signers])

    full, partial = precommit(), precommit(votes[1:])
    full_time, partial_time = 1260, 1320
    header = child(full, full_time)

    def refuse(name: str, rule: str, outcome: str, qc: bytes | None, *,
               committed: bytes | None = None, time: int = full_time,
               decodes: bool = False, where: str = "epoch_interior",
               signer: Member = order[0], round_: int = 0,
               signing_key=None, body: bytes | None = None, **changes) -> None:
        value = child(committed or qc or full, time, round_=round_, body=body,
                      **changes)
        case(name, where, rule,
             c.proposal(value, round_, signer, parent=qc, body=body,
                        signing_key=signing_key), outcome, decodes=decodes)

    refuse("missing_parent_qc", "a digest alone cannot supply the votes",
           "B_QC", None, committed=full)
    refuse("substituted_parent_qc",
           "another valid certificate does not match the signed digest",
           "B_QC", partial, committed=full)
    refuse("parent_prevotes", "the parent certificate consists of PRECOMMITs",
           "B_QC", precommit(step=1))
    refuse("parent_nil", "a nil certificate finalizes no parent",
           "B_QC", precommit(target=None))
    refuse("parent_other_block", "the certificate names the parent block",
           "B_QC", precommit(target=bytes([0x42]) * 32))
    refuse("parent_other_height", "the certificate is for the parent height",
           "B_QC", precommit(height=1))
    refuse("parent_other_network", "the certificate belongs to this network",
           "B_QC", precommit(network=blob(b"prod") + c.genesis))
    refuse("parent_other_set_root", "the certificate names the historical set",
           "B_QC", precommit(root=bytes([0x43]) * 32), decodes=True)
    refuse("parent_inflated_weight",
           "weights come from the historical set, not the certificate",
           "B_QC", precommit(votes[:2], weights=(400, 400)), decodes=True)
    refuse("parent_claimed_total", "the total weight is the historical total",
           "B_QC", precommit(votes[:3], weights=(300, 300)), decodes=True)
    forged = bytearray(full)
    forged[-25] ^= 1
    refuse("parent_invalid_signature", "every listed signature verifies",
           "B_QC", bytes(forged), decodes=True)
    outsider = Member(9, 100)
    refuse("parent_unknown_signer", "every signer belongs to the historical set",
           "B_QC", precommit(votes[:3] + [(outsider, 1380)]), decodes=True)
    refuse("parent_vote_before_block",
           "no PRECOMMIT is older than the parent header",
           "B_TIME", precommit(votes[:3] + [(old[3], parent_time - 1)]),
           time=max(1180, lower_median(votes[:3] + [(old[3], parent_time - 1)])),
           decodes=True)
    refuse("time_of_other_certificate",
           "time follows the certificate that the header commits to",
           "B_TIME", full, time=partial_time, decodes=True)
    refuse("other_network", "the header belongs to this network", "B_NETWORK",
           full, network=blob(b"prod") + c.genesis)
    refuse("other_rules", "the active rules come from the finalized schedule",
           "B_NETWORK", full, rules=bytes([0x44]) * 32, decodes=True)
    refuse("other_parent", "the header extends the finalized parent",
           "B_PARENT", full, parent=bytes([0x42]) * 32)
    refuse("skipped_height", "heights are sequential", "B_HEIGHT", full, height=4)
    refuse("other_active_set", "the header names the frozen set", "B_SET", full,
           root=bytes([0x43]) * 32, decodes=True)
    refuse("other_parameters", "the header names the frozen parameters",
           "B_SET", full, parameter_root=bytes([0x45]) * 32, decodes=True)
    refuse("unscheduled_proposer", "priority selects the round's proposer",
           "B_PROPOSER", full, signer=order[1], proposer=order[1], decodes=True)
    refuse("foreign_signature", "the scheduled proposer signs", "B_PROPOSER",
           full, signing_key=order[1].key, decodes=True)
    # Two faults: the cheaper authorization failure comes first.
    refuse("unscheduled_proposer_without_qc",
           "authorization precedes certificate checks", "B_PROPOSER", None,
           committed=full, signer=order[1], proposer=order[1])
    changed = c.proposal(header, 0, order[0], parent=full,
                         body=items([]) + items([]) + items([]))
    case("other_body", "epoch_interior", "the header commits to the body",
         changed, "B_ROOT", decodes=False)
    case("truncated", "epoch_interior", "every field is complete",
         c.proposal(header, 0, order[0], parent=full)[:-1], "B_ENCODING",
         decodes=False)
    wide = quorum_certificate(
        c.network, 2, 0, 2, parent_id, set_root(old),
        [(m.id, t, bytes(64)) for m, t in votes], 400, 400).replace(
            u32(104), u32(105), 1)
    case("nested_vote_length", "epoch_interior",
         "a nested certificate entry has its exact length",
         c.proposal(header, 0, order[0], parent=wide), "B_ENCODING",
         decodes=False)

    # --- The first height of an epoch: old signers, new proposer. -------------
    # Member 4 leaves, member 5 enters and member 2 rotates its key.
    new = [old[0], Member(2, 150, consensus=22), old[2], Member(5, 100)]
    before_edge = skew
    for _height in range(3, LENGTH):
        before_edge = advance(old, before_edge, old)
    edge_time = 90000
    edge = c.header(height=LENGTH, round_=1, parent=bytes([0x52]) * 32,
                    time=edge_time, proposer=ranked(old, before_edge)[1].id, members=old,
                    following=new, parent_qc=bytes([0x53]) * 32)
    edge_id = block_id(edge)
    edge_votes = [(m, edge_time + 10 * n) for n, m in enumerate(old)]
    moved = advance(old, before_edge, new)
    turn = ranked(new, moved)
    context("epoch_start", parent=edge, before=old, members=new,
            priorities=moved, height=LENGTH + 1)

    def boundary(signers, *, members=old, root=None, round_=1) -> bytes:
        return c.certificate(signers, height=LENGTH, round_=round_, step=2,
                             target=edge_id, members=members, root=root)

    def opening(qc: bytes, signer: Member = turn[0], round_: int = 0) -> bytes:
        return c.header(height=LENGTH + 1, round_=round_, parent=edge_id,
                        time=edge_time + SPACING, proposer=signer.id,
                        members=new, following=new, parent_qc=qc_hash(qc))

    def at_boundary(name: str, rule: str, qc: bytes, outcome: str,
                    decodes: bool = True, where: str = "epoch_start",
                    signers=None, **options) -> None:
        value = opening(qc)
        admitted = outcome == "ADMITTED"
        case(name, where, rule,
             c.proposal(value, 0, turn[0], parent=qc, **options), outcome,
             decodes=decodes, header=value if admitted else None,
             time=edge_time + SPACING if admitted else 0,
             signers=[m.id for m, _ in signers or []])

    exact = boundary(edge_votes)
    at_boundary("boundary_old_set",
                "the old set certifies its last block, including leaving members",
                exact, "ADMITTED", signers=edge_votes)
    at_boundary("boundary_old_quorum_without_first",
                "another old quorum is another valid candidate",
                boundary(edge_votes[1:]), "ADMITTED", signers=edge_votes[1:])
    new_votes = [(m, edge_time) for m in new]
    at_boundary("boundary_new_set", "the new set has no authority over the parent",
                boundary(new_votes, members=new), "B_QC")
    at_boundary("boundary_new_set_old_root",
                "a claimed root does not authorize new members",
                boundary(new_votes, members=new, root=set_root(old)), "B_QC")
    at_boundary("boundary_old_votes_new_root",
                "the certificate names the parent height's set",
                boundary(edge_votes, root=set_root(new)), "B_QC")
    rotated = [(old[0], edge_time), (new[1], edge_time), (old[2], edge_time)]
    at_boundary("boundary_rotated_key",
                "a rotated key has no authority before its epoch",
                boundary(rotated, members=old, root=set_root(old)), "B_QC")
    at_boundary("boundary_qc_before_value",
                "a certificate cannot precede the parent value's round",
                boundary(edge_votes, round_=0), "B_QC")
    at_boundary("boundary_retired_proposer_key",
                "the new set's key signs the first proposal", exact, "B_PROPOSER",
                signing_key=key(2))

    # A value certified in round 0 of the new epoch is proposed again.
    value = opening(exact)
    locks = [(m, edge_time + SPACING) for m in new]

    def prevotes(members=new, signers=None, **changes) -> bytes:
        fields = {"height": LENGTH + 1, "round_": 0, "step": 1,
                  "target": block_id(value), "members": members} | changes
        return c.certificate(signers or locks, **fields)

    proof = prevotes()
    case("boundary_reproposal", "epoch_start",
         "both certificates verify against their own height's set",
         c.proposal(value, 1, turn[1], parent=exact, valid_round=0, lock=proof),
         "ADMITTED", decodes=True, header=value, time=edge_time + SPACING,
         signers=[m.id for m, _ in edge_votes])
    for name, r in (("after_skips", 6), ("max_round", 2**64 - 1)):
        case("boundary_reproposal_" + name, "epoch_start",
             "later rounds cycle through the frozen order with the original proof",
             c.proposal(value, r, turn[r % len(turn)], parent=exact,
                        valid_round=0, lock=proof),
             "ADMITTED", decodes=True, header=value, time=edge_time + SPACING,
             signers=[m.id for m, _ in edge_votes])
    case("boundary_wrong_backup", "epoch_start",
         "a valid proof cannot authorize the wrong backup after a cycle",
         c.proposal(value, 6, turn[1], parent=exact, valid_round=0, lock=proof),
         "B_PROPOSER", decodes=True)
    wrong = opening(exact, signer=turn[1])
    case("boundary_wrong_creator", "epoch_start",
         "a scheduled backup and matching proof cannot replace the original creator",
         c.proposal(wrong, 6, turn[2], parent=exact, valid_round=0,
                    lock=prevotes(target=block_id(wrong))),
         "B_PROPOSER", decodes=True)
    case("boundary_proof_by_old_set", "epoch_start",
         "the parent's set cannot certify the child",
         c.proposal(value, 1, turn[1], parent=exact, valid_round=0,
                    lock=prevotes(members=old, signers=[
                        (m, edge_time + SPACING) for m in old],
                        root=set_root(new), weights=(450, 400))),
         "B_QC", decodes=True)
    case("boundary_reproposal_without_parent_qc", "epoch_start",
         "a reproposal carries the parent certificate again",
         c.proposal(value, 1, turn[1], parent=None, valid_round=0, lock=proof),
         "B_QC", decodes=False)

    # Round 4 returns to the validator whose key just rotated. Every row
    # signs its actual attachment, even when that attachment cannot justify
    # this proposal. A second signature at that position is enough to prove
    # the conflict without either body or either certificate.
    attachments = []
    retry, signer = len(turn), turn[0]
    assert signer.id == old[1].id and signer.public != old[1].public
    alternate = opening(exact, signer, retry)
    alternate_preimage = obj(15, proposal_commitment(alternate, retry, signer.id))
    second = alternate_preimage + signer.key.sign(h("SIGN/PROPOSAL", alternate_preimage))

    def attach(name: str, qc: bytes, *, round_: int = 0, candidate: bytes = value,
               certified: bytes | None = None, active_quorum: bool = True,
               admitted: bool = False) -> None:
        raw = c.proposal(candidate, retry, signer, parent=exact, valid_round=round_, lock=qc)
        first = obj(15, proposal_commitment(candidate, retry, signer.id, round_, qc)) + raw[-64:]
        left, right = sorted((first, second))
        evidence = obj(9, u8(2) + blob(left) + blob(right))
        attachments.append({
            "name": name, "outcome": "ADMITTED" if admitted else "B_QC",
            "active_quorum": int(active_quorum), "bytes_hex": raw.hex(),
            "other_header_hex": obj(3, certified).hex() if certified else "",
            "evidence_hex": evidence.hex(), "evidence_id_hex": h("EVIDENCE", evidence).hex(),
        })

    attach("creation_round", proof, admitted=True)
    attach("previous_round", prevotes(round_=retry - 1), round_=retry - 1, admitted=True)
    attach("different_value", prevotes(target=block_id(alternate)), certified=alternate)
    # Same body, creator, timestamp and set. Vary a single parent commitment.
    foreign_parent = value.replace(edge_id, bytes([0x44]) * 32, 1)
    different_qc = opening(boundary(edge_votes[1:]))
    attach("different_parent", prevotes(target=block_id(foreign_parent)), certified=foreign_parent)
    attach("different_parent_qc", prevotes(target=block_id(different_qc)), certified=different_qc)
    attach("wrong_height", prevotes(height=LENGTH))
    attach("wrong_chain", prevotes(network=blob(b"prod") + c.genesis))
    attach("wrong_genesis", prevotes(network=c.chain + bytes([0x41]) * 32))
    attach("precommit", prevotes(step=2))
    attach("nil", prevotes(target=None))
    attach("different_round", prevotes(round_=1))
    attach("current_round", prevotes(round_=retry))
    later = opening(exact, turn[1], 1)
    attach("before_creation", prevotes(target=block_id(later)), candidate=later, round_=1)
    attach("wrong_root", prevotes(root=set_root(old)), active_quorum=False)
    attach("previous_set", prevotes(members=old, signers=[(m, edge_time + SPACING)
                                                         for m in old]), active_quorum=False)
    stale = [(old[1] if member.id == old[1].id else member, stamp) for member, stamp in locks]
    attach("retired_key", prevotes(signers=stale, weights=(450, 450)), active_quorum=False)
    attach("inflated_weight", prevotes(signers=locks[:2], weights=(450, 450)), active_quorum=False)
    malformed = bytearray(proof)
    malformed[-25] ^= 1  # Final signature byte immediately before the three weights.
    attach("bad_vote_signature", bytes(malformed), active_quorum=False)

    # Contexts that do not authenticate the parent height cannot decide.
    context("missing_parent_header", parent=None, before=None, members=old,
            priorities=skew, height=3, usable=False)
    context("missing_parent_set", parent=edge, before=None, members=new,
            priorities=moved, height=LENGTH + 1, usable=False)
    context("current_set_as_parent_set", parent=edge, before=new, members=new,
            priorities=moved, height=LENGTH + 1, usable=False)
    context("old_set_as_current_set", parent=edge, before=old, members=old,
            priorities=advance(old, before_edge, old), height=LENGTH + 1, usable=False)
    for where in ("missing_parent_set", "current_set_as_parent_set",
                  "old_set_as_current_set"):
        case(f"undecided_{where}", where,
             "a node without authenticated history signs nothing",
             c.proposal(value, 0, turn[0], parent=exact), "CONTEXT",
             decodes=True)
    case("undecided_missing_parent_header", "missing_parent_header",
         "a node without authenticated history signs nothing",
         c.proposal(header, 0, order[0], parent=full), "CONTEXT", decodes=True)
    return {"contexts": contexts, "certificates": certificates,
            "proposals": proposals, "prevote_attachments": attachments}


def round_trace(c: Chain) -> list[dict]:
    """One value, two proposers, two rounds, finality and its child."""
    members = [Member(seed, 100) for seed in (1, 2, 3, 4)]
    initial = {m.id: 0 for m in members}
    order = ranked(members, initial)
    creator, successor = order[:2]
    receipt = h("TXID", obj(2, c.body[8:-8])) + u64(100) + u64(100) + items([]) + ZERO
    header = c.header(height=1, round_=0, parent=c.genesis,
                      time=GENESIS_TIME + SPACING, proposer=creator.id,
                      members=members, following=members, parent_qc=ZERO)
    at = len(header) - 12 - 3 * 32
    header = header[:at] + merkle("receipt", [obj(5, receipt)]) + header[at + 32:]
    target = block_id(header)
    other = c.header(height=1, round_=1, parent=c.genesis,
                     time=GENESIS_TIME + SPACING, proposer=successor.id,
                     members=members, following=members, parent_qc=ZERO)
    assert block_id(other) != target

    def votes(step: int, round_: int, block: bytes = target) -> bytes:
        return c.certificate([(m, 1061 + n) for n, m in enumerate(members)],
                             height=1, round_=round_, step=step, target=block,
                             members=members)

    prevotes, precommits = votes(1, 0), votes(2, 1)
    trace = []

    def add(name: str, kind: int, raw: bytes, value: bytes, round_: int,
            signer: Member | None, rule: str, valid: bool = True) -> None:
        trace.append({
            "name": name, "kind": kind, "round": round_, "rule": rule,
            "signer_hex": signer.id.hex() if signer else "",
            "block_id_hex": value.hex(), "valid": int(valid),
            "bytes_hex": raw.hex()})

    def signed_header(head: bytes, round_: int, signer: Member,
                      valid_round: int | None = None,
                      lock: bytes | None = None) -> bytes:
        unsigned = obj(15, proposal_commitment(head, round_, signer.id,
                                               valid_round, lock))
        return unsigned + signer.key.sign(h("SIGN/PROPOSAL", unsigned))

    add("new_value", 7, c.proposal(header, 0, creator, parent=None), target, 0,
        creator, "round 0 creates the value")
    add("prevote_certificate", 8, obj(8, prevotes), target, 0, None,
        "round 0 certifies it without finality")
    add("reproposal", 7, c.proposal(header, 1, successor, parent=None,
                                    valid_round=0, lock=prevotes), target, 1,
        successor, "round 1 authorizes the same value with its proof")
    add("precommit_certificate", 8, obj(8, precommits), target, 1, None,
        "round 1 finalizes the round 0 value")
    artifact = (nested(header) + nested(c.body)
                + items([receipt], structured=True) + optional(None)
                + nested(precommits))
    add("finalized", 12, obj(12, artifact), target, 1, None,
        "the artifact keeps the creating header")
    child_creator = ranked(members, advance(members, initial, members))[0]
    grand = c.header(height=2, round_=0, parent=target, time=1120,
                     proposer=child_creator.id, members=members, following=members,
                     parent_qc=qc_hash(precommits))
    add("child", 7, c.proposal(grand, 0, child_creator, parent=precommits),
        block_id(grand), 0, child_creator, "the child cites the same value")
    pair = sorted((signed_header(header, 1, successor, 0, prevotes),
                   signed_header(other, 1, successor)))
    add("second_value_in_round", 9, obj(9, u8(2) + blob(pair[0]) + blob(pair[1])),
        target, 1, successor, "one signer authorized two values in round 1")

    add("other_value_with_proof", 7,
        c.proposal(c.header(height=1, round_=0, parent=c.genesis,
                            time=GENESIS_TIME + SPACING, proposer=creator.id,
                            members=members, following=members, parent_qc=ZERO,
                            state=bytes([0x63]) * 32),
                   1, successor, parent=None, valid_round=0, lock=prevotes),
        target, 1, successor, "the proof certifies another value", False)
    moved = other[:at] + header[at:]
    add("rewritten_round", 7,
        c.proposal(moved, 2, order[2], parent=None, valid_round=1,
                   lock=votes(1, 1)), target, 2, order[2],
        "a header with another round is another value", False)
    honest = sorted((signed_header(header, 0, creator),
                     signed_header(header, 1, successor, 0, prevotes)))
    add("reproposal_is_no_offense", 9,
        obj(9, u8(2) + blob(honest[0]) + blob(honest[1])), target, 1, None,
        "authorizing one value in two rounds is not equivocation", False)
    return trace


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def test_keys(count: int) -> list[tuple[bytes, bytes, bytes, Ed25519PrivateKey]]:
    """(ID, owner, public key, key) sorted by ID, from the published recipe."""
    rows = []
    for n in range(count):
        private = Ed25519PrivateKey.from_private_bytes(h("TEST-LIMIT-KEY", u32(n)))
        public = pubkey(private)
        rows.append((h("VALIDATOR", public), h("ACCOUNT", public), public, private))
    return sorted(rows, key=lambda row: row[0])


def limits(c: Chain) -> dict[str, list[dict]]:
    import verify_v1_vectors as reader  # Standard-library decoder.

    rows = []
    chain = blob(b"a" * 64)
    genesis = bytes([0x70]) * 32
    keys = test_keys(MAX_SET + 1)
    weights = [2 ** 64 // (MAX_SET + 1) - 1 - n for n in range(MAX_SET + 1)]
    value = bytes([0x42]) * 32

    def add(name: str, kind: int, count: int, raw: bytes, accepted: bool) -> None:
        try:
            reader.top_level(raw)
            decision = True
        except reader.Reject:
            decision = False
        assert decision == accepted, name
        rows.append({"name": name, "kind": kind, "count": count,
                     "size": len(raw), "sha256_hex": digest(raw),
                     "accepted": int(accepted)})

    def members(count: int) -> bytes:
        return items([ident + owner + public + u64(weight) + u8(2)
                      for (ident, owner, public, _), weight
                      in zip(keys[:count], weights)], structured=True)

    def certificate(height: int, round_: int, step: int, target: bytes,
                    count: int, signers: int) -> bytes:
        root = h("VALSET", obj(10, members(min(count, MAX_SET))))
        prefix = (chain + genesis + u64(height) + u64(round_) + u8(step)
                  + optional(target))
        votes = []
        for n, (ident, _, _, private) in enumerate(keys[:signers]):
            time = 1_700_000_000 + n % 7
            votes.append((ident, time, private.sign(h(
                "SIGN/VOTE", obj(6, prefix + ident + i64(time))))))
        return quorum_certificate(chain + genesis, height, round_, step, target,
                                  root, votes, sum(weights[:count]),
                                  sum(weights[:signers]))

    for count in (1024, 1025, MAX_SET, MAX_SET + 1):
        add("validator_set", 10, count, obj(10, members(count)), count <= MAX_SET)
    # The heaviest signers come first, so this is the smallest signer count.
    need = 2 * sum(weights[:MAX_SET]) // 3 + 1
    smallest = next(n for n in range(1, MAX_SET + 1) if sum(weights[:n]) >= need)
    full = certificate(1440, 1, 2, value, MAX_SET, MAX_SET)
    for signers, raw in (
            (1024, certificate(1440, 1, 2, value, 1024, 1024)),
            (1025, certificate(1440, 1, 2, value, 1025, 1025)),
            (smallest, certificate(1440, 1, 2, value, MAX_SET, smallest)),
            (MAX_SET, full),
            (MAX_SET + 1, certificate(1440, 1, 2, value, MAX_SET + 1,
                                      MAX_SET + 1))):
        add("quorum_certificate", 8, signers, obj(8, raw), signers <= MAX_SET)

    # The largest proposal and artifact: the longest chain ID, a 1 MiB body and
    # two certificates signed by every possible member.
    signer = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    sender = pubkey(signer)
    transactions = []
    for n in range(250):
        lots = [bytes(30) + bytes([n + 1, j + 1])
                for j in range(124 if n < 128 else 123)]
        unsigned = obj(2, chain + genesis + u8(2) + sender + u64(n + 1) + u64(2)
                       + u64(1) + u64(1) + items(lots) + blob(b""))
        transactions.append(unsigned + signer.sign(h("SIGN/TX", unsigned)))
    records = [u8(tag) + bytes(64) + blob(bytes([tag]) * 32) for tag in (10, 9)]
    body = (items([tx[8:] for tx in transactions], structured=True) + items([])
            + items(records, structured=True))
    assert len(body) + 8 == 1048576
    # A nested receipt with E effects takes 88 + 32*E bytes. Fill the budget
    # with full receipts and give the last one what remains.
    budget = 4194304 - 262 - 8 - 569 - 2 * 1048576 - (len(body) + 8)
    effects = [256] * (budget // (88 + 32 * 256))
    effects.append((budget - len(effects) * (88 + 32 * 256) - 88) // 32)
    assert 0 <= effects[-1] < 256

    def receipts(shape: list[int]) -> list[bytes]:
        return [bytes([0x11]) * 32 + u64(1) + u64(1)
                + items([u64(0) * 3 + u64(i) for i in range(count)]) + value
                for count in shape]

    def container(rows_: list[bytes]) -> tuple[bytes, bytes]:
        root = h("VALSET", obj(10, members(MAX_SET)))
        rule_pair = u16(1) + bytes([0x91]) * 32
        head = b"".join((
            chain, genesis, u64(1441), rule_pair, rule_pair, u64(0), value,
            i64(1), keys[0][0], root, root, bytes([0x46]) * 32, u64(1),
            qc_hash(full), h("BODY", obj(4, body)), merkle("tx", transactions),
            merkle("receipt", [obj(5, row) for row in rows_]),
            merkle("evidence", []), bytes([0x62]) * 32, u32(len(body) + 8),
            u64(1)))
        assert len(head) == 564
        return head, certificate(1441, 0, 1, block_id(head), MAX_SET, MAX_SET)

    shape = receipts(effects)
    head, lock = container(shape)
    unsigned = obj(15, proposal_commitment(head, 1, keys[1][0], 0, lock))
    proposal = obj(7, nested(head) + nested(body) + u64(1) + keys[1][0]
                   + optional(nested(full)) + optional(u64(0))
                   + optional(nested(lock))
                   + keys[1][3].sign(h("SIGN/PROPOSAL", unsigned)))
    add("proposal", 7, MAX_SET, proposal, True)

    def artifact(rows_: list[bytes]) -> bytes:
        head, _ = container(rows_)
        final = certificate(1441, 1, 2, block_id(head), MAX_SET, MAX_SET)
        return obj(12, nested(head) + nested(body) + items(rows_, structured=True)
                   + optional(nested(full)) + nested(final))

    largest = artifact(shape)
    # Counted by effect IDs: one more passes the reserve for the certificates.
    add("finalized_artifact", 12, sum(effects), largest, True)
    extra = effects[:-1] + [effects[-1] + 1]
    add("finalized_artifact", 12, sum(extra), artifact(receipts(extra)), False)
    for count in (256, 257):
        add("receipt_effects", 5, count, obj(5, receipts([count])[0]),
            count <= 256)

    # One envelope must carry either object, alone or as a one-block range.
    envelopes = {}
    for kind, payload in ((8, proposal), (11, largest),
                          (13, u64(1) + u32(1) + nested(largest[8:]))):
        unsigned = obj(14, chain + genesis + u16(kind) + h("PEER", sender)
                       + u64(1) + i64(1) + u32(30) + blob(payload)
                       + h("NET-PAYLOAD", payload))
        add(f"envelope_{kind}", 14, 1,
            unsigned + signer.sign(h("SIGN/ENVELOPE", unsigned)), True)
        envelopes[kind] = len(unsigned) + 64

    # --- A state over 4 MiB, with two leaves larger than a page. ---------------
    lots = 30000
    owner = h("ACCOUNT", sender)
    root = h("VALSET", obj(10, members(MAX_SET)))
    total = sum(weights[:MAX_SET])
    state = sorted(
        u8(2) + blob(h("TEST-LIMIT-LOT", u32(n))) + blob(
            value + owner + u64(n + 1) + u64(1) + u8(5) + i64(0))
        for n in range(lots))
    state.append(u8(12) + blob(ZERO) + blob(root + u64(1441) + u64(total) + items(
        [row[0] + i128(n % 5 - 2) for n, row in enumerate(keys[:MAX_SET])],
        structured=True)))
    state.append(u8(13) + blob(ZERO) + blob(
        root + u64(1441) + u64(1) + u64(0) + u64(total) + items(
            [row[0] + u64(weight) + u64(0)
             for row, weight in zip(keys[:MAX_SET], weights)], structured=True)))
    hashes = [h("MERKLE-LEAF/state", u32(n) + leaf)
              for n, leaf in enumerate(state)]

    def complement(first: int, last: int) -> list[bytes]:
        def tree(low: int, high: int) -> bytes:
            if high - low == 1:
                return hashes[low]
            split = low + (1 << ((high - low - 1).bit_length() - 1))
            return h("MERKLE-NODE/state", tree(low, split) + tree(split, high))

        def walk(low: int, high: int) -> list[bytes]:
            if high <= first or last <= low:
                return [tree(low, high)]
            if high - low == 1:
                return []
            split = low + (1 << ((high - low - 1).bit_length() - 1))
            return walk(low, split) + walk(split, high)

        return walk(0, len(hashes))

    page_head = head[:-(32 + 4 + 8)] + merkle("state", state) + head[-12:]
    pages, first = [], 0
    while first < len(state):
        last, size = first + 1, len(state[first]) + 4
        while last < len(state) and size + len(state[last]) + 4 <= PAGE:
            size += len(state[last]) + 4
            last += 1
        raw = obj(13, nested(page_head) + u32(len(state)) + u32(first)
                  + items(state[first:last], structured=True)
                  + items(complement(first, last)))
        reader.top_level(raw)
        pages.append({"first": first, "count": last - first, "size": len(raw),
                      "sha256_hex": digest(raw)})
        first = last
    snapshot = [{"lots": lots, "leaves": len(state), "pages": len(pages),
                 "state_bytes": sum(len(leaf) + 4 for leaf in state),
                 "header_hex": obj(3, page_head).hex(),
                 "state_root_hex": merkle("state", state).hex()}]
    return {"limits": rows, "snapshot": snapshot, "snapshot_pages": pages}


def make_proposals() -> dict[str, object]:
    chain = Chain()
    return {
        "format": "nodo-v1-proposal-vectors-1",
        "note": "Published test keys and synthetic headers; never use these "
                "keys, and do not read them as executed chain state.",
        **proposal_cases(chain),
        "round_trace": round_trace(chain),
        **limits(chain),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true",
                        help="compare regenerated vectors with the committed file")
    args = parser.parse_args()
    vectors = make_proposals()
    content = json.dumps(vectors, indent=1) + "\n"
    counts = ", ".join(f"{len(value)} {name}" for name, value in vectors.items()
                       if isinstance(value, list))
    if args.check:
        if OUTPUT.read_text(encoding="utf-8") != content:
            raise SystemExit("v1 proposal vectors differ; regenerate them")
        print(f"V1 proposal vectors match: {counts}.")
    else:
        OUTPUT.write_text(content, encoding="utf-8", newline="\n")
        print(f"Wrote {OUTPUT}: {counts}.")


if __name__ == "__main__":
    main()
