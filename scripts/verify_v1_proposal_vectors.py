"""Decide the published v1 proposal vectors with the standard library only.

This implements proposal admission, certificate authentication and BFT time
from docs/spec/protocol-v1.md section 5 and ADRs 0006, 0008 and 0012, on top of
the strict decoder in verify_v1_vectors.py. It shares no code with the vector
generator or the C++ node. It also compares the size limits that the
specification prints with the ones that this decoder enforces.
"""

from __future__ import annotations

import json
import re

import verify_v1_vectors as v1

SPEC = v1.SPEC
ORDER = ("ADMITTED", "CONTEXT", "B_ENCODING", "B_NETWORK", "B_PARENT",
         "B_HEIGHT", "B_SET", "B_PROPOSER", "B_QC", "B_TIME", "B_SIZE", "B_ROOT")


class Fault(Exception):
    """The first applicable block rejection code."""


def demand(condition: bool, code: str) -> None:
    if not condition:
        raise Fault(code)


def members_of(raw: bytes) -> dict[bytes, tuple[int, bytes]]:
    return {ident: (weight, key) for ident, weight, key, _ in v1.top_level(raw, 10)}


def verify_signature(domain: str, preimage: bytes, key: bytes,
                     signature: bytes, seen: dict = {}) -> bool:
    """Cases repeat certificates, and this Ed25519 verifier is slow."""
    entry = (domain, preimage, key, signature)
    if entry not in seen:
        seen[entry] = v1.verify_domain(*entry)
    return seen[entry]


def authentic(qc: dict, members: dict, root: bytes) -> bool:
    """Every claim of the certificate, recomputed from one historical set."""
    total = sum(weight for weight, _ in members.values())
    return (qc["set_root"] == root and qc["total"] == total
            and all(voter in members for voter, _, _ in qc["votes"])
            and qc["signed"] == sum(members[v][0] for v, _, _ in qc["votes"])
            and 3 * qc["signed"] > 2 * total
            and all(verify_signature(
                "SIGN/VOTE", v1.vote_preimage(qc, voter, time),
                members[voter][1], signature)
                for voter, time, signature in qc["votes"]))


def median_time(qc: dict, members: dict) -> int:
    seen = 0
    for time, weight in sorted((t, members[v][0]) for v, t, _ in qc["votes"]):
        seen += weight
        if 2 * seen >= qc["signed"]:
            return time
    raise AssertionError("a verified certificate has votes")


class Height:
    """Finalized history that a validator holds before one height."""

    def __init__(self, context: dict):
        x = bytes.fromhex
        self.chain, self.genesis = context["chain_id"], x(context["genesis_hash_hex"])
        self.rules = x(context["rule_set_hash_hex"])
        active, parameters = x(context["active_set_hex"]), x(context["parameters_hex"])
        self.members, self.root = members_of(active), v1.h("VALSET", active)
        v1.top_level(parameters, 11)
        self.parameter_root = v1.h("PARAMS", parameters)
        fields = v1.Reader(parameters[8:])
        self.length, self.spacing = fields.u64(), fields.u64()
        fields.take(8 + 4)
        self.block_bytes = fields.u32()

        schedule = x(context["schedule_hex"])
        v1.state_value(12, bytes(32), schedule)
        r = v1.Reader(schedule)
        root, last, total = r.id(), r.u64(), r.u64()
        self.priorities = {}
        for _ in range(r.u32()):
            entry = r.blob(48)
            self.priorities[entry[:32]] = int.from_bytes(
                entry[32:], "big", signed=True)
        r.end()
        credits = self.priorities.values()
        v1.need(root == self.root and self.priorities.keys() == self.members.keys()
                and total == sum(w for w, _ in self.members.values())
                and sum(credits) == 0 and max(credits) - min(credits) <= 2 * total + 1,
                "schedule")

        self.parent, self.height = None, 1
        self.parent_id, self.parent_time = self.genesis, context["genesis_time"]
        if context["parent_header_hex"]:
            raw, before = x(context["parent_header_hex"]), x(context["parent_set_hex"])
            parent = self.parent = v1.top_level(raw, 3)
            self.before, self.before_root = members_of(before), v1.h("VALSET", before)
            self.height = parent["height"] + 1
            self.parent_id, self.parent_time = parent["id"], parent["time"]
            v1.need(0 < parent["height"] < v1.U64_MAX and parent["chain"] == self.chain
                    and parent["genesis"] == self.genesis
                    and (parent["next_version"], parent["next_rules"]) == (1, self.rules)
                    and parent["set_root"] == self.before_root
                    and parent["next_set_root"] == self.root, "parent commitments")
            v1.need(parent["height"] % self.length == 0
                    or (parent["parameter_root"] == self.parameter_root
                        and self.before_root == self.root),
                    "parameters and validators change only at a boundary")
        else:
            v1.need(len(self.members) >= 4 and not any(credits), "genesis priorities")
        v1.need(last == self.height - 1, "schedule height")
        self.order = tuple(sorted(self.members, key=lambda m: (
            -(self.priorities[m] + self.members[m][0]), m)))

    def proposer(self, round_: int) -> bytes:
        return self.order[round_ % len(self.order)]

    def admit(self, raw: bytes) -> dict:
        try:
            v1.need(raw[:8] == v1.top(7, b"") and len(raw) <= v1.CAPS[7], "kind")
            p = v1.proposal_fields(raw[8:])
        except v1.Reject:
            raise Fault("B_ENCODING") from None
        head = p["header"]
        demand((head["chain"], head["genesis"], head["rules"])
               == (self.chain, self.genesis, self.rules), "B_NETWORK")
        demand(head["parent"] == self.parent_id, "B_PARENT")
        demand(head["height"] == self.height, "B_HEIGHT")
        demand((head["set_root"], head["parameter_root"])
               == (self.root, self.parameter_root), "B_SET")
        demand(p["proposer"] == self.proposer(p["round"])
               and head["proposer"] == self.proposer(head["round"])
               and verify_signature("SIGN/PROPOSAL", p["preimage"],
                                    self.members[p["proposer"]][1], p["signature"]),
               "B_PROPOSER")

        parent, lock = p["parent"], p["lock"]
        demand((parent is None) == (self.parent is None), "B_QC")
        if parent is not None:
            # Each signature counts by the weight and key of its own height.
            demand(parent["id"] == head["parent_qc"]
                   and v1.same_network(parent, head) and parent["step"] == 2
                   and parent["height"] == self.height - 1
                   and parent["block"] == self.parent_id
                   and parent["round"] >= self.parent["round"]
                   and authentic(parent, self.before, self.before_root), "B_QC")
        if lock is not None:
            demand(v1.same_network(lock, head) and lock["step"] == 1
                   and lock["height"] == self.height
                   and lock["round"] == p["valid_round"]
                   and lock["block"] == head["id"]
                   and authentic(lock, self.members, self.root), "B_QC")

        expected = self.parent_time + self.spacing
        if parent is not None:
            demand(min(t for _, t, _ in parent["votes"]) >= self.parent_time,
                   "B_TIME")
            expected = max(expected, median_time(parent, self.before))
        demand(head["time"] == expected < 2 ** 63, "B_TIME")
        demand(p["body"]["size"] <= self.block_bytes, "B_SIZE")
        try:
            v1.proposal(raw[8:])
        except v1.Reject:
            raise Fault("B_ROOT") from None
        return {"block_id": head["id"], "time": expected,
                "signers": [v for v, _, _ in parent["votes"]] if parent else []}


def check_history(heights: dict) -> None:
    """Independent closed form for these fixtures' equal-weight first epoch."""
    first, middle, edge = (heights[key] for key in
                           ("genesis_child", "epoch_interior", "epoch_start"))
    ids = sorted(first.members)
    n = len(ids)
    weights = {w for w, _ in first.members.values()}
    v1.check(len(weights) == 1 and first.members == middle.members
             == middle.before == edge.before, "unchanged first epoch")
    weight = weights.pop()
    for context in (middle, edge):
        parent = context.parent
        # Each primary moves to the back. Every complete cycle returns to zero.
        slot = (parent["height"] - 1 + parent["round"]) % n
        v1.check(parent["proposer"] == ids[slot], "scheduled parent creator")
    completed = (middle.height - 1) % n
    expected = {k: weight * (completed - n * (i < completed))
                for i, k in enumerate(ids)}
    v1.check(middle.priorities == expected, "interior priorities")
    v1.check(edge.height == first.length + 1 and first.length % n == 0,
             "the first epoch ends with a complete cycle")
    # The outgoing credits are all zero. A new ID receives -W_next and
    # survivors retain zero, so scaling is unnecessary in this fixture.
    following = sorted(edge.members)
    total = sum(w for w, _ in edge.members.values())
    entrants = edge.members.keys() - first.members.keys()
    delta, remainder = divmod(len(entrants) * total, len(following))
    expected = {k: delta + (i < remainder) - total * (k in entrants)
                for i, k in enumerate(following)}
    v1.check(edge.priorities == expected and edge.order[0] in first.members
             and edge.members[edge.order[0]][1] != first.members[edge.order[0]][1],
             "boundary priorities and rotated primary")


def check_proposals(vectors: dict) -> int:
    x = bytes.fromhex
    heights = {}
    for context in vectors["contexts"]:
        try:
            heights[context["name"]] = Height(context)
        except v1.Reject:
            heights[context["name"]] = None
        v1.check((heights[context["name"]] is not None) == bool(context["usable"]),
                 f"context {context['name']}")
    check_history(heights)
    for case in vectors["certificates"]:
        height, raw = heights[case["context"]], x(case["bytes_hex"])
        qc = v1.top_level(raw, 8)
        median = median_time(qc, height.before)
        v1.check(authentic(qc, height.before, height.before_root)
                 and qc["id"].hex() == case["qc_hash_hex"]
                 and [v.hex() for v, _, _ in qc["votes"]] == case["signers_hex"]
                 and median == case["median_time"]
                 and max(median, height.parent_time + height.spacing)
                 == case["child_time"], f"certificate {case['name']}")
    outcomes, values, retries = set(), set(), {}
    for case in vectors["proposals"]:
        raw, height = x(case["bytes_hex"]), heights[case["context"]]
        result = {"block_id": b"", "time": 0, "signers": []}
        outcome = "CONTEXT"
        if height is not None:
            try:
                result, outcome = height.admit(raw), "ADMITTED"
            except Fault as fault:
                outcome = str(fault)
        v1.check(outcome == case["outcome"],
                 f"{case['name']}: {outcome}, expected {case['outcome']}")
        v1.check(v1.accepts("top_level", raw) == bool(case["decodes"]),
                 f"object-level decision of {case['name']}")
        v1.check(result["block_id"].hex() == case["block_id_hex"]
                 and result["time"] == case["time"]
                 and [s.hex() for s in result["signers"]]
                 == case["parent_signers_hex"], f"result of {case['name']}")
        outcomes.add(outcome)
        if outcome == "ADMITTED" and case["context"] == "epoch_interior":
            values.add(result["block_id"])
        if outcome == "ADMITTED" and (case["name"] == "boundary_old_set"
                                      or case["name"].startswith("boundary_reproposal")):
            p = v1.top_level(raw, 7)
            retries[p["round"]] = (p["proposer"], p["block"])
    v1.check(outcomes == set(ORDER) - {"B_SIZE"}, "every outcome is exercised")
    v1.check(len(values) == len(vectors["certificates"]),
             "each parent certificate makes a distinct candidate")
    v1.check(retries.keys() == {0, 1, 6, v1.U64_MAX}
             and {p for p, _ in retries.values()} == heights["epoch_start"].members.keys()
             and len({value for _, value in retries.values()}) == 1,
             "one boundary value survives each distinct backup")
    check_attachments(vectors["prevote_attachments"], heights["epoch_start"])
    check_trace(vectors["round_trace"], heights["genesis_child"])
    return len(vectors["proposals"])


def check_attachments(cases: list[dict], height: Height) -> None:
    """Separate the signed authorization, the PREVOTE quorum and its applicability."""
    x = bytes.fromhex
    accepted = {"creation_round", "previous_round"}
    invalid_quorum = {"wrong_root", "previous_set", "retired_key",
                      "inflated_weight", "bad_vote_signature"}
    wrong_context = {"different_value", "different_parent", "different_parent_qc",
                     "wrong_height", "wrong_chain", "wrong_genesis", "precommit",
                     "nil", "different_round", "current_round", "before_creation"}
    names = {v["name"] for v in cases}
    v1.check(len(names) == len(cases) and names == accepted | invalid_quorum | wrong_context,
             "PREVOTE attachment cases")
    ids = set()
    for row in cases:
        name, raw = row["name"], x(row["bytes_hex"])
        p = v1.proposal_fields(raw[8:])
        qc, head = p["lock"], p["header"]
        proposer = height.proposer(p["round"])
        active, retired = height.members[proposer][1], height.before[proposer][1]
        v1.check(p["proposer"] == proposer and active != retired
                 and p["preimage"][-32:] == qc["id"]
                 and verify_signature("SIGN/PROPOSAL", p["preimage"], active, p["signature"])
                 and not verify_signature("SIGN/PROPOSAL", p["preimage"], retired, p["signature"]),
                 f"{name}: authorization commits to the actual QC after key rotation")
        v1.parent_certificate(head, p["parent"])
        v1.commitments(head, p["body"])
        v1.check(authentic(p["parent"], height.before, height.before_root)
                 and head["parent"] == height.parent_id
                 and authentic(qc, height.members, height.root)
                 == bool(row["active_quorum"]) == (name not in invalid_quorum),
                 f"{name}: independent certification by height")
        if name == "previous_set":
            v1.check(authentic(qc, height.before, height.before_root),
                     "previous set really signed the attached certificate")
        if name == "retired_key":
            voter, time, signature = next(v for v in qc["votes"] if v[0] == proposer)
            preimage = v1.vote_preimage(qc, voter, time)
            v1.check(verify_signature("SIGN/VOTE", preimage, retired, signature)
                     and not verify_signature("SIGN/VOTE", preimage, active, signature),
                     "the retired key really signed this vote at the new height")
        if row["other_header_hex"]:
            other = v1.top_level(x(row["other_header_hex"]), 3)
            v1.check(qc["block"] == other["id"] != head["id"], f"{name}: distinct target")
            if name in {"different_parent", "different_parent_qc"}:
                field = "parent" if name == "different_parent" else "parent_qc"
                v1.check({k for k in head if head[k] != other[k]} == {field, "id"},
                         f"{name}: only one parent commitment changed")
        try:
            height.admit(raw)
            outcome = "ADMITTED"
        except Fault as failure:
            outcome = str(failure)
        v1.check(outcome == row["outcome"] == ("ADMITTED" if name in accepted else "B_QC"),
                 f"{name}: attachment decision")

        # A detached proof can be checked without consulting a certificate,
        # body, or the set currently responsible for subsequent heights.
        encoded = x(row["evidence_hex"])
        evidence = v1.top_level(encoded, 9)
        v1.check(len(encoded) == 1459 and evidence["kind"] == 2
                 and evidence["id"] == x(row["evidence_id_hex"])
                 and p["preimage"] + p["signature"] in evidence["objects"],
                 f"{name}: signed attachment available as independent evidence")
        for signed in evidence["objects"]:
            entry = v1.top_level(signed, 15)
            value = entry["header"]
            v1.check(len(signed) == 721 and value["height"] == height.height
                     and value["chain"] == height.chain and value["genesis"] == height.genesis
                     and value["parent"] == height.parent_id and value["set_root"] == height.root
                     and value["proposer"] == height.proposer(value["round"])
                     and entry["proposer"] == height.proposer(entry["round"])
                     and verify_signature("SIGN/PROPOSAL", signed[:-64],
                                          height.members[entry["proposer"]][1], signed[-64:]),
                     f"{name}: historical verification of both detached headers")
        ids.add(evidence["id"])
    v1.check(len(ids) == len(cases), "each change to signed attachment bytes changes the proof")


def check_trace(trace: list[dict], genesis: Height) -> None:
    """One block ID survives both proposers and both certificate types."""
    valid = {}
    for step in trace:
        raw = bytes.fromhex(step["bytes_hex"])
        v1.check(v1.accepts("top_level", raw) == bool(step["valid"]),
                 f"trace {step['name']}")
        if step["valid"]:
            valid[step["name"]] = v1.top_level(raw, step["kind"])
            if step["name"] in ("new_value", "reproposal"):
                genesis.admit(raw)
    first, again = valid["new_value"], valid["reproposal"]
    prevotes, precommits = (valid["prevote_certificate"],
                            valid["precommit_certificate"])
    offense = valid["second_value_in_round"]
    target = first["block"]
    # With equal weights the round-one signer remains the next primary
    # because only the round-zero primary moves to the back.
    child = valid["child"]
    v1.check(child["round"] == child["header"]["round"] == 0
             and child["header"]["proposer"] == child["proposer"] == genesis.proposer(1)
             and verify_signature("SIGN/PROPOSAL", child["preimage"],
                                  genesis.members[child["proposer"]][1], child["signature"]),
             "the child debits only the original primary")
    v1.check({again["block"], prevotes["block"], precommits["block"],
              valid["child"]["header"]["parent"],
              bytes.fromhex(trace[0]["block_id_hex"])} == {target}
             and first["proposer"] != again["proposer"]
             and first["header"] == again["header"]
             and (first["round"], again["round"]) == (0, 1)
             and (prevotes["step"], prevotes["round"]) == (1, 0)
             and (precommits["step"], precommits["round"]) == (2, 1)
             and valid["child"]["parent"]["id"] == precommits["id"]
             and (offense["first"]["proposer"], offense["first"]["round"])
             == (again["proposer"], 1), "round trace keeps one value")


def check_limits(vectors: dict) -> None:
    """Sizes follow from the schemas, and the document prints the same ones."""
    chain = 4 + 64
    header = chain + 32 + 8 + 2 * 34 + 8 + 32 + 8 + 4 * 32 + 8 + 6 * 32 + 4 + 8
    v1.check(header == 564, "longest header")
    sizes = {(r["name"], r["count"]): r["size"] for r in vectors["limits"]}

    def certificate(signers: int) -> int:
        return 8 + chain + 32 + 8 + 8 + 1 + 33 + 32 + 4 + 108 * signers + 24

    def member_set(count: int) -> int:
        return 8 + 4 + 109 * count

    n = v1.MAX_SET
    v1.check(member_set(n) <= v1.CAPS[10] < member_set(n + 1)
             and certificate(n) <= v1.CAPS[8], "membership bound")
    qc = certificate(n) - 8
    proposal = (8 + 4 + header + 4 + v1.inner(4) + 8 + 32 + 2 * (5 + qc) + 9 + 64)
    envelope = 8 + chain + 32 + 2 + 32 + 8 + 8 + 4 + 4 + 32 + 64
    v1.check(sizes["proposal", n] == proposal
             and all(sizes["validator_set", k] == member_set(k)
                     for k in (1024, 1025, n, n + 1))
             and all(size == certificate(k) for (name, k), size in sizes.items()
                     if name == "quorum_certificate")
             and sizes["envelope_8", 1] == proposal + envelope, "derived sizes")
    artifacts = sorted((r["count"], r["size"], r["accepted"])
                       for r in vectors["limits"]
                       if r["name"] == "finalized_artifact")
    (effects, artifact, kept), (over, larger, dropped) = artifacts
    v1.check((kept, dropped) == (1, 0) and over == effects + 1
             and larger == artifact + 32, "artifact reserve boundary")
    v1.check(sizes["envelope_11", 1] == artifact + envelope
             and sizes["envelope_13", 1] == artifact + 8 + envelope
             <= v1.CAPS[14], "a range reply carries the largest artifact")
    accepted = {(r["name"], r["count"]) for r in vectors["limits"] if r["accepted"]}
    v1.check({("validator_set", 1025), ("validator_set", n),
              ("quorum_certificate", 1025), ("quorum_certificate", n),
              ("receipt_effects", 256)} <= accepted
             and not {("validator_set", n + 1), ("quorum_certificate", n + 1),
                      ("receipt_effects", 257)} & accepted, "boundary decisions")

    snapshot, pages = vectors["snapshot"][0], vectors["snapshot_pages"]
    v1.check(snapshot["state_bytes"] > 4194304 and len(pages) == snapshot["pages"]
             and [p["first"] for p in pages] == [
                 sum(q["count"] for q in pages[:i]) for i in range(len(pages))]
             and sum(p["count"] for p in pages) == snapshot["leaves"]
             and max(p["size"] for p in pages) <= v1.CAPS[13], "page sequence")


def check_documents() -> None:
    """ADR 0008 states the caps and schemas that the decoders enforce."""
    adr = " ".join((SPEC / "adr-0008-canonical-binary.md").read_text(
        encoding="utf-8").split())
    protocol = " ".join((SPEC / "protocol-v1.md").read_text(
        encoding="utf-8").split())
    table = dict((int(kind), int(cap.replace(",", "")))
                 for kind, cap in re.findall(
                     r"\| (\d+) [a-z ]+ \| ([\d,]+) \| [\d,]+ \|", adr))
    v1.check(table == v1.CAPS, f"cap table of ADR 0008: {table}")
    for schema in re.findall(r"\| (?:7|8|12|13|15) [a-zA-Z ]+ \| `([^`]+)` \|", adr):
        v1.check(schema in protocol, f"protocol v1 repeats the schema {schema}")
    for number in (v1.MAX_SET, v1.MAX_STATE_VALUE, v1.PAGE_BYTES,
                   v1.BODY_AND_RECEIPTS):
        v1.check(f"{number:,}" in adr, f"ADR 0008 states {number:,}")


def main() -> None:
    vectors = json.loads((SPEC / "v1-proposal-vectors.json").read_text(
        encoding="utf-8"))
    decided = check_proposals(vectors)
    check_limits(vectors)
    check_documents()
    print(f"Decided {decided} proposals in {len(vectors['contexts'])} contexts, "
          f"{len(vectors['certificates'])} parent certificates, "
          f"{len(vectors['prevote_attachments'])} PREVOTE attachments and proofs, "
          f"{len(vectors['round_trace'])} trace steps and "
          f"{len(vectors['limits'])} size limits.")


if __name__ == "__main__":
    main()
