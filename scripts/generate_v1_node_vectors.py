"""Generate the node integration chain with published, test-only Ed25519 keys.

Execute every height in two independent V1 references. Keep the first three
blocks and a checkpoint immediately before the second epoch transition.
Rejected blocks are signed and certified anew so neither a broken signature
nor a stale byte commitment can mask a missing admission or execution check.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import v1_replay
import v1_transition as state
from generate_v1_object_vectors import (
    ZERO, blob, h, i64, items, merkle, nested, obj, optional, proposal_commitment,
    quorum_certificate, signed, u8, u16, u32, u64,
)
from v1_transition_cases import (
    CASH, CONSENSUS, L, NEXT_RULES, OPERATORS, OWNER, START, T, VID, checkpoint,
    evidence, lot_id, tx,
)
from verify_v1_proposal_vectors import Fault, Height, authentic
from verify_v1_vectors import need, top_level, validate_leaves

OUTPUT = Path(__file__).resolve().parents[1] / "docs/spec/v1-node-vectors.json"
KEYS = {public.hex(): key for public, key in zip(CONSENSUS, OPERATORS, strict=True)}
BOUNDARY = 2 * L
KEEP = {1: "transfer", 2: "reproposal", 3: "rotate_key",
        BOUNDARY - 1: "checkpoint", BOUNDARY: "activate_key",
        BOUNDARY + 1: "old_key_evidence"}
raw = bytes.fromhex


def genesis(data):
    leaves = v1_replay.pre_leaves(data)
    initial = state.Block(data)
    root = initial.root()
    top_level(raw(data["genesis_bytes"]), 1)
    validate_leaves(list(map(raw, leaves)), root)
    return {
        "chain": data["chain"], "genesis_hex": data["genesis_bytes"],
        "genesis_hash": data["genesis"], "rules": data["rules"],
        "leaves": leaves, "state_root": root.hex(),
        "set_hex": state.validator_set(initial.old).hex(),
        "schedule_hex": initial.priority.hex(),
        "parameters_hex": state.parameters(initial.p).hex(),
    }


def votes(network, block, active, target, round_, step, *, expired=False):
    """Return a complete QC and the rotating validator's vote for gossip."""
    height, time = block["height"], block["time"]
    fields = network + u64(height) + u64(round_) + u8(step) + optional(target)
    entries = []
    for voter, (_, public, _) in sorted(active.items()):
        key = OPERATORS[0] if expired and voter == VID[0] else KEYS[public]
        payload, signature = signed(6, "SIGN/VOTE", fields + raw(voter) + i64(time), key)
        entries.append((raw(voter), time, signature))
        if voter == VID[0]:
            sample = obj(6, payload)
    total = state.total(active)
    qc = quorum_certificate(network, height, round_, step, target,
                            state.set_root(active), entries, total, total)
    return obj(8, qc), sample


def flip_last(value):
    return value[:-1] + u8(value[-1] ^ 1)


def certify(step, result, rounds, parent, fault=""):
    data, block, active = step.ctx, step.b, step.old
    height = step.height
    network = blob(data["chain"].encode("ascii")) + raw(data["genesis"])
    before, previous = raw(parent["header_hex"]), raw(parent["certificate_hex"])
    creation, creator, current, proposer = rounds
    frozen = state.validator_set(active)
    params = state.parameters(step.p)
    body = raw(result["body"])
    receipts = list(map(raw, result["receipts"]))
    root, rules = raw(result["root"]), raw(data["rules"])
    price = block["price"]
    next_version, next_rules = result["next_version"], raw(result["next_rules"])
    next_set, units = raw(result["next_set_root"]), result["units"]

    if fault == "forged_state":
        # A complete Merkle proof for a different account nonce. Its header
        # and QC are valid in isolation, but cannot anchor the accepted chain.
        leaves = list(map(raw, result["leaves"]))
        need(leaves[0][0] == 1, "first leaf is an account")
        leaves[0] = flip_last(leaves[0][:-40]) + leaves[0][-40:]
        root = merkle("state", leaves)
        receipts[-1] = receipts[-1][:-32] + root
    elif fault == "forged_receipt":
        receipts[0] = flip_last(receipts[0])
    elif fault == "forged_record":
        body = flip_last(body)
        record = flip_last(raw(result["records"][-1]))
        receipts[-1] = obj(5, h("RECORD", record) + receipts[-1][40:])
    elif fault == "forged_units":
        units += 1
    elif fault == "unscheduled_upgrade":
        next_version, next_rules = 2, raw(NEXT_RULES)
    elif fault == "forged_next_set":
        next_set = flip_last(next_set)
    elif fault == "unauthorized_creator":
        need(creator != proposer, "reproposal changes signer")
        creator = proposer
    elif fault == "wrong_rules":
        rules = next_rules = flip_last(rules)
    elif fault == "forged_price":
        price += 1
    elif fault == "forged_parent_qc":
        previous = flip_last(previous[:-24]) + previous[-24:]
    elif fault == "wrong_parent":
        # Fully authenticated PRECOMMITs on an alternate height-1 value.
        before = flip_last(before)
        other = top_level(before, 3)
        previous, _ = votes(network, other, active, other["id"], 0, 2)
    elif fault == "unauthorized_primary":
        # A fresh round-one value signed by the round-zero primary.
        creation, proposer = current, creator
    else:
        need(not fault, "unknown mutation")

    header = obj(3, b"".join((
        network, u64(height), u16(1), rules, u16(next_version), next_rules,
        u64(creation), h("BLOCK", before) if before else raw(data["genesis"]),
        i64(block["time"]), raw(creator), h("VALSET", frozen), next_set,
        h("PARAMS", params), u64(price), h("QC", previous) if previous else ZERO,
        h("BODY", body), raw(result["tx_root"]), merkle("receipt", receipts),
        raw(result["evidence_root"]), root, u32(len(body)), u64(units),
    )))
    target = h("BLOCK", header)
    final, precommit = votes(network, block, active, target, current, 2)
    pair = nested(header[8:]) + nested(body[8:])
    prior = optional(nested(previous[8:]) if previous else None)

    def artifact(qc):
        results = items([r[8:] for r in receipts], structured=True)
        return obj(12, pair + results + prior + nested(qc[8:]))

    finalized = artifact(final)
    need(top_level(finalized, 12)["height"] == height, "artifact height")
    row = {"header_hex": header.hex(), "certificate_hex": final.hex(),
           "set_hex": frozen.hex(), "state_root": root.hex()}
    # Every intervening block extends the previous header and commits to
    # its exact PRECOMMIT QC, even when omitted from the published sample.
    if height not in KEEP:
        return {**row, "artifact_hex": finalized.hex()}

    _, prevote = votes(network, block, active, target, current, 1)
    lock, original_prevote = b"", b""
    if current > creation:
        lock, original_prevote = votes(network, block, active, target, creation, 1)

    def proposal(key, round_=current, signer=proposer):
        locked = round_ > creation
        proof = optional(u64(creation) if locked else None)
        proof += optional(nested(lock[8:]) if locked else None)
        commitment = proposal_commitment(header[8:], round_, raw(signer),
                                         creation if locked else None,
                                         lock[8:] if locked else None)
        _, signature = signed(15, "SIGN/PROPOSAL", commitment, key)
        return obj(7, pair + u64(round_) + raw(signer) + prior + proof + signature)

    candidate = proposal(KEYS[active[proposer][1]])
    row.update(
        name=fault or KEEP[height], height=height, block_hash=target.hex(),
        body_hex=body.hex(), proposal_hex=candidate.hex(), artifact_hex=finalized.hex(),
        prevote_hex=prevote.hex(), precommit_hex=precommit.hex(),
        prevote_certificate_hex=lock.hex(), parent_certificate_hex=previous.hex(),
    )
    for value in (candidate, precommit, prevote):
        top_level(value)
    context = Height({
        "chain_id": data["chain"], "genesis_hash_hex": data["genesis"],
        "rule_set_hash_hex": data["rules"], "genesis_time": START,
        "parent_header_hex": parent["header_hex"], "parent_set_hex": parent["set_hex"],
        "active_set_hex": frozen.hex(), "parameters_hex": params.hex(),
        "schedule_hex": context_schedule(data),
    })
    need(authentic(top_level(final, 8), context.members, context.root), "final signatures")
    rejection = ""
    try:
        admission = context.admit(candidate)
        need(admission["block_id"] == target and admission["time"] == block["time"]
             and [v.hex() for v in admission["signers"]] == block["signers"], "admission")
    except Fault as error:
        rejection = str(error)
    expected = {"unauthorized_creator": "B_PROPOSER", "wrong_rules": "B_NETWORK",
                "forged_parent_qc": "B_QC", "wrong_parent": "B_PARENT",
                "unauthorized_primary": "B_PROPOSER"}
    need(rejection == expected.get(fault, ""), "unexpected pre-execution rejection")
    if not fault or fault == "forged_state":
        if not fault:
            leaves = list(map(raw, result["leaves"]))
        page = obj(13, nested(header[8:]) + u32(len(leaves)) + u32(0)
                   + items(leaves, structured=True) + items([]))
        top_level(page, 13)
        row["snapshot_hex"] = page.hex()
    if fault:
        return row
    if lock:
        primary = KEYS[active[creator][1]]
        original = proposal(primary, creation, creator)
        need(context.admit(original)["block_id"] == target, "reproposal identity")
        unauthorized = proposal(primary, current, creator)
        try:
            context.admit(unauthorized)
        except Fault as error:
            need(str(error) == "B_PROPOSER", "wrong outer signer rejection")
        else:
            raise ValueError("unauthorized reproposal admitted")
        row.update(creation_proposal_hex=original.hex(),
                   creation_prevote_hex=original_prevote.hex(),
                   unauthorized_proposal_hex=unauthorized.hex())
    row.update(
        leaves=result["leaves"], receipts=result["receipts"],
        next_set_hex=state.validator_set(step.s["active"]).hex(),
        next_schedule_hex=step.priority.hex(), schedule_hex=context_schedule(data),
        parameters_hex=params.hex(), parent_header_hex=before.hex(),
        transaction_hex=next(iter(block["transactions"]), ""),
        evidence_hex=block["evidence"][0]["bytes"] if block["evidence"] else "",
    )
    if height == 2 and not block["evidence"]:
        # Available for gossip here, but only the later proof is included.
        row["evidence_hex"] = evidence(data, 1)["bytes"]
    if height == BOUNDARY - 1:
        row["pre_leaves"] = v1_replay.pre_leaves(data)
    if height == BOUNDARY + 1:
        need(proposer == VID[0] and active[proposer][1] == CONSENSUS[6].hex(),
             "new consensus key is active")
        expired, vote = votes(network, block, active, target, current, 2, expired=True)
        need(not authentic(top_level(expired, 8), context.members, context.root),
             "old signature must fail even with the current set root and weights")
        row.update(stale_vote_hex=vote.hex(), stale_certificate_hex=expired.hex(),
                   stale_proposal_hex=proposal(OPERATORS[0]).hex(),
                   stale_artifact_hex=artifact(expired).hex())
    return row


def context_schedule(data):
    initial = data["state"]
    return state.vector(initial["active"], initial["priority"],
                        data["block"]["height"] - 1, L, False).hex()


def next_price(price, used, cap, floor):
    """ADR 0009 uses the parent's capacity and the child's fee floor."""
    target = cap // 2
    delta = price * abs(used - target) // (8 * target)
    candidate = price + max(1, delta) if used > target else price - delta
    return max(floor, min(candidate, 2**64 - 1))


def make_vectors(chain=None):
    data = checkpoint(issue=True)
    initial = genesis(data)
    parent = {**initial, "header_hex": "", "certificate_hex": ""}
    blocks, epoch, invalid = [], [], []
    change = CASH
    price = data["state"]["parameters"]["0"][8]
    for height in range(1, BOUNDARY + 2):
        active = data["state"]["active"]
        order = state.proposer_order(active, data["state"]["priority"])
        origin = order.index(VID[0]) if height == BOUNDARY + 1 else 0
        current = 1 if height == 2 else origin
        rounds = origin, order[origin], current, order[current]
        block = data["block"]
        block.update(height=height, time=START + height * T, price=price,
                     evidence=[], transactions=[])
        if height <= 3:
            kind, amount = (1, 500) if height < 3 else (10, 0)
            payload = raw(OWNER[height]) if height < 3 else raw(VID[0]) + CONSENSUS[6] + u64(2)
            message = tx(data, kind, payload, amount=amount, nonce=height, inputs=(change,))
            change = lot_id(h("TXID", raw(message)).hex(), 1)
            block["transactions"] = [message]
        if height == BOUNDARY:
            data["history"]["1"] = active
        if height == BOUNDARY + 1:
            block["evidence"] = [evidence(data, 1, offense=BOUNDARY - 1)]
        step = state.Block(data)
        result = step.apply(proposal=rounds)
        need(result["pre_root"] == parent["state_root"], f"height {height} parent")
        need(result == v1_replay.run(data, proposal=rounds), f"height {height} replay")
        if height == 2:
            for fault in ("forged_state", "forged_receipt", "forged_record",
                          "forged_units", "unscheduled_upgrade", "forged_next_set",
                          "unauthorized_creator", "wrong_rules", "forged_price",
                          "forged_parent_qc", "wrong_parent", "unauthorized_primary"):
                invalid.append(certify(step, result, rounds, parent, fault))
        parent = certify(step, result, rounds, parent)
        if chain is not None:
            chain.extend(blob(raw(parent["artifact_hex"])))
        if height in KEEP:
            (blocks if height <= 3 else epoch).append(parent)
        child = state.at(step.s["parameters"], height // L)
        price = next_price(price, result["units"], step.p[5], child[8])
        block["signers"] = sorted(active)
        data["state"] = step.s
    return {"format": "nodo-v1-node-vectors-1", "genesis": [initial],
            "blocks": blocks, "invalid": invalid, "checkpoint": epoch[:1],
            "epoch": epoch[1:]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--chain-dir", type=Path,
                        help="export genesis.bin and every u32-framed artifact in chain.bin")
    args = parser.parse_args()
    chain = bytearray() if args.chain_dir else None
    vectors = make_vectors(chain)
    content = json.dumps(vectors, indent=1) + "\n"
    if args.check:
        if OUTPUT.read_text(encoding="utf-8") != content:
            raise SystemExit("V1 node vectors differ, regenerate them")
        print(f"V1 node vectors match after {BOUNDARY + 1} heights in both references.")
    elif not args.chain_dir:
        OUTPUT.write_text(content, encoding="utf-8", newline="\n")
        print(f"Wrote {OUTPUT}")
    if args.chain_dir:
        args.chain_dir.mkdir(parents=True, exist_ok=True)
        (args.chain_dir / "genesis.bin").write_bytes(raw(vectors["genesis"][0]["genesis_hex"]))
        (args.chain_dir / "chain.bin").write_bytes(chain)
        print(f"Wrote genesis and {BOUNDARY + 1} finalized artifacts to {args.chain_dir}")


if __name__ == "__main__":
    main()
