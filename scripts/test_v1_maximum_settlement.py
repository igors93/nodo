"""Execute ADR 0009's joint maximum from a synthetic authenticated checkpoint.

The small funded genesis is real. Historical activity between genesis and
the checkpoint is a fixture, as in the other transition tests. Every step
of the settlement itself runs in both engines. Keys are public test keys.
"""

from copy import deepcopy
from struct import pack, unpack_from

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import v1_replay
import v1_transition
import verify_v1_vectors as wire
from v1_transition_cases import (
    CASH, DEPOSIT, EXACT, FEE, L, LOCKED, OPERATORS, OWNER, RULES, START,
    T, VID, ZERO, blob, checkpoint, h, hashes, lot_id, nested, prefix, proposal,
    tx, validator_entries,
)

COUNT = 9619
MINIMUM = 1_000_000_000
CHAIN = "s" * 64
HEIGHT = 80 * L
EPOCH = HEIGHT // L - 1
# A complete equal-stake cycle before HEIGHT. This earlier epoch has
# the same frozen membership and the same first-round proposer.
OFFENSE = HEIGHT - COUNT
TX_BYTES = 4373
BODY_BYTES = TX_BYTES + 64034
raw = bytes.fromhex


def signing_keys():
    keys = dict(zip(VID[:5], OPERATORS[:5], strict=True))
    for i in range(5, COUNT):
        key = Ed25519PrivateKey.from_private_bytes(raw(h("TEST-KEY", pack(">I", i))))
        keys[h("VALIDATOR", key.public_key().public_bytes_raw())] = key
    assert len(keys) == COUNT
    return keys


def parameter_bytes(data):
    return pack(">QQQIIQQQQQQQHQQQQQHHQ", *data["state"]["parameters"]["0"])


def funded_genesis():
    """Five initial operators leave room for the later stake in the allocation."""
    data = checkpoint()
    data["chain"] = CHAIN
    state = data["state"]
    p = state["parameters"]["0"]
    p[2:5] = MINIMUM, TX_BYTES, BODY_BYTES
    p[6] = TX_BYTES + 44124
    data["issuance"] = [[EPOCH, EPOCH, 37]]
    for i in range(5):
        state["lots"][LOCKED[i]][2] = MINIMUM
        state["active"][VID[i]][2] = MINIMUM
    cash = (COUNT - 5) * MINIMUM + MINIMUM // 2
    state["accounts"][OWNER[0]][1] += cash - state["lots"][CASH][2]
    state["lots"][CASH][2] = cash
    supply = sum(v[2] for v in state["lots"].values())
    state["supply"][0] = supply
    assert (supply + 37) // MINIMUM == COUNT
    genesis = (
        prefix(1) + blob(CHAIN.encode()) + pack(">q", START) + raw(RULES)
        + blob(parameter_bytes(data)) + blob(validator_entries(state["active"]))
        + pack(">I", len(state["accounts"]))
        + b"".join(raw(a[2]) for _, a in sorted(state["accounts"].items()))
        + nested([raw(lid + origin + owner) + pack(">QB", amount, status)
                  for lid, (origin, owner, amount, _, status, _) in state["lots"].items()])
        + nested([raw(pos + owner + vid) + pack(">I", 1) + raw(locked[0])
                  for pos, (owner, vid, locked, *_) in state["stakes"].items()])
        + nested([pack(">QQQ", *data["issuance"][0])])
    )
    data.update(genesis_bytes=genesis.hex(), genesis=h("GENESIS", genesis))
    wire.top_level(genesis, 1)
    return data


def approved_upgrade(data):
    """An approved proposal whose execution produces the long tag 8."""
    state = data["state"]
    action = pack(">HQ", 2, 85 * L + 1) + hashes(2)
    signed = tx(data, 11, proposal(4, action, 90), amount=100, sender=5,
                inputs=(DEPOSIT,), expiry=1, chain=CHAIN)
    pid = h("TXID", raw(signed))
    deposit = lot_id(pid, 0)
    state["lots"][DEPOSIT][4] = 5
    state["lots"][deposit] = [pid, OWNER[5], 100, 1, 1, 0]
    state["accounts"][OWNER[5]][0] += 1
    state["accounts"][OWNER[5]][1] -= FEE
    state["supply"][2] += FEE
    state["proposals"][pid] = [4, action.hex(), deposit, 1, 3, 90, 2]
    data["history"]["1"] = deepcopy(state["active"])
    for vid in VID[:4]:
        state["votes"][pid + vid] = [1, MINIMUM]
    return pid


def build_checkpoint():
    data = funded_genesis()
    initial = v1_transition.run(data)
    assert initial["error"] == "" and initial == v1_replay.run(data)
    state, block = data["state"], data["block"]
    block.update(height=HEIGHT, time=START + HEIGHT * T)
    pid = approved_upgrade(data)
    keys = signing_keys()
    lots, stakes, active = state["lots"], state["stakes"], state["active"]
    # Spend the large genesis lot to fund every new participant, all queued
    # releases, split inputs and the remaining change. Every ID is distinct.
    lots[CASH][4] = 5
    owner = OWNER[0]
    amount = lots[CASH][2]
    for vid, key in keys.items():
        if vid in active:
            continue
        public = key.public_key().public_bytes_raw().hex()
        origin = h("TEST-LOCK", raw(vid))
        pos, lid = h("POSITION", raw(origin)), lot_id(origin, 0)
        lots[lid] = [origin, owner, MINIMUM, 1, 2, 0]
        stakes[pos] = [owner, vid, [lid], [], 0, 0, 0]
        state["validators"][vid] = [owner, public, 2, 0, 0, 0, pos, ZERO, 0]
        active[vid] = [owner, public, MINIMUM]
        amount -= MINIMUM
    for i in range(128):
        origin = h("TEST-RELEASE", bytes([i]))
        pos, lid = h("POSITION", raw(origin)), lot_id(origin, 0)
        lots[lid] = [origin, owner, 1, 1, 2, 0]
        stakes[pos] = [owner, VID[5], [lid], [], 2, 1, EPOCH + 1]
        amount -= 1
    inputs = [EXACT]
    for i in range(127):
        origin = h("TEST-SPLIT", bytes([i]))
        lid = lot_id(origin, 0)
        inputs.append(lid)
        lots[lid] = [origin, owner, 1000, 1, 1, 0]
        amount -= 1000
    lots[lot_id(CASH, 1)] = [CASH, owner, amount, 1, 1, 0]
    state["accounts"][owner][1] -= (COUNT - 5) * MINIMUM + 128
    state["live"] = dict.fromkeys(active, L - 2)
    state["priority"] = dict.fromkeys(active, 0)
    data["history"][str((OFFENSE - 1) // L)] = deepcopy(active)
    payment = tx(data, 13, raw(pid), fee=100000, inputs=tuple(sorted(inputs)), chain=CHAIN)
    assert len(raw(payment)) == TX_BYTES
    block["transactions"] = [payment]
    block["evidence"] = make_proofs(data, keys)
    return data, keys


def header(data, height, creator, body_root, state_root):
    active = data["state"]["active"]
    set_root = raw(h("VALSET", prefix(10) + validator_entries(active)))
    rules = pack(">H", 1) + raw(RULES)
    return (
        prefix(3) + blob(CHAIN.encode()) + raw(data["genesis"]) + pack(">Q", height)
        + rules * 2 + pack(">Q", 0) + raw(h("TEST-PARENT"))
        + pack(">q", START + height * T) + raw(creator) + set_root * 2
        + raw(h("PARAMS", prefix(11) + parameter_bytes(data))) + pack(">Q", 1)
        + raw(h("TEST-PARENT-QC")) + body_root + raw(h("MERKLE-EMPTY/tx"))
        + raw(h("TEST-RECEIPTS")) + raw(h("MERKLE-EMPTY/evidence"))
        + state_root + pack(">IQ", 230, 2 * 1317 + 128 * COUNT)
    )


def make_proofs(data, keys):
    """Order 32 distinct conflict IDs. Charges still apply after stake exhaustion."""
    vid = min(keys)
    template = header(data, OFFENSE, vid, bytes(32), raw(h("TEST-STATE")))[8:]
    assert len(template) == 564
    body_at = len(template) - 5 * 32 - 12
    proofs = []
    for i in range(32):
        signed = []
        for j in (2 * i, 2 * i + 1):
            root = raw(h("TEST-BLOCK", bytes([j])))
            payload = template[:body_at] + root + template[body_at + 32:]
            msg = prefix(15) + blob(payload) + pack(">Q", 0) + raw(vid) + bytes(41)
            signed.append(msg + keys[vid].sign(raw(h("SIGN/PROPOSAL", msg))))
        pair = prefix(9) + bytes([2]) + b"".join(map(blob, sorted(signed)))
        assert len(pair) == 1459
        wire.top_level(pair, 9)
        proofs.append(dict(id=h("EVIDENCE", pair), kind=2, height=OFFENSE,
                           parent_time=START + T * (OFFENSE - 1), validator=vid,
                           size=len(pair), bytes=pair.hex()))
    return sorted(proofs, key=lambda proof: proof["id"])


def parent_bytes(data, keys, pre_root):
    """Build and independently authenticate the exact maximum PRECOMMIT QC."""
    height, stamp = HEIGHT - 1, data["block"]["time"] - T
    # Last winner of an equal-weight cycle. The preceding COUNT-1 winners
    # each have priority -MINIMUM. Debiting this winner leaves all zeros.
    active = data["state"]["active"]
    total = MINIMUM * COUNT
    assert len(active) == COUNT and all(row[2] == MINIMUM for row in active.values())
    previous = dict.fromkeys(active, -MINIMUM)
    previous[max(active)] += total
    scores = {vid: previous[vid] + row[2] for vid, row in active.items()}
    creator = min(scores, key=lambda vid: (-scores[vid], vid))
    assert creator == max(active)
    scores[creator] -= total
    assert scores == data["state"]["priority"]
    parent = header(data, height, creator, raw(h("TEST-PARENT-BODY")), pre_root)
    info = wire.top_level(parent, 3)
    target = (blob(CHAIN.encode()) + raw(data["genesis"]) + pack(">QQBB", height, 0, 2, 1)
              + raw(h("BLOCK", parent)))
    votes = []
    for vid, key in keys.items():
        fields = raw(vid) + pack(">q", stamp)
        votes.append(fields + key.sign(raw(h("SIGN/VOTE", prefix(6) + target + fields))))
    certificate = (prefix(8) + target + info["set_root"] + nested(votes)
                   + pack(">QQQ", total, total, 2 * total // 3 + 1))
    assert len(certificate) == 1039070
    qc = wire.top_level(certificate, 8)
    wire.value_certificate(info, qc, 2)
    signers = [v.hex() for v, _, _ in qc["votes"]]
    assert signers == sorted(active)
    for voter, timestamp, sig in qc["votes"]:
        assert timestamp == stamp
        public = Ed25519PublicKey.from_public_bytes(raw(active[voter.hex()][1]))
        public.verify(sig, wire.h("SIGN/VOTE", wire.vote_preimage(qc, voter, timestamp)))
    data["block"]["signers"] = signers
    return parent, certificate


def run_case():
    data, keys = build_checkpoint()
    pre_root = v1_transition.Block(data).root()
    parent, certificate = parent_bytes(data, keys, pre_root)
    result = v1_transition.run(data)
    assert result["error"] == "", result["error"]
    assert result["pre_root"] == pre_root.hex()
    replay = v1_replay.run(data)
    assert replay["error"] == "", replay["error"]
    assert result == replay, "independent settlement results differ"
    assert len(raw(result["body"])) == BODY_BYTES
    tags = [int(r[:2], 16) for r in result["records"]]
    assert tags == [1] * 32 + [8, 6] + [2] * 128 + [3, 10, 9]
    assert len(result["receipts"]) == 166
    tx_units = unpack_from(">Q", raw(result["receipts"][0]), 40)[0]
    assert tx_units == 36337
    assert result["units"] == tx_units + 164 * 1317 + 1450 + 128 * COUNT + 32 * 4019
    assert result["units"] == tx_units + 1577278
    fields = wire.validate_leaves(list(map(raw, result["leaves"])), raw(result["root"]))
    supply = data["state"]["supply"][0]
    assert fields[8, bytes(32)] == pack(">QQQQ", supply, 37, FEE + 100000, MINIMUM)
    assert unpack_from(">I", fields[12, bytes(32)], 48)[0] == COUNT - 1
    assert fields[12, bytes(32)][:32] == raw(result["next_set_root"])
    return data, keys, result, parent, certificate


if __name__ == "__main__":
    _, _, output, _, _ = run_case()
    print(f"Verified maximum settlement with {COUNT} signers, "
          f"{BODY_BYTES} body bytes and {output['units']} units.")
