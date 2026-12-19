#!/usr/bin/env python3
"""Independent pre/post migration examples for the development runtime."""

import argparse
import json
from generate_runtime_profile_vectors import (
    BLS12_381, ROOT, TIME, ProposalBLS, address, blob, h, i64, label, merkle,
    obj, optional, text, u8, u32, u64,
)

OUTPUT = ROOT / "docs/spec/governance-profile-vectors.json"
WEIGHT = 4_000_000
# The historical lifecycle requires ordered step IDs at the same height.
ID = label("proposal-49")
TERMS = b"".join(map(u64, [0, 1, 1, 2, 2, 3]))
KEY = "MINIMUM_FEE_RAW"


def sparse(entries):
    """Fold populated siblings up a depth-256 sparse tree."""
    empty = h("SMT-EMPTY", b"")
    nodes = {int.from_bytes(k, "big"): v for k, v in entries.items()}
    for _ in range(256):
        nodes = {p: h("SMT-NODE", nodes.get(p * 2, empty) + nodes.get(p * 2 + 1, empty))
                 for p in {k >> 1 for k in nodes}}
        empty = h("SMT-NODE", empty + empty)
    return nodes[0]


def balances(owner, spent):
    accounts = [(owner, 900), (u8(0) + text("treasury-protocol-account"), 100 - spent)]
    if spent:
        accounts.append((u8(0) + text("recipient"), spent))
    return sparse({h("SMT-KEY", account): h("SMT-LEAF/account", account + i64(value) + u64(0))
                   for account, value in accounts})


def proposal(kind, historical):
    recipient = u8(0) + text("recipient")
    if historical:
        parameter = kind == 0
        return obj(297, u8(kind) + text("Title") + text("Motion") + TERMS
                   + text(KEY if parameter else "") + text("500" if parameter else "")
                   + u64(3 if parameter else 0)
                   + (recipient + i64(25) if kind == 1 else u8(0) + text("") + i64(0)))
    actions = [u8(5) + u64(500) + u64(3), recipient + i64(25),
               h("GOVERNANCE-MOTION", b"Motion")]
    return obj(321, u8(kind) + TERMS + actions[kind])


def governance(outcome, historical, account):
    kind = [0, 0, 0, 2, 0, 0, 1, 1][outcome]
    payload = proposal(kind, historical)
    approved = outcome >= 3
    voted = outcome >= 2
    status = [1, 4, 3, 6, 5, 6, 5, 6][outcome]
    executed = {3: 2, 5: 3, 7: 5}.get(outcome, 0)
    tally = (ID + u64(WEIGHT if approved else 0) + u64(WEIGHT if outcome == 2 else 0)
             + u64(0) + u64(WEIGHT if voted else 0) + u64(WEIGHT)
             + u8(voted) + u8(approved)) if outcome else bytes(74)
    votes = u32(voted)
    if voted:
        votes += account + u8(not approved) + u64(WEIGHT) + u64(1) + i64(TIME) + label("vote")
    detail = [
        "", "Voting period ended without quorum.",
        "Voting period ended without approval threshold.", "Text proposal recorded on-chain.",
        "Parameter change queued for height 3", KEY + "=500",
        "Treasury spend approved; executable via governance execute at height 5 or later.",
        "Treasury spend executed to recipient amountRaw=25",
    ][outcome]
    record = (ID + account + blob(payload) + u64(1) + i64(TIME) + u64(1) + u64(1)
              + u64(WEIGHT) + u8(status) + blob(tally) + u64(2 if outcome else 0)
              + i64(TIME+1 if outcome else 0) + u64(executed)
              + i64(TIME+executed-1 if executed else 0)
              + (text(detail) if historical else u8(outcome))
              + u64(5 if kind == 1 else 0) + i64(100 if outcome == 7 else 0) + votes)
    parameter = ID + u8(5) + (text("") + text("500") if historical else u8(0) + u64(500))
    changes = b"".join(u32(outcome == which) +
                       (blob(parameter + u64(3) + i64(TIME+2 if which == 5 else 0))
                        if outcome == which else b"") for which in [5, 4])
    return obj(291 if historical else 320, changes + u32(1) + record), payload


def vectors():
    sk = ProposalBLS.KeyGen(label("NODO_BLS12381_TEST_KEY_SEED_V1|nodo-runtime-vector-0"),
                           b"NODO_BLS12381_KEYGEN_V1")
    public = ProposalBLS.SkToPk(sk)
    raw, owner = address(BLS12_381, public)
    account = u8(1) + raw
    key = h("SMT-KEY", account)
    registration = obj(272, account + u8(BLS12_381) + blob(public) + u64(1)
                       + text("runtime-vector") + i64(TIME-1) + blob(ProposalBLS.PopProve(sk)))
    entry = (u8(2) + i64(TIME-1) + u64(WEIGHT) + u64(0) + u64(0)
             + text(owner) + blob(registration))
    base = {
        "accounts": balances(account, 0),
        "validator_weights": sparse({key: h("SMT-LEAF/validator", account + u64(WEIGHT))}),
        "validators": obj(10, u32(1) + blob(entry)), "slashing": obj(292, u32(0)),
        "supply": obj(293, i64(1000)), "burns": obj(294, u32(0)),
    }
    rows = []
    for historical in (True, False):
        for code in range(8):
            state, payload = governance(code, historical, account)
            domains = dict(base, governance=state, staking=obj(290 if historical else 322, bytes(12)))
            if code == 7:
                domains["accounts"] = balances(account, 25)
            root = merkle("state-domain", [text(name) + blob(domains[name]) for name in sorted(domains)])
            header = obj(3, u64(5) + label("parent") + i64(TIME+4) + u32(1)
                         + label("records") + optional(root) + optional(label("receipts")))
            preimage = obj(318, blob(header) + bytes(158-len(header)) + label("genesis")
                           + raw + u64(1) + i64(TIME+5) + bytes(41))
            digest = h("SIGN/PROPOSAL", preimage)
            signature = ProposalBLS.Sign(sk, digest)
            if not ProposalBLS.Verify(public, digest, signature):
                raise ValueError("invalid proposal")
            bundle = obj(267, u32(1) + u8(3) + u8(BLS12_381) + blob(public) + blob(signature))
            rows.append(dict(profile=13 if historical else 14, outcome=code, owner=owner,
                             payload=payload.hex(), governance=state.hex(),
                             digest=h("GOVERNANCE-STATE", state).hex(),
                             account_root=domains["accounts"].hex(), state_root=root.hex(), preimage=preimage.hex(),
                             signed_header=(preimage+bundle).hex()))
    state = bytes.fromhex(rows[8]["governance"])
    rejected = [state + b"\0", state[:-1], state[:-21] + b"\xff" + state[-20:],
                state[:-21] + b"\x05" + state[-20:],
                obj(320, bytes.fromhex(rows[0]["governance"])[8:]),
                state[:-20] + u64(1) + state[-12:],  # spurious timelock
                state[:-12] + i64(1) + state[-4:],  # spurious treasury balance
                bytes.fromhex(rows[10]["governance"]).replace(
                    account + u8(1) + u64(WEIGHT), account + u8(0) + u64(WEIGHT))]
    return dict(context=[dict(registry=base["validators"].hex(), account_root=base["accounts"].hex(),
                              validator_root=base["validator_weights"].hex())],
                states=rows, rejected=[dict(governance=s.hex()) for s in rejected])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    encoded = (json.dumps(vectors(), indent=2) + "\n").encode()
    if parser.parse_args().check:
        if OUTPUT.read_text(encoding="utf-8") != encoded.decode("utf-8"):
            raise SystemExit("Governance vectors differ from independent encoding")
        print("Verified both profiles, 16 state roots and signed headers, 8 malformed states")
    else:
        OUTPUT.write_bytes(encoded)
