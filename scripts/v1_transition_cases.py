"""Deterministic V1 transition inputs and hand-selected rejection codes.

The signing keys are public test material. Heights above one start at synthetic
checkpoints. Historical sets, times, QC participants and evidence identities
represent the authenticated inputs of the execution layer.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from copy import deepcopy
from struct import pack
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

Fixture = dict[str, Any]
raw = bytes.fromhex
ZERO = "00" * 32
DAY = 86400
L, T = 1440, 60
START = 1700000000
CHAIN = "transition-test"
FEE = 10000
PARAMS = [
    L,
    T,
    1000,
    262144,
    1048576,
    5000000,
    524288,
    1,
    1,
    100,
    1000,
    2,
    3333,
    2,
    28 * DAY,
    21 * DAY,
    14 * DAY,
    30,
    500,
    1000,
    28 * DAY,
]
PARAM_BYTES = pack(">QQQIIQQQQQQQHQQQQQHHQ", *PARAMS)
# Total 12000, strict quorum 8001, churn 3999. The largest stake needs
# rounding up when slashed and cannot exit within a single churn allowance.
WEIGHTS = (4001, 2999, 2000, 2000, 1000)


def h(domain: str, value: bytes = b"") -> str:
    return hashlib.sha256(
        b"NODO/V1/" + domain.encode("ascii") + b"\0" + value
    ).hexdigest()


def blob(data: bytes) -> bytes:
    return pack(">I", len(data)) + data


def nested(rows: list[bytes]) -> bytes:
    return pack(">I", len(rows)) + b"".join(blob(row) for row in sorted(rows))


def prefix(kind: int) -> bytes:
    return b"NODO" + pack(">HH", 1, kind)


def keys(offset: int) -> list[Ed25519PrivateKey]:
    return [
        Ed25519PrivateKey.from_private_bytes(bytes([offset + i]) * 32) for i in range(7)
    ]


SIGNERS, OPERATORS = keys(1), keys(21)
PUB = [key.public_key().public_bytes_raw() for key in SIGNERS]
CONSENSUS = [key.public_key().public_bytes_raw() for key in OPERATORS]
OWNER = [h("ACCOUNT", key) for key in PUB]
VID = [h("VALIDATOR", key) for key in CONSENSUS]
POS = [h("TEST-POSITION", raw(vid)) for vid in VID]
LOCKED = [h("TEST-LOCK", raw(vid)) for vid in VID]
CASH, EXACT, FUND, DEPOSIT, RESERVE, EXTRA = [
    h("TEST-LOT", bytes([i])) for i in range(6)
]
TREASURY = h("TREASURY")


def manifest(domain: str, version: int) -> bytes:
    return raw(h(domain, pack(">I", 1) + blob(b"fixture") + blob(bytes([version]))))


def hashes(version: int) -> bytes:
    return (
        manifest("RULE-BUNDLE", version) + manifest("RULE-VECTORS", version) + raw(ZERO)
    )


RULES = h("RULESET", pack(">H", 1) + hashes(1))
NEXT_RULES = h("RULESET", pack(">H", 2) + hashes(2))


def validator_entries(active: Fixture) -> bytes:
    return nested(
        [
            raw(vid + owner + key) + pack(">QB", weight, 2)
            for vid, (owner, key, weight) in active.items()
        ]
    )


def checkpoint(height: int = 1, *, issue: bool = False) -> Fixture:
    """Build a funded genesis, or an isolated continuation of that allocation."""
    accounts = {OWNER[i]: [0, 0, PUB[i].hex()] for i in range(6)}
    lots, stakes, validators, active = {}, {}, {}, {}

    def allocate(lot: str, owner: str, amount: int, status: int) -> None:
        lots[lot] = [h("TEST-ORIGIN", raw(lot)), owner, amount, 0, status, 0]
        if status == 1:
            accounts[owner][1] += amount

    for i, weight in enumerate(WEIGHTS):
        key = CONSENSUS[i].hex()
        allocate(LOCKED[i], OWNER[i], weight, 2)
        stakes[POS[i]] = [OWNER[i], VID[i], [LOCKED[i]], [], 0, 0, 0]
        validators[VID[i]] = [OWNER[i], key, 2, 0, 0, 0, POS[i], ZERO, 0]
        active[VID[i]] = [OWNER[i], key, weight]

    allocate(CASH, OWNER[0], 1000000, 1)
    allocate(EXACT, OWNER[0], FEE, 1)
    allocate(FUND, OWNER[5], 2 * FEE + 1500, 1)
    allocate(DEPOSIT, OWNER[5], FEE + 100, 1)
    allocate(RESERVE, TREASURY, 300, 4)
    allocate(EXTRA, TREASURY, 400, 4)
    supply = sum(lot[2] for lot in lots.values())
    issuance = [[1, 2, 37]] if issue else []

    # Bind each transaction to the complete corresponding kind-1 object.
    genesis = (
        prefix(1)
        + blob(CHAIN.encode())
        + pack(">q", START)
        + raw(RULES)
        + blob(PARAM_BYTES)
        + blob(validator_entries(active))
        + pack(">I", len(accounts))
        + b"".join(raw(accounts[a][2]) for a in sorted(accounts))
        + nested(
            [
                raw(lid + origin + owner) + pack(">QB", amount, status)
                for lid, (origin, owner, amount, _, status, _) in lots.items()
            ]
        )
        + nested(
            [
                raw(pid + owner + vid) + pack(">I", 1) + raw(locked[0])
                for pid, (owner, vid, locked, *_) in stakes.items()
            ]
        )
        + nested([pack(">QQQ", *row) for row in issuance])
    )

    observed = max(0, (height - 1) % L - 1)
    state = {
        "accounts": accounts,
        "lots": lots,
        "stakes": stakes,
        "validators": validators,
        "proposals": {},
        "votes": {},
        "spends": {},
        "supply": [supply, 0, 0, 0],
        "parameters": {"0": PARAMS.copy()},
        "evidence": {},
        "upgrades": {},
        "priority": dict.fromkeys(active, 0),
        "live": dict.fromkeys(active, observed),
        "active": active,
    }
    if height == 2:
        state["priority"] = dict(
            zip(VID[:5], (-7999, 2999, 2000, 2000, 1000), strict=True)
        )
    block = {
        "height": height,
        "time": START + height * T,
        "price": 1,
        "signers": sorted(active) if height > 1 else [],
        "transactions": [],
        "evidence": [],
    }
    return {
        "chain": CHAIN,
        "genesis": h("GENESIS", genesis),
        "genesis_bytes": genesis.hex(),
        "rules": RULES,
        "issuance": issuance,
        "state": state,
        "block": block,
        "history": {},
    }


def tx(
    f: Fixture,
    kind: int,
    payload: bytes = b"",
    *,
    amount: int = 0,
    sender: int = 0,
    fee: int = FEE,
    inputs: tuple[str, ...] = (CASH,),
    nonce: int = 1,
    expiry: int | None = None,
    chain: str = CHAIN,
) -> str:
    height = f["block"]["height"]
    message = (
        prefix(2)
        + blob(chain.encode())
        + raw(f["genesis"])
        + bytes([kind])
        + PUB[sender]
        + pack(
            ">QQQQI",
            nonce,
            height if expiry is None else expiry,
            amount,
            fee,
            len(inputs),
        )
        + b"".join(map(raw, inputs))
        + blob(payload)
    )
    return (message + SIGNERS[sender].sign(raw(h("SIGN/TX", message)))).hex()


def case(name: str, f: Fixture, *transactions: str, error: str = "") -> Fixture:
    data = deepcopy(f)
    data["block"]["transactions"] = list(transactions)
    return {"name": name, "input": data, "error": error}


def lot_id(txid: str, index: int) -> str:
    return h("LOT", raw(txid) + pack(">I", index))


def payments() -> Iterator[Fixture]:
    f = checkpoint()
    recipient = raw(OWNER[1])
    payment = tx(f, 1, recipient, amount=500)
    yield case("transfer", f, payment)
    yield case(
        "burn_all_inputs",
        f,
        tx(f, 2, amount=1000000, inputs=tuple(sorted((CASH, EXACT)))),
    )
    # 260 transaction bytes, 284 receipt bytes, six effects and two outputs.
    yield case("transfer_exact_fee", f, tx(f, 1, recipient, amount=500, fee=2849))
    yield case(
        "transfer_one_unit_short",
        f,
        tx(f, 1, recipient, amount=500, fee=2848),
        error="FEE",
    )

    # The unbound recipient spends its primary output. The original sender
    # then spends its change, exercising the odd-leaf transaction tree.
    send = tx(f, 1, raw(OWNER[6]), amount=20000)
    tid = h("TXID", raw(send))
    burn = tx(f, 2, amount=10000, sender=6, inputs=(lot_id(tid, 0),))
    resend = tx(f, 1, recipient, amount=1, inputs=(lot_id(tid, 1),), nonce=2)
    yield case("receive_before_key_binding", f, send)
    yield case("bind_recipient_and_spend_change", f, send, burn, resend)
    yield case(
        "rollback_second_bad_nonce",
        f,
        send,
        tx(f, 2, amount=1, inputs=(lot_id(tid, 1),)),
        error="NONCE",
    )
    yield case("rollback_repeated_transaction", f, payment, payment, error="DUPLICATE")

    # Multiple faults deliberately pin first-error precedence.
    yield case("trailing_bytes_before_auth", f, payment + "00", error="ENCODING")
    yield case(
        "unsorted_inputs",
        f,
        tx(f, 2, amount=1, inputs=tuple(sorted((CASH, EXACT), reverse=True))),
        error="ENCODING",
    )
    yield case(
        "input_limit_before_duplicate",
        f,
        tx(f, 2, amount=1, inputs=(CASH,) * 129),
        error="SIZE",
    )
    yield case(
        "foreign_network_before_type",
        f,
        tx(f, 1, recipient, chain="foreign"),
        error="NETWORK",
    )
    yield case("unknown_type", f, tx(f, 14), error="TYPE")
    yield case("burn_with_payload", f, tx(f, 2, b"x", amount=1), error="TYPE")
    yield case("bad_signature", f, payment[:-128] + "00" * 64, error="AUTH")
    yield case(
        "duplicate_input_before_height",
        f,
        tx(f, 2, amount=1, inputs=(CASH, CASH), expiry=0),
        error="DUPLICATE",
    )
    yield case(
        "expiry_before_nonce",
        f,
        tx(f, 2, amount=1, expiry=2 * L + 2, nonce=2),
        error="HEIGHT",
    )
    yield case("nonce_before_fee", f, tx(f, 2, amount=1, nonce=2, fee=0), error="NONCE")
    yield case("debit_overflow", f, tx(f, 2, amount=2**64 - 1), error="FEE")
    yield case(
        "fee_before_lot", f, tx(f, 2, amount=1, fee=1, inputs=(ZERO,)), error="FEE"
    )
    yield case(
        "transfer_foreign_input",
        f,
        tx(f, 1, recipient, amount=1, inputs=(FUND,)),
        error="LOT",
    )
    yield case(
        "burn_insufficient_named_lots",
        f,
        tx(f, 2, amount=1, inputs=(EXACT,)),
        error="BALANCE",
    )


def after_unlock(height: int, amount: int = 1001) -> Fixture:
    """Checkpoint after a partial unlock at the end of epoch one."""
    f = checkpoint(height)
    s = f["state"]
    s["lots"][LOCKED[0]][4] = 5
    origin = s["lots"][LOCKED[0]][0]
    seed = raw(POS[0]) + pack(">Q", 2 * L) + raw(LOCKED[0])
    pending, retained = [h("UNLOCK", seed + bytes([i])) for i in range(2)]
    remaining = WEIGHTS[0] - amount
    s["lots"][pending] = [origin, OWNER[0], amount, 2 * L, 3, START + 30 * DAY]
    s["lots"][retained] = [origin, OWNER[0], remaining, 2 * L, 2, 0]
    s["stakes"][POS[0]][2:4] = [[retained], [pending]]
    s["active"][VID[0]][2] = remaining
    return f


def staking() -> Iterator[Fixture]:
    f = checkpoint()
    deposit = tx(f, 3, raw(VID[5]), amount=1500, sender=5, inputs=(FUND,))
    tid = h("TXID", raw(deposit))
    pos = h("POSITION", raw(tid))
    register = tx(
        f, 7, CONSENSUS[5] + raw(pos), nonce=2, sender=5, inputs=(lot_id(tid, 1),)
    )
    yield case("stake_deposit", f, deposit)
    yield case("register_new_position", f, deposit, register)
    cancel = tx(f, 8, raw(VID[5]), sender=5, inputs=(DEPOSIT,), nonce=3)
    yield case("cancel_pending_registration", f, deposit, register, cancel)
    unbound = tx(
        f, 4, raw(pos), amount=1500, nonce=2, sender=5, inputs=(lot_id(tid, 1),)
    )
    yield case("unlock_unregistered_position", f, deposit, unbound)
    yield case(
        "deposit_registered_id",
        f,
        tx(f, 3, raw(VID[0]), amount=1000),
        error="STAKE_STATE",
    )
    yield case("stake_unlock", f, tx(f, 4, raw(POS[0]), amount=1001))
    yield case(
        "unlock_below_minimum",
        f,
        tx(f, 4, raw(POS[0]), amount=3002),
        error="STAKE_STATE",
    )
    yield case("stake_top_up", f, tx(f, 6, raw(POS[0]), amount=201))
    yield case(
        "top_up_foreign_position",
        f,
        tx(f, 6, raw(POS[1]), amount=201),
        error="STAKE_OWNER",
    )
    yield case(
        "register_duplicate_key",
        f,
        tx(f, 7, CONSENSUS[0] + raw(POS[0])),
        error="VALIDATOR_KEY",
    )
    yield case("exit_request", f, tx(f, 8, raw(VID[0])))
    yield case(
        "exit_foreign_validator", f, tx(f, 8, raw(VID[1])), error="VALIDATOR_STATE"
    )

    def rotate(key: bytes, epoch: int = 2) -> str:
        return tx(f, 10, raw(VID[0]) + key + pack(">Q", epoch))

    yield case("rotate", f, rotate(CONSENSUS[6]))
    yield case(
        "exit_cancels_rotation",
        f,
        rotate(CONSENSUS[6]),
        tx(f, 8, raw(VID[0]), inputs=(EXACT,), nonce=2),
    )
    yield case("rotate_too_soon", f, rotate(CONSENSUS[6], 1), error="VALIDATOR_STATE")
    for name, key in (
        ("zero", raw(ZERO)),
        ("identity", b"\x01" + bytes(31)),
        ("in_use", CONSENSUS[1]),
    ):
        yield case("rotate_key_" + name, f, rotate(key), error="VALIDATOR_KEY")

    f = after_unlock(30 * L)
    yield case("withdraw_partial_at_deadline", f, tx(f, 5, raw(POS[0]), amount=700))
    yield case("withdraw_all_at_deadline", f, tx(f, 5, raw(POS[0]), amount=1001))
    f = after_unlock(30 * L - 1)
    yield case(
        "withdraw_immature", f, tx(f, 5, raw(POS[0]), amount=700), error="STAKE_STATE"
    )

    f = after_unlock(4 * L + 1)
    s = f["state"]
    # QC inactivity suspension at height 3*L, with four validators left.
    for table in ("active", "priority", "live"):
        del s[table][VID[0]]
    s["validators"][VID[0]][2] = 4
    s["validators"][VID[0]][5] = START + 4 * DAY
    f["block"]["signers"] = sorted(s["active"])
    unjail = tx(f, 9, raw(VID[0]))
    yield case("unjail_after_deadline", f, unjail)
    s["validators"][VID[0]][5] = f["block"]["time"] + 1
    yield case("unjail_early", f, unjail, error="VALIDATOR_STATE")


def proposal(kind: int, action: bytes, expiry: int = 15) -> bytes:
    return (
        bytes([kind]) + raw(h("TEST-TITLE", action)) + blob(action) + pack(">Q", expiry)
    )


def previous_proposal(
    f: Fixture,
    kind: int,
    action: bytes,
    *,
    opened: int = 1,
    decision: int = 1,
    choices: tuple[int, ...] = (),
) -> str:
    """Fund an earlier proposal from its author's own named inputs."""
    s = f["state"]
    author = s["accounts"][OWNER[5]]
    source = (DEPOSIT, FUND)[author[0]]
    author[0] += 1
    created = (opened - 1) * L + 1
    signed = tx(
        f,
        11,
        proposal(kind, action),
        amount=100,
        sender=5,
        inputs=(source,),
        nonce=author[0],
        expiry=created,
    )
    pid = h("TXID", raw(signed))
    deposit = lot_id(pid, 0)
    s["lots"][source][4] = 5
    s["supply"][2] += FEE
    change = s["lots"][source][2] - FEE - 100
    if change:
        s["lots"][lot_id(pid, 1)] = [pid, OWNER[5], change, created, 1, 0]
    escrowed = decision == 1
    author[1] -= FEE + (100 if escrowed else 0)
    s["lots"][deposit] = [pid, OWNER[5], 100, created, 7 if escrowed else 1, 0]
    s["proposals"][pid] = [
        kind,
        action.hex(),
        deposit,
        opened,
        opened + 2,
        15,
        decision,
    ]
    snapshot = f["history"].setdefault(str(opened), deepcopy(s["active"]))
    if not escrowed:
        choices = (1, 1, 1)
    for i, choice in enumerate(choices):
        if choice:
            s["votes"][pid + VID[i]] = [choice, snapshot[VID[i]][2]]
    return pid


def governance() -> Iterator[Fixture]:
    f = checkpoint()
    text = proposal(3, b"")
    yield case("propose_text", f, tx(f, 11, text, amount=100))
    for name, kind, data in (
        ("parameter", 1, pack(">BQQ", 2, 3, 7)),
        ("treasury", 2, raw(OWNER[4]) + pack(">Q", 500)),
        ("upgrade", 4, pack(">HQ", 2, 12 * L + 1) + hashes(2)),
    ):
        yield case("propose_" + name, f, tx(f, 11, proposal(kind, data), amount=100))
    yield case(
        "proposal_zero_spend_cap",
        f,
        tx(f, 11, proposal(1, pack(">BQQ", 7, 0, 7)), amount=100),
        error="PROPOSAL",
    )
    yield case("proposal_low_deposit", f, tx(f, 11, text, amount=99), error="PROPOSAL")
    yield case(
        "proposal_text_with_action",
        f,
        tx(f, 11, proposal(3, b"x"), amount=100),
        error="TYPE",
    )
    yield case(
        "proposal_fee_floor_zero",
        f,
        tx(f, 11, proposal(1, pack(">BQQ", 2, 0, 7)), amount=100),
        error="PROPOSAL",
    )

    # The voter's weight fell from 4001 to 3000 after opening.
    f = after_unlock(2 * L + 1)
    f["history"]["1"] = checkpoint()["state"]["active"]
    pid = previous_proposal(f, 3, b"")
    vote = tx(f, 12, raw(pid + "01" + VID[0]))
    yield case("vote_snapshot_weight", f, vote)
    f["state"]["validators"][VID[0]][1] = CONSENSUS[6].hex()
    f["state"]["active"][VID[0]][1] = CONSENSUS[6].hex()
    yield case("vote_after_consensus_key_rotation", f, vote)
    f["state"]["votes"][pid + VID[0]] = [2, 4001]
    yield case("vote_no_replacement", f, vote, error="VOTE")

    for name, choices in (
        ("quorum_exact_two_thirds", (1, 1, 0, 0, 1)),
        ("approval_exact_two_thirds", (1, 1, 2, 2, 1)),
        ("abstain_counts_for_quorum", (1, 1, 3)),
    ):
        f = checkpoint(3 * L + 1)
        previous_proposal(f, 3, b"", choices=choices)
        yield case(name, f)

    f = checkpoint(3 * L + 1)
    pid = previous_proposal(f, 3, b"", choices=(1, 1, 1))
    previous_proposal(f, 2, raw(OWNER[1]) + pack(">Q", 500), choices=(1, 1))
    yield case("approve_and_reject_by_proposal_id", f)
    f["state"]["votes"][pid + VID[0]][1] -= 1
    yield case("stale_snapshot_weight", f, error="SUPPLY")

    f = checkpoint(3 * L + 1)
    pid = previous_proposal(f, 3, b"")
    yield case(
        "vote_closed_before_decision",
        f,
        tx(f, 12, raw(pid + "01" + VID[0])),
        error="VOTE",
    )
    f = checkpoint(15 * L + 1)
    previous_proposal(f, 3, b"", decision=2)
    yield case("proposal_expiry", f)

    spend = raw(OWNER[1]) + pack(">Q", 500)
    f = checkpoint(5 * L)
    pid = previous_proposal(f, 2, spend, decision=2)
    yield case("execution_timelock", f, tx(f, 13, raw(pid)), error="DECISION")
    f = checkpoint(5 * L + 1)
    pid = previous_proposal(f, 2, spend, decision=2)
    execute = tx(f, 13, raw(pid), inputs=(EXACT,))
    yield case("treasury_two_inputs_change", f, execute)
    yield case(
        "execute_twice", f, execute, tx(f, 13, raw(pid), nonce=2), error="DECISION"
    )
    second = previous_proposal(f, 2, raw(OWNER[2]) + pack(">Q", 200), decision=2)
    both = (execute, tx(f, 13, raw(second), nonce=2))
    yield case("treasury_spend_prior_change", f, *both)
    cap = PARAMS.copy()
    cap[10] = 699
    f["state"]["parameters"]["5"] = cap
    yield case("treasury_cumulative_cap", f, *both, error="TREASURY")
    f = checkpoint(5 * L + 1)
    pid = previous_proposal(f, 2, raw(OWNER[1]) + pack(">Q", 701), decision=2)
    yield case(
        "treasury_insufficient_reserves", f, tx(f, 13, raw(pid)), error="TREASURY"
    )

    f = checkpoint(5 * L + 1)
    param = previous_proposal(f, 1, pack(">BQQ", 2, 3, 7), decision=2)
    execute = tx(f, 13, raw(param), inputs=(EXACT,))
    yield case("schedule_fee_floor", f, execute)
    second = previous_proposal(f, 2, spend, decision=2)
    yield case("parameter_then_treasury", f, execute, tx(f, 13, raw(second), nonce=2))
    f = checkpoint(6 * L + 1)
    param = previous_proposal(f, 1, pack(">BQQ", 2, 3, 7), decision=2)
    yield case("late_parameter_execution", f, tx(f, 13, raw(param)), error="DECISION")


def upgrades() -> Iterator[Fixture]:
    activation = 12 * L + 1
    action = pack(">HQ", 2, activation) + hashes(2)
    f = checkpoint(5 * L + 1)
    pid = previous_proposal(f, 4, action, decision=2)
    yield case("schedule_upgrade", f, tx(f, 13, raw(pid)))
    f = checkpoint(8 * L + 1)
    pid = previous_proposal(f, 4, action, decision=2)
    yield case("upgrade_insufficient_notice", f, tx(f, 13, raw(pid)), error="DECISION")

    def pending(height: int) -> Fixture:
        data = checkpoint(height)
        previous_proposal(data, 4, action, decision=4)
        data["state"]["upgrades"][str(activation)] = [
            1,
            2,
            RULES,
            NEXT_RULES,
            hashes(2)[:32].hex(),
            hashes(2)[32:64].hex(),
            ZERO,
            1,
        ]
        return data

    cancel = pack(">Q", activation) + raw(NEXT_RULES)
    f = pending(5 * L + 2)
    yield case("propose_upgrade_cancel", f, tx(f, 11, proposal(5, cancel), amount=100))
    yield case(
        "propose_cancel_wrong_rules",
        f,
        tx(f, 11, proposal(5, pack(">Q", activation) + raw(RULES)), amount=100),
        error="PROPOSAL",
    )
    f = pending(10 * L + 1)
    pid = previous_proposal(f, 5, cancel, opened=6, decision=2)
    yield case("cancel_pending_upgrade", f, tx(f, 13, raw(pid)))
    f = pending(activation - 1)
    pid = previous_proposal(f, 5, cancel, opened=6, decision=2)
    yield case("cancel_after_cutoff", f, tx(f, 13, raw(pid)), error="DECISION")
    yield case("upgrade_last_old_height", f)
    f = pending(activation)
    yield case("unsupported_activation", f, error="NETWORK")
    f["state"]["upgrades"][str(activation)][7] = 3
    previous_proposal(f, 5, cancel, opened=6, decision=4)
    yield case("canceled_activation", f)


def evidence(f: Fixture, kind: int, offense: int = 1) -> Fixture:
    """Sign both halves of a real equivocation by the first primary."""
    epoch = (offense - 1) // L
    previous = checkpoint() if not epoch else f
    active = f["history"].setdefault(str(epoch), deepcopy(previous["state"]["active"]))
    network = blob(CHAIN.encode()) + raw(f["genesis"])
    timestamp = START + T * offense
    set_root = raw(h("VALSET", prefix(10) + validator_entries(active)))
    param_root = raw(h("PARAMS", prefix(11) + PARAM_BYTES))

    def sign(block: str) -> bytes:
        if kind == 1:
            data = (
                prefix(6)
                + network
                + pack(">QQBB", offense, 0, 1, 1)
                + raw(block + VID[0])
                + pack(">q", timestamp)
            )
            domain = "SIGN/VOTE"
        else:
            # At height one the primary has weight 4001. Conflicting
            # commitments suffice without transporting either proposed body.
            rules = pack(">H", 1) + raw(RULES)
            header = (
                network
                + pack(">Q", 1)
                + rules
                + rules
                + pack(">Q", 0)
                + raw(f["genesis"])
                + pack(">q", timestamp)
                + raw(VID[0])
                + set_root * 2
                + param_root
                + pack(">Q", 1)
                + raw(ZERO)
                + raw(block)
                + raw(h("MERKLE-EMPTY/tx"))
                + raw(h("TEST-RECEIPTS"))
                + raw(h("MERKLE-EMPTY/evidence"))
                + raw(h("TEST-STATE"))
                + pack(">IQ", 230, 3274)
            )
            data = prefix(15) + blob(header) + bytes(564 - len(header))
            data += pack(">Q", 0) + raw(VID[0]) + bytes(41)
            domain = "SIGN/PROPOSAL"
        return data + OPERATORS[0].sign(raw(h(domain, data)))

    objects = sorted(sign(h("TEST-BLOCK", bytes([i]))) for i in (0, 1))
    proof = prefix(9) + bytes([kind]) + b"".join(map(blob, objects))
    return {
        "id": h("EVIDENCE", proof),
        "kind": kind,
        "height": offense,
        "parent_time": timestamp - T,
        "validator": VID[0],
        "size": len(proof),
        "bytes": proof.hex(),
    }


def slashing() -> Iterator[Fixture]:
    f = checkpoint(2)
    vote = evidence(f, 1)
    f["block"]["evidence"] = [vote]
    yield case("double_vote_ceil_partial", f)
    yield case("evidence_cancels_exit", f, tx(f, 8, raw(VID[0])))
    yield case("evidence_cancels_unlock", f, tx(f, 4, raw(POS[0]), amount=1001))
    f["block"]["evidence"] = sorted([vote, evidence(f, 2)], key=lambda item: item["id"])
    yield case("two_offenses_one_validator", f)
    f["block"]["evidence"] = [vote, vote]
    yield case("duplicate_evidence", f, error="DUPLICATE")
    f = checkpoint(L)
    f["block"]["evidence"] = [evidence(f, 2)]
    yield case("double_proposal_forced_removal", f)
    f = checkpoint(L + 1)
    # Earlier evidence at height two removed the signer at the boundary.
    s = f["state"]
    eid = vote["id"]
    s["evidence"][eid] = [2, VID[0], 201]
    s["validators"][VID[0]][2] = 4
    s["validators"][VID[0]][5] = START + 2 * T + 28 * DAY
    for table in ("active", "priority", "live"):
        del s[table][VID[0]]
    s["lots"][LOCKED[0]][4] = 5
    kept = h("SLASH", raw(eid + LOCKED[0]))
    s["lots"][kept] = [s["lots"][LOCKED[0]][0], OWNER[0], 3800, 2, 2, 0]
    s["stakes"][POS[0]][2] = [kept]
    s["supply"][3] = 201
    f["block"]["evidence"] = [evidence(f, 1)]
    yield case("replay_settled_evidence", f, error="DUPLICATE")
    # The first lot in the sorted union is already unbonding. Consume it
    # entirely, then take the remaining 101 units from the locked lot.
    f = after_unlock(3 * L, amount=100)
    f["block"]["evidence"] = [evidence(f, 1)]
    yield case("slash_across_unbonding_and_locked", f)
    f = after_unlock(30 * L)
    f["block"]["evidence"] = [evidence(f, 1, offense=10 * L)]
    yield case(
        "withdraw_held_by_evidence",
        f,
        tx(f, 5, raw(POS[0]), amount=700),
        error="STAKE_STATE",
    )
    f = checkpoint(21 * L)
    f["block"]["evidence"] = [evidence(f, 1)]
    yield case("evidence_age_inclusive", f)
    f = checkpoint(21 * L + 1)
    f["block"]["evidence"] = [evidence(f, 1)]
    yield case("stale_evidence", f, error="HEIGHT")


def pending_registration(f: Fixture) -> None:
    """Checkpoint after the deposit and registration in register_new_position."""
    s = f["state"]
    signed = tx(f, 3, raw(VID[5]), amount=1500, sender=5, inputs=(FUND,), expiry=1)
    tid = h("TXID", raw(signed))
    pos = h("POSITION", raw(tid))
    stake, change = lot_id(tid, 0), lot_id(tid, 1)
    s["lots"][FUND][4] = 5
    s["lots"][stake] = [tid, OWNER[5], 1500, 1, 2, 0]
    s["lots"][change] = [tid, OWNER[5], FEE, 1, 5, 0]
    s["accounts"][OWNER[5]][:2] = [2, FEE + 100]
    s["supply"][2] += 2 * FEE
    s["stakes"][pos] = [OWNER[5], VID[5], [stake], [], 2, 0, 0]
    s["validators"][VID[5]] = [OWNER[5], CONSENSUS[5].hex(), 1, 2, 0, 0, pos, ZERO, 0]


def boundaries() -> Iterator[Fixture]:
    f = checkpoint(L, issue=True)
    yield case("epoch_zero_no_mint", f)
    # ID order chooses the first of two missing signers. The other must
    # remain to preserve at least four validators.
    f["state"]["live"][VID[2]] = f["state"]["live"][VID[4]] = 0
    f["block"]["signers"] = sorted(set(VID[:5]) - {VID[2], VID[4]})
    yield case("inactivity_suspension_and_deferral", f)

    f = checkpoint(L)
    f["state"]["live"][VID[1]] = 1079
    yield case("last_qc_avoids_suspension", f)
    f["block"]["signers"].remove(VID[1])
    yield case("last_qc_missing_suspension", f)

    f = checkpoint(2 * L, issue=True)
    f["state"]["stakes"][POS[0]][5:] = [1001, 2]
    f["state"]["validators"][VID[1]][7:] = [CONSENSUS[6].hex(), 2]
    yield case("issuance_unlock_and_rotation", f)
    overflow = deepcopy(f)
    overflow["block"]["time"] = 2**63 - 28 * DAY
    yield case("unbond_deadline_overflow_rolls_back_issuance", overflow, error="HEIGHT")
    f["block"]["evidence"] = [evidence(f, 1)]
    yield case(
        "slash_before_issuance_and_rotation", f, tx(f, 1, raw(OWNER[1]), amount=5)
    )
    f = checkpoint(2 * L)
    f["state"]["validators"][VID[2]][2:5] = [3, 0, 2]
    yield case("exit_full_unbond", f)
    f["state"]["stakes"][POS[0]][5:] = [3001, 2]
    yield case("churn_limited_unlock_remainder", f)
    f = checkpoint(2 * L)
    pending_registration(f)
    yield case("admit_and_rebase", f)
    f["state"]["validators"][VID[0]][2:5] = [3, 0, 2]
    yield case("partial_exit_defers_admission", f)
    f = checkpoint(2 * L)
    pending_registration(f)
    del f["state"]["validators"][VID[5]]
    pos = next(
        position for position in f["state"]["stakes"].values() if position[1] == VID[5]
    )
    pos[5:] = [1500, 2]
    yield case("release_unregistered_position", f)

    for height, name in ((L, "top_up_waits"), (2 * L, "top_up_partial_churn")):
        f = checkpoint(height)
        s = f["state"]
        signed = tx(f, 6, raw(POS[0]), amount=5000, expiry=1)
        tid = h("TXID", raw(signed))
        stake = lot_id(tid, 0)
        s["accounts"][OWNER[0]][:2] = [1, 995000]
        s["lots"][CASH][4] = 5
        s["lots"][stake] = [tid, OWNER[0], 5000, 1, 2, 0]
        s["lots"][lot_id(tid, 1)] = [tid, OWNER[0], 985000, 1, 1, 0]
        s["stakes"][POS[0]][2] = sorted((LOCKED[0], stake))
        s["stakes"][POS[0]][4] = 2
        s["supply"][2] += FEE
        yield case(name, f)

    f = checkpoint(7 * L)
    previous_proposal(f, 1, pack(">BQQ", 2, 3, 7), decision=4)
    params = PARAMS.copy()
    params[8] = 3
    f["state"]["parameters"]["7"] = params
    yield case("commit_next_fee_floor", f)


def bad_checkpoints() -> Iterator[Fixture]:
    f = checkpoint(3 * L + 1, issue=True)
    yield case("missing_prior_issuance", f, error="SUPPLY")
    f = checkpoint(2)
    f["state"]["accounts"][OWNER[0]][1] += 1
    f["state"]["lots"][CASH][2] += 1
    f["state"]["supply"][0] += 1
    yield case("inflated_bootstrap_supply_after_restart", f, error="SUPPLY")
    f = checkpoint(2)
    f["state"]["accounts"][OWNER[0]][1] += 1
    f["state"]["lots"][CASH][2] += 1
    f["state"]["supply"][1] += 1
    yield case("unscheduled_mint_with_balanced_ledger", f, error="SUPPLY")
    f = checkpoint()
    f["state"]["accounts"][OWNER[0]][1] += 1
    yield case("unfunded_account", f, error="SUPPLY")
    f = checkpoint()
    f["state"]["supply"][0] -= 1
    yield case("live_supply_mismatch", f, error="SUPPLY")
    f = checkpoint()
    f["state"]["active"][VID[0]][2] += 1
    yield case("unbacked_weight", f, error="SUPPLY")
    f = checkpoint()
    f["state"]["stakes"][POS[1]][2] = sorted((LOCKED[0], LOCKED[1]))
    yield case("reused_genesis_stake", f, error="SUPPLY")


def cases() -> Iterator[Fixture]:
    for group in (
        payments,
        staking,
        governance,
        upgrades,
        slashing,
        boundaries,
        bad_checkpoints,
    ):
        yield from group()
