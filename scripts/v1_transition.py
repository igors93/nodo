"""Executable Protocol V1 state function, downstream of consensus authentication.

The block argument is the state-machine projection described in the specification.
This implementation uses in-memory tables, a private transaction journal and a
fresh canonical state commitment at each receipt. It never opens a fixture.
"""

import re
from copy import deepcopy
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from generate_v1_object_vectors import (
    blob,
    h,
    i64,
    items,
    merkle,
    obj,
    u8,
    u16,
    u32,
    u64,
)

raw = bytes.fromhex
ZERO = "00" * 32
MAX = 2**64 - 1
TREASURY = h("TREASURY", b"").hex()
SURCHARGE = (0, 256, 128, 512, 512, 512, 512, 1024, 384, 384, 768, 768, 512, 1536)
PARAM_FIELDS = (None, 7, 8, 3, 4, 6, 5, 10)
# ADR 0009, complete kind-4 bytes other than one maximal user transaction.
# Count one long record for an executing action, even on a settlement height.
BODY_RESERVE = 20 - 4 + 132 * 105 + 32 * (1459 - 4 + 105) + 238
TX_OVERHEAD = 92 + 1024 + 128 * 128 + 2 * 256 + 256 * (32 + 64) + max(SURCHARGE)
# Both maximal QCs, header, framing, singleton range and network envelope.
BODY_AND_RECEIPTS = 4194304 - 2 * 1048576 - 569 - 8 - 262
TABLES = (
    "accounts",
    "lots",
    "stakes",
    "validators",
    "proposals",
    "votes",
    "spends",
    "supply",
    "parameters",
    "evidence",
    "upgrades",
)


class Reject(Exception):
    """A specified invalid transition. Unexpected errors must stop the checker."""


def require(condition, code):
    if not condition:
        raise Reject(code)


def parameters(p):
    return obj(
        11,
        b"".join(
            (u16 if i in (12, 18, 19) else u32 if i in (3, 4) else u64)(v)
            for i, v in enumerate(p)
        ),
    )


def valid_parameters(p):
    length, spacing, minimum, tx, block, units, cap, base, floor = p[:9]
    return (
        1 <= spacing <= 300
        and 86400 <= length * spacing <= 604800
        and min(minimum, floor, *p[9:12]) > 0
        and 428 <= tx <= 262144
        and tx + BODY_RESERVE <= block <= 1048576
        and 5000000 <= units <= 16777216
        and tx + TX_OVERHEAD <= cap <= min(units // 2, 4194304)
        and base + floor * cap <= MAX
        and 1 <= p[12] <= 3333
        and p[13] >= 2
        and p[20] >= p[14] >= 28 * 86400
        and 1 + p[13] * length * spacing + p[20] <= 2**63 - 1
        and 0 < p[15] <= 21 * 86400
        and 0 < p[16] <= 14 * 86400
        and 0 < p[17] <= 30
        and all(1 <= b <= 10000 for b in p[18:20])
    )


def validator_set(active):
    return obj(
        10,
        items(
            [
                raw(k + a + pk) + u64(w) + u8(2)
                for k, (a, pk, w) in sorted(active.items())
            ],
            structured=True,
        ),
    )


def set_root(active):
    return h("VALSET", validator_set(active))


def at(schedule, epoch):
    return schedule[str(max(i for i in map(int, schedule) if i <= epoch))]


def vector(active, counters, height, length, live):
    epoch, offset = divmod(height, length)
    header = set_root(active) + u64(height)
    if live:
        header += u64(epoch) + u64(max(0, offset - 1))
    header += u64(sum(x[2] for x in active.values()))
    entries = []
    for vid, (_, _, weight) in sorted(active.items()):
        n = counters[vid]
        value = u64(weight) + u64(n) if live else n.to_bytes(16, "big", signed=True)
        entries.append(raw(vid) + value)
    return header + items(entries, structured=True)


def hashes(values):
    return items([raw(x) for x in values])


def encode_value(table, v):
    match table:
        case "accounts":
            return u64(v[0]) + u64(v[1]) + raw(v[2])
        case "lots":
            return raw(v[0] + v[1]) + u64(v[2]) + u64(v[3]) + u8(v[4]) + i64(v[5])
        case "stakes":
            return (
                raw(v[0] + v[1])
                + hashes(v[2])
                + hashes(v[3])
                + u64(v[4])
                + u64(v[5])
                + u64(v[6])
            )
        case "validators":
            return (
                raw(v[0] + v[1])
                + u8(v[2])
                + u64(v[3])
                + u64(v[4])
                + i64(v[5])
                + raw(v[6] + v[7])
                + u64(v[8])
            )
        case "proposals":
            return (
                u8(v[0])
                + blob(raw(v[1]))
                + raw(v[2])
                + u64(v[3])
                + u64(v[4])
                + u64(v[5])
                + u8(v[6])
            )
        case "votes":
            return u8(v[0]) + u64(v[1])
        case "spends":
            return raw(v[0]) + u64(v[1]) + u64(v[2])
        case "supply":
            return b"".join(map(u64, v))
        case "parameters":
            return parameters(v)
        case "evidence":
            return u64(v[0]) + raw(v[1]) + u64(v[2])
        case "upgrades":
            return u16(v[0]) + u16(v[1]) + raw("".join(v[2:7])) + u8(v[7])
    raise ValueError(table)


def canonical(state, priority, live):
    entries = {u8(12) + blob(raw(ZERO)): priority, u8(13) + blob(raw(ZERO)): live}
    for tag, table in enumerate(TABLES, 1):
        data = state[table]
        for k, v in ({ZERO: data} if tag == 8 else data).items():
            key = u64(int(k)) if tag in (9, 11) else raw(k)
            entries[u8(tag) + blob(key)] = encode_value(table, v)
    return entries


def leaves(entries):
    return [k + blob(entries[k]) for k in sorted(entries)]


@lru_cache(maxsize=4096)
def key_ok(key):
    """Canonical compressed Ed25519 public point of order L, excluding identity."""
    p = 2**255 - 19
    d = -121665 * pow(121666, -1, p) % p
    bits = int.from_bytes(raw(key), "little")
    y = bits % 2**255
    if y >= p or y == 1:
        return False
    square = (y * y - 1) * pow(1 + d * y * y, p - 2, p) % p
    x = pow(square, (p + 3) // 8, p)
    if x * x % p != square:
        x = x * pow(2, (p - 1) // 4, p) % p
    if x * x % p != square or x == 0:
        return False

    # The order test is unchanged by negation. Extended Edwards coordinates.
    def add(a, b):
        X, Y, Z, T = a
        U, V, W, R = b
        lo, hi = (Y - X) * (V - U) % p, (Y + X) * (V + U) % p
        t, z = 2 * d * T * R % p, 2 * Z * W % p
        return (
            (hi - lo) * (z - t) % p,
            (hi + lo) * (z + t) % p,
            (z - t) * (z + t) % p,
            (hi - lo) * (hi + lo) % p,
        )

    q = (0, 1, 1, 0)
    point = (x, y, 1, x * y % p)
    for digit in bin(2**252 + 27742317777372353535851937790883648493)[2:]:
        q = add(q, q)
        if digit == "1":
            q = add(q, point)
    return q[0] == 0 and q[1] == q[2] != 0


class Reader:
    def __init__(self, data, error="ENCODING"):
        self.data = data
        self.error = error

    def take(self, n):
        require(n <= len(self.data), self.error)
        result, self.data = self.data[:n], self.data[n:]
        return result

    def number(self, width=8):
        return int.from_bytes(self.take(width), "big")

    def digest(self):
        return self.take(32).hex()

    def field(self):
        return self.take(self.number(4))

    def end(self):
        require(not self.data, self.error)


def action(kind, data):
    r = Reader(raw(data), "TYPE")
    match kind:
        case 1:
            values = r.number(1), r.number(), r.number()
            require(1 <= values[0] <= 7, "TYPE")
        case 2:
            values = r.digest(), r.number()
        case 3:
            values = ()
        case 4:
            values = r.number(2), r.number(), r.digest(), r.digest(), r.digest()
        case 5:
            values = r.number(), r.digest()
        case _:
            raise Reject("TYPE")
    r.end()
    return values


def payload(kind, data):
    r = Reader(data, "TYPE")
    match kind:
        case 1 | 3 | 4 | 5 | 6 | 8 | 9 | 13:
            values = (r.digest(),)
        case 2:
            values = ()
        case 7:
            values = r.digest(), r.digest()
        case 10:
            values = r.digest(), r.digest(), r.number()
        case 11:
            values = r.number(1), r.digest(), r.field().hex(), r.number()
            action(values[0], values[2])
        case 12:
            values = r.digest(), r.number(1), r.digest()
            require(1 <= values[1] <= 3, "TYPE")
        case _:
            raise Reject("TYPE")
    r.end()
    return values


def total(active):
    return sum(v[2] for v in active.values())


def verify_pair(context, proof, key):
    """Check the signed conflict. Eligibility uses the authenticated historical set."""
    reader = Reader(raw(proof["bytes"])[9:], "AUTH")
    pair = reader.field(), reader.field()
    reader.end()
    require(pair[0] < pair[1] and key_ok(key), "AUTH")
    identities, targets = set(), set()
    vote = proof["kind"] == 1
    for message in pair:
        r = Reader(message[:-64], "AUTH")
        require(r.take(8) == obj(6 if vote else 15, b""), "AUTH")
        domain = "SIGN/VOTE" if vote else "SIGN/PROPOSAL"
        try:
            Ed25519PublicKey.from_public_bytes(raw(key)).verify(
                message[-64:], h(domain, message[:-64])
            )
        except InvalidSignature:
            raise Reject("AUTH") from None
        if not vote:
            header = r.field()
            require(
                len(message) == 721
                and len(header) <= 564
                and not any(r.take(564 - len(header))),
                "AUTH",
            )
            index, step = r.number(), 0
            require(r.digest() == proof["validator"], "AUTH")
            flag, valid_round, digest = r.number(1), r.number(), r.digest()
            r.end()
            r = Reader(header, "AUTH")
        require(
            r.field() == context["chain"].encode()
            and r.digest() == context["genesis"]
            and r.number() == proof["height"],
            "AUTH",
        )
        if vote:
            index, step, present = r.number(), r.number(1), r.number(1)
            require(step in (1, 2) and present in (0, 1), "AUTH")
            targets.add(r.digest() if present else None)
            require(r.digest() == proof["validator"], "AUTH")
            require(0 < r.number() < 2**63, "AUTH")
        else:
            require(r.number(2) == 1 and r.digest() == context["rules"], "AUTH")
            r.take(34)
            origin = r.number()
            r.take(32)
            require(0 < r.number() < 2**63, "AUTH")
            creator = r.digest()
            # A reproposal keeps the creator's header and proves its round.
            require(
                flag == 0
                and (origin, creator) == (index, proof["validator"])
                and not valid_round
                and digest == ZERO
                or flag == 1
                and origin <= valid_round < index
                and digest != ZERO,
                "AUTH",
            )
            r.take(9 * 32 + 8 + 4 + 8)
            targets.add(h("BLOCK", obj(3, header)))
        r.end()
        identities.add((index, step))
    require(len(identities) == 1 and len(targets) == 2, "AUTH")


def _schedule_weight(active):
    require(len(active) <= 9619, "SIZE")
    require(
        active
        and all(
            isinstance(k, str)
            and re.fullmatch(r"[0-9a-f]{64}", k)
            and type(row[2]) is int
            and row[2] > 0
            for k, row in active.items()
        ),
        "SUPPLY",
    )
    weight = total(active)
    require(weight <= MAX, "SUPPLY")
    return weight


def _ranking(active, priority):
    """Freeze the ranking and pre-debit scores for this height (ADR 0012)."""
    weight = _schedule_weight(active)
    require(
        priority.keys() == active.keys()
        and all(type(p) is int and -(1 << 127) <= p < 1 << 127 for p in priority.values())
        and sum(priority.values()) == 0
        and max(priority.values()) - min(priority.values()) <= 2 * weight + 1,
        "SUPPLY",
    )
    # Centered priorities are within 2W+1 of zero. Even the sum of
    # 9619 rebased scores fits i128 for a checked u64 total weight.
    scores = {k: priority[k] + row[2] for k, row in active.items()}
    order = sorted(scores, key=lambda k: (-scores[k], raw(k)))
    return order, scores, weight


def proposer_order(active, priority):
    return _ranking(active, priority)[0]


def _at_round(order, round_number):
    require(type(round_number) is int and 0 <= round_number <= MAX, "B_ENCODING")
    return order[round_number % len(order)]


def proposer_at(active, priority, round_number):
    return _at_round(proposer_order(active, priority), round_number)


def advance_priorities(active, priority, next_active):
    return _advance_ranking(_ranking(active, priority), next_active)


def _advance_ranking(ranking, active):
    order, frozen, old_weight = ranking
    scores = frozen.copy()
    scores[order[0]] -= old_weight
    w = _schedule_weight(active)
    start = min((scores[k] for k in active if k in scores), default=w) - w
    scores = {k: scores.get(k, start) for k in sorted(active)}
    spread = max(scores.values()) - min(scores.values())
    div = max(1, (spread + 2 * w - 1) // (2 * w))

    def trunc(x, y):
        return abs(x) // y * (-1 if x < 0 else 1)

    scores = {k: trunc(v, div) for k, v in scores.items()}
    mean = trunc(sum(scores.values()), len(scores))
    rem = sum(scores.values()) - mean * len(scores)
    for i, k in enumerate(scores):
        scores[k] -= mean + ((1 if rem > 0 else -1) if i < abs(rem) else 0)
    return scores


class Block:
    def __init__(self, data):
        self.ctx = data
        self.s = deepcopy(data["state"])
        self.b = data["block"]
        self.height, self.time = self.b["height"], self.b["time"]
        require(1 <= self.height < MAX and 0 < self.time < 2**63, "HEIGHT")
        require("0" in self.s["parameters"], "SUPPLY")
        self.length = self.s["parameters"]["0"][0]
        require(self.length > 0, "SUPPLY")
        self.epoch = (self.height - 1) // self.length
        self.p = at(self.s["parameters"], self.epoch)
        self.delay = self.epoch + self.p[13]
        self.old = self.s["active"]
        require(len(self.old) <= 9619, "SIZE")
        require(
            self.old
            and self.old.keys() == self.s["priority"].keys() == self.s["live"].keys()
            and 0 < total(self.old) <= MAX
            and all(0 <= v <= MAX for v in self.s["live"].values())
            and all(-(1 << 127) <= v < 1 << 127 for v in self.s["priority"].values()),
            "SUPPLY",
        )
        self.records, self.receipts, self.actions = [], [], []
        self.body_used = 20
        self.nested_receipt_bytes = 0
        self.seen = set()
        self.units = 0
        self.txs = []
        self.priority = vector(
            self.old, self.s["priority"], self.height - 1, self.length, False
        )
        self.live = vector(self.old, self.s["live"], self.height - 1, self.length, True)

    def tree(self):
        return canonical(self.s, self.priority, self.live)

    def root(self):
        return merkle("state", leaves(self.tree()))

    def receipt(self, identifier, units, fee, effects):
        self.units += units
        self.nested_receipt_bytes += 88 + 32 * len(effects)
        require(
            self.body_used <= self.p[4]
            and self.body_used + self.nested_receipt_bytes <= BODY_AND_RECEIPTS
            and self.units <= self.p[5]
            and len(self.records) <= 4096,
            "SIZE",
        )
        self.receipts.append(
            obj(5, identifier + u64(units) + u64(fee) + items(effects) + self.root())
        )

    def record(self, tag, affected, previous, new):
        def digest(value):
            return h("STATE-VALUE", value) if value is not None else raw(ZERO)

        require(previous != new, "SUPPLY")
        if tag in (1, 2, 4, 5, 6):
            self.check_lots()
        rec = (
            u8(tag)
            + raw(affected)
            + digest(previous)
            + blob(new if tag == 8 else digest(new))
        )
        self.records.append(rec)
        self.body_used += len(rec) + 4
        units = len(blob(rec)) + 124 + 1024 + 64
        if tag == 10:
            units += 128 * max(len(self.old), len(self.s["active"]))
        self.receipt(h("RECORD", rec), units, 0, [raw(affected)])

    def money(self, ids):
        return sum(self.s["lots"][k][2] for k in ids)

    def chain(self):
        """Pin the immutable context. At height one derive every genesis row."""
        data = self.ctx
        binary = raw(data["genesis_bytes"])
        require(len(binary) <= 1048576, "SIZE")
        require(
            h("GENESIS", binary).hex() == data["genesis"] and data["rules"] != ZERO,
            "NETWORK",
        )
        r = Reader(binary, "SUPPLY")
        require(
            r.take(8) == obj(1, b"") and r.field() == data["chain"].encode(), "NETWORK"
        )
        genesis_time = r.number()
        require(0 < genesis_time < 2**63, "NETWORK")
        require(r.digest() == data["rules"], "NETWORK")
        p0 = self.s["parameters"]["0"]
        require(r.field() == parameters(p0)[8:], "NETWORK")
        require(
            genesis_time + p0[13] * p0[0] * p0[1] + p0[20] <= 2**63 - 1,
            "NETWORK",
        )
        members = r.field()
        keys = [r.digest() for _ in range(r.number(4))]
        lots = [r.field() for _ in range(r.number(4))]
        stakes = [r.field() for _ in range(r.number(4))]
        ranges = [r.field() for _ in range(r.number(4))]
        r.end()
        require(
            ranges == [b"".join(map(u64, triple)) for triple in data["issuance"]],
            "NETWORK",
        )
        allocated = sum(int.from_bytes(lot[96:104], "big") for lot in lots)
        prior_issuance = 0
        previous, capacity = -1, allocated
        for first, last, units in data["issuance"]:
            capacity += (last - first + 1) * units
            prior_issuance += max(0, min(last + 1, self.epoch) - first) * units
            require(
                0 < first <= last
                and previous < first
                and units > 0
                and capacity <= MAX,
                "SUPPLY",
            )
            previous = last
        # ADR 0001: no future set can outgrow the canonical set and QC.
        require(capacity // self.s["parameters"]["0"][2] <= 9619, "SUPPLY")
        require(self.s["supply"][:2] == [allocated, prior_issuance], "SUPPLY")
        # The height-zero allocation is permanent, including tombstones.
        for key in keys:
            account = self.s["accounts"].get(h("ACCOUNT", raw(key)).hex())
            require(account and account[2] == key, "SUPPLY")
        ledger = self.s["lots"]
        for entry in lots:
            r = Reader(entry, "SUPPLY")
            lid, origin, owner = r.digest(), r.digest(), r.digest()
            amount, status = r.number(), r.number(1)
            r.end()
            lot = ledger.get(lid)
            require(
                lot and lot[:4] == [origin, owner, amount, 0]
                and status in (1, 2, 4)
                and (lot[4] in (status, 5) or status == 2 and lot[4] in (3, 6))
                and (status == 2 or not lot[5]),
                "SUPPLY",
            )
        for entry in stakes:
            r = Reader(entry, "SUPPLY")
            sid, owner, vid = r.digest(), r.digest(), r.digest()
            stake = self.s["stakes"].get(sid)
            validator = self.s["validators"].get(vid)
            require(stake and stake[:2] == [owner, vid] and validator
                    and validator[6] == sid, "SUPPLY")
            for _ in range(r.number(4)):
                lid = r.digest()
                require(lid in ledger and (ledger[lid][4] not in (2, 3)
                        or lid in stake[ledger[lid][4]]), "SUPPLY")
            r.end()
        if "0" in data["history"]:
            require(validator_set(data["history"]["0"])[8:] == members, "SUPPLY")
        if self.height != 1:
            return
        s = self.s
        require(
            len(self.old) >= 4
            and members == validator_set(self.old)[8:]
            and keys == [v[2] for _, v in sorted(s["accounts"].items())]
            and all(v[0] == 0 and key_ok(v[2]) for v in s["accounts"].values())
            and all(
                not s[t]
                for t in ("proposals", "votes", "spends", "evidence", "upgrades")
            )
            and len(s["parameters"]) == 1
            and not any(s["priority"].values())
            and not any(s["live"].values())
            and s["supply"][1:] == [0, 0, 0],
            "SUPPLY",
        )
        expected = [
            raw(k + v[0] + v[1]) + u64(v[2]) + u8(v[4])
            for k, v in sorted(s["lots"].items())
            if v[3] == 0 and v[4] in (1, 2, 4) and v[5] == 0
        ]
        require(lots == expected and len(lots) == len(s["lots"]), "SUPPLY")
        bonded = [
            raw(k + v[0] + v[1]) + hashes(v[2])
            for k, v in sorted(s["stakes"].items())
            if v[3:] == [[], 0, 0, 0] and 1 <= len(v[2]) <= 128
        ]
        require(
            stakes == bonded
            and len(stakes) == len(s["stakes"])
            and set(s["validators"]) == set(self.old)
            and all(
                v[3:6] == [0, 0, 0] and v[7:] == [ZERO, 0]
                for v in s["validators"].values()
            ),
            "SUPPLY",
        )

    def check_lots(self, genesis=False, *, parent=False):
        s = self.s
        balances = {k: 0 for k in s["accounts"]}
        valid = "SUPPLY"
        require(TREASURY not in balances, valid)
        referenced = set()
        for k, stake in s["stakes"].items():
            owner, vid, locked, unbonding, _, amount, epoch = stake
            require(
                owner in balances
                and bool(amount) == bool(epoch)
                and len(locked) + len(unbonding) <= 256,
                valid,
            )
            for seq, status in ((locked, 2), (unbonding, 3)):
                require(seq == sorted(seq), valid)
                for lid in seq:
                    lot = s["lots"].get(lid)
                    require(
                        lot
                        and lid not in referenced
                        and lot[1] == owner
                        and lot[4] == status,
                        valid,
                    )
                    referenced.add(lid)
            require(amount <= self.money(locked), valid)
            if genesis:
                require(vid in s["validators"] and s["validators"][vid][6] == k, valid)
        deposits = set()
        spend_by_epoch = {}
        last = self.height - int(parent)
        for pid, (owner, amount, epoch) in s["spends"].items():
            spend = s["proposals"].get(pid)
            output = s["lots"].get(h("TREASURY-LOT", raw(pid) + u32(0)).hex())
            spend_by_epoch[epoch] = spend_by_epoch.get(epoch, 0) + amount
            require(
                output and output[:3] == [pid, owner, amount]
                and owner != TREASURY and output[4] in (1, 5) and not output[5]
                and 0 < output[3] and (output[3] - 1) // self.length == epoch
                and spend_by_epoch[epoch] <= at(s["parameters"], epoch)[10],
                valid,
            )
            require(
                spend
                and spend[0] == 2
                and spend[6] == 4
                and spend[1] == (owner + u64(amount).hex())
                and spend[4] + self.p[11] <= epoch < spend[5]
                and epoch <= self.epoch,
                valid,
            )
        for pid, proposal in s["proposals"].items():
            if proposal[0] == 2 and proposal[6] == 4:
                require(pid in s["spends"] or pid in self.actions, valid)
            lid = proposal[2]
            require(
                lid == h("LOT", raw(pid) + u32(0)).hex()
                and lid in s["lots"]
                and s["lots"][lid][0] == pid,
                valid,
            )
            deposit = s["lots"][lid]
            decision = proposal[6]
            require(
                deposit[2] >= self.p[9] and not deposit[5] and deposit[3] > 0
                and (deposit[3] - 1) // self.length + 1 == proposal[3]
                and deposit[4] in ({1: (7,), 3: (6,)}.get(decision, (1, 5))),
                valid,
            )
            if proposal[6] == 1:
                require(
                    lid not in deposits
                    and s["lots"][lid][4] == 7
                    and s["lots"][lid][2] >= self.p[9],
                    valid,
                )
                deposits.add(lid)
        live = allocation = reserve = start_reserve = issued = 0
        for lid, (origin, owner, amount, created, status, deadline) in s["lots"].items():
            require(0 < amount <= MAX and 1 <= status <= 7 and 0 <= created <= last, valid)
            if not created:
                allocation += amount
            if owner == TREASURY:
                require(status in (4, 5) and not deadline, valid)
                if status == 4:
                    reserve += amount
                if not created:
                    start_reserve += amount
                elif lid == origin:
                    epoch = (created - 1) // self.length
                    require(
                        not created % self.length
                        and lid == h("ISSUANCE", raw(self.ctx["genesis"]) + u64(epoch)).hex()
                        and any(a <= epoch <= b and amount == n for a, b, n in self.ctx["issuance"]),
                        valid,
                    )
                    issued += amount
                else:
                    payment = h("TREASURY-LOT", raw(origin) + u32(0)).hex()
                    require(
                        origin in s["spends"] and s["lots"][payment][3] == created
                        and lid == h("TREASURY-LOT", raw(origin) + u32(1)).hex(),
                        valid,
                    )
            else:
                require(owner in balances, valid)
            require(
                (status in (2, 3)) == (lid in referenced)
                and (status == 7) == (lid in deposits),
                valid,
            )
            if status not in (5, 6):
                require(
                    (owner == TREASURY) == (status == 4)
                    and (owner == TREASURY or owner in balances),
                    valid,
                )
                require(deadline > 0 if status == 3 else deadline == 0, valid)
                live += amount
            if status == 1:
                balances[owner] += amount
        for owner, (nonce, amount, key) in s["accounts"].items():
            require(
                balances[owner] == amount
                and (
                    nonce == 0 if key == ZERO else owner == h("ACCOUNT", raw(key)).hex()
                ),
                valid,
            )
        initial, minted, burns, penalties = s["supply"]
        require(penalties == sum(v[2] for v in s["evidence"].values()), valid)
        require(
            0 < initial <= initial + minted <= MAX
            and allocation == initial and issued == minted
            and reserve + sum(spend_by_epoch.values()) == start_reserve + minted
            and initial + minted - burns - penalties == live,
            valid,
        )

    def check(self, genesis=False, *, parent=False):
        self.check_lots(genesis, parent=parent)
        s = self.s
        valid = "SUPPLY"
        keys = set()
        for vid, val in s["validators"].items():
            stake = s["stakes"].get(val[6])
            require(
                stake
                and stake[:2] == [val[0], vid]
                and bool(val[8]) == (val[7] != ZERO),
                valid,
            )
            for key in [val[1]] + ([val[7]] if val[8] else []):
                require(key_ok(key) and key not in keys, valid)
                keys.add(key)
            if val[2] in (2, 3):
                require(vid in s["active"], valid)
            if genesis:
                require(vid == h("VALIDATOR", raw(val[1])).hex() and val[2] == 2, valid)
        for vid, (owner, key, weight) in s["active"].items():
            val = s["validators"].get(vid)
            require(val and val[:2] == [owner, key] and weight >= self.p[2], valid)
            locked = self.money(s["stakes"][val[6]][2])
            # After a slash the old electorate remains frozen until the boundary.
            require(
                val[2] in (2, 3)
                and weight <= locked
                or val[2] == 4
                and any(row[1] == vid for row in s["evidence"].values()),
                valid,
            )
            if genesis:
                require(weight == locked, valid)
        require(
            s["active"]
            and sum(s["priority"].values()) == 0
            and max(s["priority"].values()) - min(s["priority"].values())
            <= 2 * total(s["active"]) + 1
            and set(s["live"]) == set(s["priority"]) == set(s["active"]),
            valid,
        )
        for key, (choice, weight) in s["votes"].items():
            prop = s["proposals"].get(key[:64])
            require(prop and choice in (1, 2, 3) and weight > 0, valid)
            member = self.electorate(prop).get(key[64:])
            require(member and member[2] == weight, valid)

    def credit(self, owner, amount):
        self.s["accounts"].setdefault(owner, [0, 0, ZERO])[1] += amount

    def create(self, key, origin, owner, amount, status, deadline=0):
        require(key not in self.s["lots"] and 0 < amount <= MAX, "LOT")
        self.s["lots"][key] = [origin, owner, amount, self.height, status, deadline]
        if status == 1:
            self.credit(owner, amount)

    def transaction(self, wire):
        require(len(wire) <= self.p[3], "SIZE")
        r = Reader(wire)
        require(r.take(8) == obj(2, b""), "ENCODING")
        chain, genesis, kind, key = r.field(), r.digest(), r.number(1), r.digest()
        require(re.fullmatch(b"[a-z0-9_-]{1,64}", chain), "ENCODING")
        nonce, expiry, amount, fee = [r.number() for _ in range(4)]
        count = r.number(4)
        require(32 * count <= len(r.data), "ENCODING")
        require(count <= 128, "SIZE")
        inputs = [r.digest() for _ in range(count)]
        body, signature = r.field(), r.take(64)
        r.end()
        require(sorted(inputs) == inputs, "ENCODING")
        require(
            chain == self.ctx["chain"].encode() and genesis == self.ctx["genesis"],
            "NETWORK",
        )
        fields = payload(kind, body)
        require((kind <= 6 or kind == 11) == bool(amount), "TYPE")
        sender = h("ACCOUNT", raw(key)).hex()
        account = self.s["accounts"].get(sender, [0, 0, ZERO])
        require(
            key_ok(key) and sender != TREASURY and account[2] in (ZERO, key), "AUTH"
        )
        try:
            Ed25519PublicKey.from_public_bytes(raw(key)).verify(
                signature, h("SIGN/TX", wire[:-64])
            )
        except InvalidSignature:
            raise Reject("AUTH") from None
        tx = h("TXID", wire)
        require(tx not in self.seen and len(set(inputs)) == count, "DUPLICATE")
        self.seen.add(tx)
        self.body_used += len(wire) - 4
        require(self.height <= expiry <= self.height + self.length * 2 <= MAX, "HEIGHT")
        if kind in (3, 4, 6, 7, 8, 9):
            require(self.delay < MAX // self.length, "HEIGHT")
        require(nonce == account[0] + 1, "NONCE")
        debit = fee + (amount if kind in (1, 2, 3, 6, 11) else 0)
        minimum = len(wire) + 92 + 1024 + count * 128 + SURCHARGE[kind]
        require(minimum <= self.p[6], "SIZE")
        require(debit <= MAX and fee >= self.p[7] + self.b["price"] * minimum, "FEE")
        before = self.tree()
        lots = self.s["lots"]
        for lid in inputs:
            require(lid in lots and lots[lid][1] == sender and lots[lid][4] == 1, "LOT")
        if kind == 1:
            require(fields[0] not in (sender, TREASURY), "LOT")
        require(self.money(inputs) >= debit, "BALANCE")
        for lid in inputs:
            lots[lid][4] = 5
        account[:] = [nonce, account[1] - self.money(inputs), key]
        self.s["supply"][2] += fee
        previous_count = len(lots)
        self.dispatch(
            tx.hex(), sender, kind, amount, fields, self.money(inputs) - debit
        )
        self.check()
        after = self.tree()
        effects = [h("EFFECT", k) for k in sorted(after) if before.get(k) != after[k]]
        outputs = len(lots) - previous_count
        units = minimum + 96 * len(effects) + 256 * outputs
        require(units <= self.p[6] and len(effects) <= 256 and outputs <= 2, "SIZE")
        require(fee >= self.p[7] + self.b["price"] * units, "FEE")
        self.receipt(tx, units, fee, effects)

    def dispatch(self, tx, sender, kind, amount, fields, change):
        s = self.s
        stakes, registry, proposals = s["stakes"], s["validators"], s["proposals"]
        primary, secondary = [h("LOT", raw(tx) + u32(i)).hex() for i in (0, 1)]
        if change and kind != 5:
            self.create(secondary, tx, sender, change, 1)
        if kind in (4, 5, 6, 7):
            pos = fields[-1]
            stake = stakes.get(pos)
            require(stake and stake[0] == sender, "STAKE_OWNER")
            bound = registry.get(stake[1])
            if bound and bound[6] != pos:
                bound = None
        if kind in (7, 10):
            new = fields[0 if kind == 7 else 1]
            identity = h("VALIDATOR", raw(new)).hex()
            require(
                key_ok(new)
                and identity not in registry
                and all(new not in (v[1], v[7]) for v in registry.values()),
                "VALIDATOR_KEY",
            )
        if kind in (8, 9, 10):
            val = registry.get(fields[0])
            require(val and val[0] == sender, "VALIDATOR_STATE")
            stake = stakes[val[6]]
        match kind:
            case 1:
                self.create(primary, tx, fields[0], amount, 1)
            case 2:
                s["supply"][2] += amount
            case 3:
                pos = h("POSITION", raw(tx)).hex()
                require(fields[0] not in registry and self.delay <= MAX, "STAKE_STATE")
                require(pos not in stakes, "DUPLICATE")
                self.create(primary, tx, sender, amount, 2)
                stakes[pos] = [sender, fields[0], [primary], [], self.delay, 0, 0]
            case 4:
                rest = self.money(stake[2]) - amount
                require(
                    not stake[5]
                    and rest >= 0
                    and self.delay <= MAX
                    and (
                        not bound
                        or bound[2] in (4, 5)
                        or bound[2] == 2
                        and rest >= self.p[2]
                    ),
                    "STAKE_STATE",
                )
                stake[5:] = [amount, self.delay]
            case 5:
                require(
                    not bound
                    or all(x["validator"] != stake[1] for x in self.b["evidence"]),
                    "STAKE_STATE",
                )
                remaining = amount
                for lid in stake[3].copy():
                    lot = s["lots"][lid]
                    if lot[5] > self.time:
                        continue
                    stake[3].remove(lid)
                    lot[4] = 5
                    if lot[2] > remaining:
                        self.create(
                            secondary, lot[0], sender, lot[2] - remaining, 3, lot[5]
                        )
                        stake[3].append(secondary)
                        stake[3].sort()
                    remaining -= min(remaining, lot[2])
                    if not remaining:
                        break
                require(not remaining, "STAKE_STATE")
                self.create(primary, tx, sender, amount + change, 1)
            case 6:
                require(
                    not stake[5]
                    and self.delay <= MAX
                    and len(stake[2]) + len(stake[3]) < 128
                    and (not bound or bound[2] not in (3, 5)),
                    "STAKE_STATE",
                )
                self.create(primary, tx, sender, amount, 2)
                stake[2] = sorted(stake[2] + [primary])
                stake[4] = self.delay
            case 7:
                require(identity == stake[1], "VALIDATOR_KEY")
                require(
                    not stake[5]
                    and self.money(stake[2]) >= self.p[2]
                    and self.delay <= MAX,
                    "VALIDATOR_STATE",
                )
                registry[identity] = [sender, new, 1, self.delay, 0, 0, pos, ZERO, 0]
            case 8:
                require(
                    val[2] in (1, 2) and not stake[5],
                    "VALIDATOR_STATE",
                )
                if val[2] == 1:
                    stake[5:] = [self.money(stake[2]), self.delay]
                    val[2] = 5
                else:
                    val[2] = 3
                val[4], val[7], val[8] = self.delay, ZERO, 0
            case 9:
                require(
                    val[2] == 4
                    and self.time >= val[5]
                    and not stake[5]
                    and self.money(stake[2]) >= self.p[2]
                    and self.delay <= MAX
                    and fields[0] not in s["active"],
                    "VALIDATOR_STATE",
                )
                val[2], val[3], val[5] = 1, self.delay, 0
            case 10:
                require(
                    val[2] == 2
                    and not val[8]
                    and self.delay <= fields[2] < MAX // self.length,
                    "VALIDATOR_STATE",
                )
                val[7:] = [new, fields[2]]
            case 11:
                subtype, _, data, expiry = fields
                close = self.epoch + 3
                require(
                    amount >= self.p[9]
                    and close + self.p[11] < expiry < MAX // self.length
                    and all(
                        sum(t in p[4:6] for p in proposals.values()) < 128
                        for t in (close, expiry)
                    ),
                    "PROPOSAL",
                )
                self.validate_action(subtype, data, "PROPOSAL")
                require(tx not in proposals, "DUPLICATE")
                self.create(primary, tx, sender, amount, 7)
                proposals[tx] = [subtype, data, primary, close - 2, close, expiry, 1]
            case 12:
                pid, choice, vid = fields
                p = proposals.get(pid)
                require(
                    p and p[6] == 1 and p[3] <= self.epoch < p[4],
                    "VOTE",
                )
                member = self.electorate(p).get(vid)
                require(
                    member and member[0] == sender and pid + vid not in s["votes"],
                    "VOTE",
                )
                s["votes"][pid + vid] = [choice, member[2]]
            case 13:
                pid = fields[0]
                p = proposals.get(pid)
                require(
                    p
                    and p[6] == 2
                    and p[0] != 3
                    and p[4] + self.p[11] <= self.epoch < p[5],
                    "DECISION",
                )
                self.validate_action(p[0], p[1], "DECISION")
                p[6] = 4
                self.actions.append(pid)

    def electorate(self, proposal):
        snapshot = self.ctx["history"].get(str(proposal[3]))
        require(snapshot, "SUPPLY")
        return snapshot

    def validate_action(self, kind, data, error):
        fields = action(kind, data)
        schedule, upgrades = self.s["parameters"], self.s["upgrades"]
        queued = [self.s["proposals"][k] for k in self.actions]
        if kind == 1:
            start = max(map(int, schedule))
            params = schedule[str(start)].copy()
            for prev in queued:
                if prev[0] == 1:
                    tag, n, start = action(1, prev[1])
                    params[PARAM_FIELDS[tag]] = n
            tag, n, epoch = fields
            index = PARAM_FIELDS[tag]
            require(
                epoch > start
                and epoch >= self.epoch + 2
                and epoch < MAX // self.length
                and n != params[index],
                error,
            )
            params[index] = n
            require(valid_parameters(params), error)
            return epoch, params
        if kind == 2:
            recipient, amount = fields
            require(amount and recipient != TREASURY, error)
            if error == "DECISION":
                spent = sum(
                    v[1] for v in self.s["spends"].values() if v[2] == self.epoch
                )
                needed = amount + sum(action(2, x[1])[1] for x in queued if x[0] == 2)
                funds = sum(v[2] for v in self.s["lots"].values() if v[4] == 4)
                require(needed <= funds and spent + needed <= self.p[10], "TREASURY")
        if kind in (4, 5):
            require(not any(x[0] in (4, 5) for x in queued), error)
            pending = [a for a, x in upgrades.items() if x[7] == 1]
            if kind == 4:
                version, height, bundle, vectors, _ = fields
                require(
                    version == 2
                    and height >= (self.epoch + 5) * self.length + 1
                    and (height - 1) % self.length == 0
                    and str(height) not in upgrades
                    and not pending
                    and ZERO not in (bundle, vectors),
                    error,
                )
            else:
                height, rules = fields
                require(
                    pending == [str(height)]
                    and self.height < height - 1
                    and upgrades[str(height)][3] == rules,
                    error,
                )
        return fields

    def decide(self):
        if self.height % self.length != 1:
            return
        for pid, prop in sorted(self.s["proposals"].items()):
            before = encode_value("proposals", prop)
            if prop[6] == 2 and self.epoch == prop[5]:
                prop[6] = 5
            elif prop[6] == 1 and self.epoch == prop[4]:
                members = self.electorate(prop)
                tally = [0] * 4
                for key, (choice, weight) in self.s["votes"].items():
                    if key[:64] == pid:
                        require(
                            key[64:] in members and members[key[64:]][2] == weight,
                            "SUPPLY",
                        )
                        tally[choice] += weight
                approved = sum(tally) * 3 > total(members) * 2 and 3 * tally[
                    1
                ] > 2 * sum(tally[1:3])
                lot = self.s["lots"][prop[2]]
                if approved:
                    prop[6], lot[4] = 2, 1
                    self.credit(lot[1], lot[2])
                else:
                    prop[6], lot[4] = 3, 6
                    self.s["supply"][2] += lot[2]
            else:
                continue
            self.record(4, pid, before, encode_value("proposals", prop))

    def execute(self):
        for pid in self.actions:
            kind, data = self.s["proposals"][pid][:2]
            fields = action(kind, data)
            if kind == 2:
                recipient, amount = fields
                collected = 0
                for _, lot in sorted(self.s["lots"].items()):
                    if lot[4] == 4:
                        lot[4] = 5
                        collected += lot[2]
                        if collected >= amount:
                            break
                for i, (value, owner, status) in enumerate(
                    ((amount, recipient, 1), (collected - amount, TREASURY, 4))
                ):
                    if value:
                        self.create(
                            h("TREASURY-LOT", raw(pid) + u32(i)).hex(),
                            pid,
                            owner,
                            value,
                            status,
                        )
                row = [recipient, amount, self.epoch]
                require(pid not in self.s["spends"], "SUPPLY")
                self.s["spends"][pid] = row
                self.record(5, pid, None, encode_value("spends", row))
            elif kind == 1:
                field, value, epoch = fields
                schedule = self.s["parameters"]
                next_row = at(schedule, epoch).copy()
                next_row[PARAM_FIELDS[field]] = value
                schedule[str(epoch)] = next_row
                self.record(
                    7, h("PARAMETER-ID", u64(epoch)).hex(), None, parameters(next_row)
                )
            else:
                entries = self.s["upgrades"]
                if kind == 4:
                    version, height, bundle, vectors, migration = fields
                    digest = h(
                        "RULESET", u16(version) + raw(bundle + vectors + migration)
                    ).hex()
                    row = [
                        1,
                        version,
                        self.ctx["rules"],
                        digest,
                        bundle,
                        vectors,
                        migration,
                        1,
                    ]
                    entries[str(height)] = row
                    previous = None
                else:
                    height = fields[0]
                    row = entries[str(height)]
                    previous = encode_value("upgrades", row)
                    row[7] = 3
                self.record(
                    8,
                    h("UPGRADE-ID", u64(height)).hex(),
                    previous,
                    encode_value("upgrades", row),
                )

    def jail(self, val, seconds):
        require(self.time + seconds < 2**63, "HEIGHT")
        val[2], val[4], val[5] = 4, 0, max(val[5], self.time + seconds)
        val[7:] = [ZERO, 0]

    def slash(self, ev):
        eid, vid, offense = ev["id"], ev["validator"], ev["height"]
        require(eid not in self.s["evidence"], "DUPLICATE")
        require(ev["kind"] in (1, 2), "TYPE")
        limit = 541 if ev["kind"] == 1 else 1459
        require(len(ev["bytes"]) <= 2 * limit, "SIZE")
        proof = raw(ev["bytes"])
        self.body_used += len(proof) - 4
        require(0 < len(proof) <= limit, "SIZE")
        require(
            h("EVIDENCE", proof).hex() == eid
            and len(proof) == ev["size"]
            and (ev["kind"] != 2 or len(proof) == 1459)
            and proof[:9] == obj(9, u8(ev["kind"])),
            "AUTH",
        )
        require(
            0 < offense < self.height
            and 0 < ev["parent_time"]
            and 0 <= self.time - ev["parent_time"] <= self.p[15],
            "HEIGHT",
        )
        history = self.ctx["history"].get(str((offense - 1) // self.length), {})
        require(vid in history and vid in self.s["validators"], "HEIGHT")
        verify_pair(self.ctx, ev, history[vid][1])
        val = self.s["validators"][vid]
        stake = self.s["stakes"][val[6]]
        ids = sorted(stake[2] + stake[3])
        rate = self.p[17 + ev["kind"]]
        penalty = min(self.money(ids), (history[vid][2] * rate + 9999) // 10000)
        remaining = penalty
        for lid in ids:
            if remaining == 0:
                break
            lot = self.s["lots"][lid]
            group = stake[lot[4]]
            group.remove(lid)
            if remaining < lot[2]:
                new_id = h("SLASH", raw(eid + lid)).hex()
                self.create(new_id, lot[0], lot[1], lot[2] - remaining, lot[4], lot[5])
                group.append(new_id)
                group.sort()
                lot[4] = 5
            else:
                lot[4] = 6
            remaining -= min(remaining, lot[2])
        stake[5:] = [0, 0]
        self.jail(val, self.p[20])
        self.s["supply"][3] += penalty
        entry = [self.height, vid, penalty]
        self.s["evidence"][eid] = entry
        self.units += 2560 + len(proof)
        self.record(1, eid, None, encode_value("evidence", entry))

    def issue(self):
        for first, last, amount in self.ctx["issuance"]:
            if first <= self.epoch <= last and amount:
                supply = self.s["supply"]
                previous = encode_value("supply", supply)
                require(supply[0] + supply[1] + amount <= MAX, "SUPPLY")
                supply[1] += amount
                lid = h("ISSUANCE", raw(self.ctx["genesis"]) + u64(self.epoch)).hex()
                self.create(lid, lid, TREASURY, amount, 4)
                self.record(6, lid, previous, encode_value("supply", supply))

    def release(self, pos, amount):
        stake = self.s["stakes"][pos]
        previous = encode_value("stakes", stake)
        deadline = self.time + self.p[14]
        require(deadline < 2**63, "HEIGHT")
        if stake[5]:
            stake[5] -= amount
            if not stake[5]:
                stake[6] = 0
        for lid in stake[2].copy():
            lot = self.s["lots"][lid]
            stake[2].remove(lid)
            if amount >= lot[2]:
                lot[4:] = [3, deadline]
                stake[3].append(lid)
                amount -= lot[2]
            else:
                lot[4] = 5
                prefix = raw(pos) + u64(self.height) + raw(lid)
                for side, size in enumerate((amount, lot[2] - amount)):
                    key = h("UNLOCK", prefix + u8(side)).hex()
                    self.create(
                        key, lot[0], lot[1], size, 3 - side, 0 if side else deadline
                    )
                    stake[3 - side].append(key)
                amount = 0
            if not amount:
                break
        stake[2].sort()
        stake[3].sort()
        self.record(2, pos, previous, encode_value("stakes", stake))

    def boundary(self, participation):
        """Plan against frozen weights. Emit maturity receipts before the set receipt."""
        n = self.epoch + 1
        registry = deepcopy(self.s["validators"])
        stakes = self.s["stakes"]
        weights = {k: v[2] for k, v in self.old.items() if registry[k][2] != 4}
        budget, floor = total(self.old) * self.p[12] // 10000, self.p[2]
        for vid in sorted(weights):
            if (
                4 * participation[vid] < 3 * (self.length - 1)
                and len(weights) > 4
                and budget >= weights[vid]
            ):
                budget -= weights.pop(vid)
                self.jail(registry[vid], 86400)
        ready = {k for k, p in stakes.items() if 0 < p[6] <= n}
        ready.update(v[6] for v in registry.values() if v[2] == 3 and v[4] <= n)
        candidates = [
            k
            for k in sorted(ready, key=lambda k: (stakes[k][1], k))
            if len(stakes[k][2]) + len(stakes[k][3]) < 256
        ]
        release = {}
        for pos in candidates:
            if len(release) == 128:
                break
            stake = stakes[pos]
            vid = stake[1]
            val = registry.get(vid)
            w = weights.get(vid, 0) if val and val[6] == pos else 0
            locked = self.money(stake[2])
            if w and val[2] == 3 and val[4] <= n:
                reduction = (
                    w if len(weights) > 4 and budget >= w else min(w - floor, budget)
                )
                amount = locked - w + reduction
            else:
                reduction = min(
                    budget, max(w - floor, 0), max(0, stake[5] - (locked - w))
                )
                amount = min(stake[5], locked - w + reduction)
            if not amount:
                continue
            if reduction:
                budget -= reduction
                if reduction == w:
                    del weights[vid]
                    if val and val[6] == pos and val[2] == 3 and val[4] <= n:
                        val[2] = 5
                else:
                    weights[vid] -= reduction
            release[pos] = amount
        for pos in sorted(release):
            self.release(pos, release[pos])
        for vid, val in sorted(registry.items()):
            stake = stakes[val[6]]
            if val[2] in (1, 2) and max(val[3], stake[4]) <= n and not stake[5]:
                old = weights.get(vid, 0)
                w = min(old + budget, self.money(stake[2]))
                if w >= floor:
                    weights[vid] = w
                    budget -= w - old
                    val[2] = 2
            if val[2] == 2 and val[8] == n:
                val[1], val[7], val[8] = val[7], ZERO, 0
        require(weights, "VALIDATOR_STATE")
        require(len(weights) <= 9619, "SIZE")
        nxt = {k: [*registry[k][:2], w] for k, w in weights.items()}
        if nxt != self.old:
            self.s["active"], self.s["validators"] = nxt, registry
            self.record(
                3,
                h("VALIDATOR-SET", b"").hex(),
                validator_set(self.old),
                validator_set(nxt),
            )

    def advance(self, ranking):
        counted = self.s["live"].copy()
        if self.height % self.length != 1:
            for vid in self.b["signers"]:
                counted[vid] += 1
        if self.height % self.length == 0:
            self.issue()
            self.boundary(counted)
            counted = dict.fromkeys(self.s["active"], 0)
        active = self.s["active"]
        previous = self.live
        self.s["live"] = counted
        self.live = vector(active, counted, self.height, self.length, True)
        self.record(10, h("LIVENESS-WINDOW", b"").hex(), previous, self.live)
        previous = self.priority
        self.s["priority"] = _advance_ranking(ranking, active)
        self.priority = vector(
            active, self.s["priority"], self.height, self.length, False
        )
        self.record(9, h("PROPOSER-SCHEDULE", b"").hex(), previous, self.priority)

    def check_schedules(self):
        pending = 0
        for activation, row in self.s["upgrades"].items():
            height = int(activation)
            if row[7] == 1:
                pending += 1
                require(height > self.height and pending == 1, "NETWORK")
            require(
                row[7] in (1, 3)
                and height > 1
                and (height - 1) % self.length == 0
                and row[:3] == [1, 2, self.ctx["rules"]]
                and ZERO not in row[4:6]
                and h("RULESET", u16(2) + raw("".join(row[4:7]))).hex() == row[3],
                "NETWORK",
            )
        previous = None
        for epoch in sorted(map(int, self.s["parameters"])):
            params = self.s["parameters"][str(epoch)]
            require(
                valid_parameters(params) and 0 <= epoch < MAX // self.length, "SUPPLY"
            )
            if previous is not None:
                changed = [i for i, x in enumerate(params) if previous[i] != x]
                require(len(changed) == 1 and changed[0] in PARAM_FIELDS, "SUPPLY")
            previous = params

    def apply(self, *, proposal=None):
        self.check_schedules()
        self.check(self.height == 1, parent=True)
        self.chain()
        ranking = _ranking(self.old, self.s["priority"])
        if proposal is not None:
            origin, creator, current, proposer = proposal
            expected_creator = _at_round(ranking[0], origin)
            expected_proposer = _at_round(ranking[0], current)
            require(origin <= current, "B_ENCODING")
            require(
                creator == expected_creator and proposer == expected_proposer,
                "B_PROPOSER",
            )
        signers = self.b["signers"]
        require(
            signers == sorted(set(signers)) and (self.height > 1 or not signers), "AUTH"
        )
        if self.height % self.length != 1:
            require(
                set(signers) <= set(self.old)
                and 3 * sum(self.old[k][2] for k in signers) > 2 * total(self.old),
                "AUTH",
            )
        require(self.p[8] <= self.b["price"] <= MAX, "SUPPLY")
        for snapshot in self.ctx["history"].values():
            require(
                all(row[2] > 0 for row in snapshot.values()) and total(snapshot) <= MAX,
                "SUPPLY",
            )
        require(
            all(
                0 <= n <= max(0, (self.height - 1) % self.length - 1)
                for n in self.s["live"].values()
            ),
            "SUPPLY",
        )
        pre_root = self.root().hex()
        evidence = self.b["evidence"]
        require(len(evidence) <= 32 and len(self.b["transactions"]) <= 4096, "SIZE")
        for message in self.b["transactions"]:
            require(len(message) <= self.p[3] * 2, "SIZE")
            tx = raw(message)
            self.txs.append(tx)
            self.transaction(tx)
            require(4 * self.units <= 3 * self.p[5], "SIZE")
        for index, ev in enumerate(evidence):
            require(index == 0 or evidence[index - 1]["id"] <= ev["id"], "ENCODING")
            self.slash(ev)
        self.decide()
        self.execute()
        self.advance(ranking)
        self.actions.clear()
        self.check()
        body_size = (
            20
            + sum(len(x) - 4 for x in self.txs)
            + sum(len(x) + 4 for x in self.records)
            + sum(ev["size"] - 4 for ev in evidence)
        )
        require(
            self.units <= self.p[5]
            and body_size <= self.p[4]
            and len(self.records) <= 4096,
            "SIZE",
        )
        params = at(self.s["parameters"], self.height // self.length)
        proofs = [raw(ev["bytes"]) for ev in evidence]
        body = obj(
            4,
            items([tx[8:] for tx in self.txs], structured=True)
            + items([proof[8:] for proof in proofs], structured=True)
            + items(self.records, structured=True),
        )
        require(len(body) == body_size == self.body_used, "SIZE")
        require(
            sum(len(r) - 4 for r in self.receipts) == self.nested_receipt_bytes,
            "SIZE",
        )
        activation = self.s["upgrades"].get(str(self.height + 1))
        next_version, next_rules = 1, self.ctx["rules"]
        if activation and activation[7] == 1:
            next_version, next_rules = activation[1], activation[3]
        return {
            "error": "",
            "pre_root": pre_root,
            "root": self.root().hex(),
            "next_version": next_version,
            "next_rules": next_rules,
            "body": body.hex(),
            "body_root": h("BODY", body).hex(),
            "evidence_root": merkle("evidence", proofs).hex(),
            "leaves": [v.hex() for v in leaves(self.tree())],
            "receipts": [r.hex() for r in self.receipts],
            "records": [r.hex() for r in self.records],
            "tx_root": merkle("tx", self.txs).hex(),
            "receipt_root": merkle("receipt", self.receipts).hex(),
            "next_set_root": set_root(self.s["active"]).hex(),
            "next_parameter_root": h("PARAMS", parameters(params)).hex(),
            "units": self.units,
        }


def run(data, *, proposal=None):
    """Optionally recheck (creation round, creator ID, proposal round, signer ID)
    from the authenticated header and proposal. Both IDs are lowercase hex.
    """
    try:
        return Block(data).apply(proposal=proposal)
    except Reject as exc:
        return {"error": str(exc)}
