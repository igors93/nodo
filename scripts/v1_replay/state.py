"""Materialize replay inputs as typed records and derive canonical state bytes."""

from collections import Counter
from dataclasses import dataclass

from .wire import (
    I64_MAX,
    ZERO,
    array,
    blob,
    checked,
    digest,
    i64,
    obj,
    require,
    root,
    u8,
    u16,
    u32,
    u64,
    valid_key,
)

AVAILABLE, STAKED, UNBONDING, TREASURY, SPENT, BURNED, DEPOSIT = range(1, 8)
PENDING, ACTIVE, EXITING, JAILED, EXITED = range(1, 6)
OPEN, APPROVED, REJECTED, EXECUTED, EXPIRED = range(1, 6)
RESERVE = digest("TREASURY")


@dataclass
class Account:
    nonce: int = 0
    balance: int = 0
    key: bytes = ZERO

    def wire(self):
        return u64(self.nonce) + u64(self.balance) + self.key


@dataclass
class Lot:
    origin: bytes
    owner: bytes
    amount: int
    created: int
    status: int
    unlock: int = 0

    def wire(self):
        return (
            self.origin
            + self.owner
            + u64(self.amount)
            + u64(self.created)
            + u8(self.status)
            + i64(self.unlock)
        )


@dataclass
class Position:
    owner: bytes
    validator: bytes
    locked: list[bytes]
    unbonding: list[bytes]
    eligible: int
    amount: int = 0
    epoch: int = 0

    def wire(self):
        return (
            self.owner
            + self.validator
            + array(self.locked)
            + array(self.unbonding)
            + u64(self.eligible)
            + u64(self.amount)
            + u64(self.epoch)
        )


@dataclass
class Validator:
    owner: bytes
    key: bytes
    status: int
    activation: int
    exit: int
    jail: int
    position: bytes
    pending_key: bytes = ZERO
    rotation: int = 0

    def wire(self):
        return (
            self.owner
            + self.key
            + u8(self.status)
            + u64(self.activation)
            + u64(self.exit)
            + i64(self.jail)
            + self.position
            + self.pending_key
            + u64(self.rotation)
        )


@dataclass
class Proposal:
    kind: int
    action: bytes
    deposit: bytes
    opens: int
    closes: int
    expiry: int
    decision: int = OPEN

    def wire(self):
        return (
            u8(self.kind)
            + blob(self.action)
            + self.deposit
            + u64(self.opens)
            + u64(self.closes)
            + u64(self.expiry)
            + u8(self.decision)
        )


@dataclass
class Upgrade:
    source: int
    target: int
    previous: bytes
    rules: bytes
    bundle: bytes
    vectors: bytes
    migration: bytes
    status: int = 1

    def wire(self):
        return (
            u16(self.source)
            + u16(self.target)
            + self.previous
            + self.rules
            + self.bundle
            + self.vectors
            + self.migration
            + u8(self.status)
        )


@dataclass(frozen=True)
class Member:
    owner: bytes
    key: bytes
    weight: int

    def wire(self):
        return self.owner + self.key + u64(self.weight) + u8(ACTIVE)


@dataclass
class Parameters:
    length: int
    interval: int
    minimum: int
    tx_bytes: int
    block_bytes: int
    block_units: int
    tx_units: int
    fee_base: int
    fee_floor: int
    deposit: int
    spend_cap: int
    timelock: int
    churn: int
    delay: int
    unbonding: int
    evidence_age: int
    trust: int
    skew: int
    vote_bps: int
    proposal_bps: int
    jail: int

    def wire(self):
        return obj(
            11,
            u64(self.length)
            + u64(self.interval)
            + u64(self.minimum)
            + u32(self.tx_bytes)
            + u32(self.block_bytes)
            + u64(self.block_units)
            + u64(self.tx_units)
            + u64(self.fee_base)
            + u64(self.fee_floor)
            + u64(self.deposit)
            + u64(self.spend_cap)
            + u64(self.timelock)
            + u16(self.churn)
            + u64(self.delay)
            + u64(self.unbonding)
            + u64(self.evidence_age)
            + u64(self.trust)
            + u64(self.skew)
            + u16(self.vote_bps)
            + u16(self.proposal_bps)
            + u64(self.jail),
        )

    def validate(self, code):
        require(
            0 < self.interval <= 300
            and min(self.minimum, self.deposit, self.spend_cap, self.timelock) > 0
            and 86400 <= self.interval * self.length <= 604800
            and 428 <= self.tx_bytes <= 262144
            and self.tx_bytes + 64034 <= self.block_bytes <= 1048576
            and 5000000 <= self.block_units <= 16777216
            and self.tx_bytes + 44124
            <= self.tx_units
            <= min(4194304, self.block_units // 2)
            and self.fee_floor > 0
            and self.fee_base + self.fee_floor * self.tx_units < 2**64
            and 1 <= self.churn <= 3333
            and self.delay >= 2
            and self.unbonding >= 28 * 86400
            and 0 < self.evidence_age <= 21 * 86400
            and 0 < self.trust <= 14 * 86400
            and 0 < self.skew <= 30
            and 1 <= self.vote_bps <= 10000
            and 1 <= self.proposal_bps <= 10000
            and self.jail >= self.unbonding
            and 1 + self.delay * self.length * self.interval + self.jail <= I64_MAX,
            code,
        )


def decode_set(table):
    return {
        bytes.fromhex(k): Member(bytes.fromhex(o), bytes.fromhex(c), w)
        for k, (o, c, w) in table.items()
    }


def set_bytes(members):
    require(members, "SUPPLY")
    require(len(members) <= 9619, "SIZE")
    entries = [blob(k + m.wire()) for k, m in sorted(members.items())]
    return obj(10, array(entries))


def set_root(members):
    return digest("VALSET", set_bytes(members))


def schedule(members, last, vector, length=None):
    require(members.keys() == vector.keys(), "SUPPLY")
    start = set_root(members) + u64(last)
    if length is None:
        require(all(-(1 << 127) <= p < 1 << 127 for p in vector.values()), "SUPPLY")
        values = [
            blob(k + vector[k].to_bytes(16, "big", signed=True))
            for k in sorted(members)
        ]
    else:
        require(length > 0, "SUPPLY")
        epoch, offset = divmod(last, length)
        start += u64(epoch) + u64(max(0, offset - 1))
        values = [
            blob(k + u64(m.weight) + u64(vector[k])) for k, m in sorted(members.items())
        ]
    return start + u64(sum(m.weight for m in members.values())) + array(values)


def decode_row(row):
    """Only the context tables use hexadecimal. Consensus values are always bytes."""

    def value(item):
        if isinstance(item, str):
            return bytes.fromhex(item)
        if isinstance(item, list):
            return [bytes.fromhex(k) for k in item]
        return item

    return tuple(value(item) for item in row)


class State:
    def __init__(self, data, last):
        def read(table, cls, key=bytes.fromhex):
            return {key(k): cls(*decode_row(row)) for k, row in data[table].items()}

        self.accounts = read("accounts", Account)
        self.lots = read("lots", Lot)
        self.stakes = read("stakes", Position)
        self.validators = read("validators", Validator)
        self.proposals = read("proposals", Proposal)
        self.votes = read("votes", lambda *v: v)
        self.spends = read("spends", lambda *v: v)
        self.supply = data["supply"].copy()
        self.parameters = read("parameters", Parameters, int)
        self.evidence = read("evidence", lambda *v: v)
        self.upgrades = read("upgrades", Upgrade, int)
        self.priority = {bytes.fromhex(k): p for k, p in data["priority"].items()}
        self.live = {bytes.fromhex(k): n for k, n in data["live"].items()}
        self.active = decode_set(data["active"])
        self.proposer_bytes = schedule(self.active, last, self.priority)
        self.live_bytes = schedule(
            self.active, last, self.live, self.parameters[0].length
        )

    def parameters_at(self, epoch):
        return self.parameters[max(k for k in self.parameters if k <= epoch)]

    def locked(self, position):
        return sum(self.lots[k].amount for k in position.locked)

    def audit_lots(self, height):
        """Check backing independently of the debits applied by each handler."""
        genesis, minted, burns, slashes = map(checked, self.supply)
        require(
            genesis and sum(row[2] for row in self.evidence.values()) == slashes,
            "SUPPLY",
        )
        expected = checked(checked(genesis + minted) - burns - slashes)
        balances = Counter()
        live = reserve = initial_reserve = allocated = issued = 0
        for key, lot in self.lots.items():
            require(
                0 < checked(lot.amount) and AVAILABLE <= lot.status <= DEPOSIT
                and 0 <= lot.created <= height, "SUPPLY"
            )
            if not lot.created:
                allocated += lot.amount
            if lot.owner == RESERVE:
                require(lot.status in (TREASURY, SPENT) and not lot.unlock, "SUPPLY")
                if lot.status == TREASURY:
                    reserve += lot.amount
                if not lot.created:
                    initial_reserve += lot.amount
                elif lot.origin == key:
                    require(lot.created % self.parameters[0].length == 0, "SUPPLY")
                    issued += lot.amount
                else:
                    payment = self.lots.get(digest("TREASURY-LOT", lot.origin + u32(0)))
                    require(
                        lot.origin in self.spends and payment
                        and payment.created == lot.created
                        and key == digest("TREASURY-LOT", lot.origin + u32(1)),
                        "SUPPLY",
                    )
            else:
                require(lot.owner in self.accounts, "SUPPLY")
            if lot.status in (SPENT, BURNED):
                continue
            require(
                lot.unlock > 0 if lot.status == UNBONDING else lot.unlock == 0, "SUPPLY"
            )
            live += lot.amount
            if lot.status == TREASURY:
                require(lot.owner == RESERVE, "SUPPLY")
            else:
                require(lot.owner in self.accounts, "SUPPLY")
                if lot.status == AVAILABLE:
                    balances[lot.owner] += lot.amount
                elif lot.status == DEPOSIT:
                    require(lot.amount >= self.parameters[0].deposit, "SUPPLY")
        require(live == expected and RESERVE not in self.accounts, "SUPPLY")
        for owner, account in self.accounts.items():
            require(
                account.balance == balances[owner]
                and (
                    account.nonce == 0
                    if account.key == ZERO
                    else digest("ACCOUNT", account.key) == owner
                ),
                "SUPPLY",
            )

        assigned = set()
        for pos in self.stakes.values():
            require(pos.owner in self.accounts, "SUPPLY")
            require(len(pos.locked) + len(pos.unbonding) <= 256, "SUPPLY")
            for ids, status in ((pos.locked, STAKED), (pos.unbonding, UNBONDING)):
                require(ids == sorted(set(ids)) and assigned.isdisjoint(ids), "SUPPLY")
                for k in ids:
                    lot = self.lots.get(k)
                    require(
                        lot and lot.status == status and lot.owner == pos.owner,
                        "SUPPLY",
                    )
                assigned.update(ids)
            require(
                0 <= pos.amount <= self.locked(pos)
                and bool(pos.epoch) == bool(pos.amount),
                "SUPPLY",
            )
        deposits = []
        used = Counter()
        for pid in self.spends:
            payment = self.proposals.get(pid)
            require(payment and payment.kind == 2 and payment.decision == EXECUTED, "SUPPLY")
            account, units, when = self.spends[pid]
            paid = self.lots.get(digest("TREASURY-LOT", pid + u32(0)))
            used[when] += units
            require(
                paid and paid.origin == pid and paid.owner == account and account != RESERVE
                and paid.amount == units and paid.status in (AVAILABLE, SPENT)
                and not paid.unlock and paid.created > 0
                and (paid.created - 1) // self.parameters[0].length == when
                and used[when] <= self.parameters_at(when).spend_cap
                and payment.action == account + u64(units)
                and payment.closes + self.parameters[0].timelock
                <= when
                < payment.expiry,
                "SUPPLY",
            )
        require(
            allocated == genesis and issued == minted
            and reserve + sum(used.values()) == initial_reserve + minted,
            "SUPPLY",
        )
        for proposal_id, proposal in self.proposals.items():
            escrow = self.lots.get(proposal.deposit)
            require(
                escrow
                and escrow.origin == proposal_id and escrow.created > 0
                and (escrow.created - 1) // self.parameters[0].length + 1 == proposal.opens
                and escrow.amount >= self.parameters[0].deposit and not escrow.unlock
                and escrow.status in {OPEN: (DEPOSIT,), REJECTED: (BURNED,)}.get(
                    proposal.decision, (AVAILABLE, SPENT)
                )
                and digest("LOT", proposal_id + u32(0)) == proposal.deposit,
                "SUPPLY",
            )
            if proposal.decision == OPEN:
                deposits.append(proposal.deposit)
        require(
            len(deposits) == len(set(deposits))
            and set(deposits)
            == {k for k, lot in self.lots.items() if lot.status == DEPOSIT},
            "SUPPLY",
        )
        require(
            assigned
            == {k for k, lot in self.lots.items() if lot.status in (STAKED, UNBONDING)},
            "SUPPLY",
        )

    def audit(self, height, genesis_state=False):
        self.audit_lots(height)
        # The execution flag precedes the monetary effect in user order.
        # At either complete boundary every executed payment must be present.
        completed = {
            pid
            for pid, p in self.proposals.items()
            if p.kind == 2 and p.decision == EXECUTED
        }
        require(completed == self.spends.keys(), "SUPPLY")
        keys = set()
        for vid, v in self.validators.items():
            pos = self.stakes.get(v.position)
            require(pos and pos.owner == v.owner and pos.validator == vid, "SUPPLY")
            if v.status in (ACTIVE, EXITING):
                require(vid in self.active, "SUPPLY")
            require((v.pending_key == ZERO) == (v.rotation == 0), "SUPPLY")
            for key in [v.key] + ([v.pending_key] if v.rotation else []):
                require(key not in keys and valid_key(key), "SUPPLY")
                keys.add(key)
        if genesis_state:
            require(
                len(self.active) >= 4
                and self.active.keys() == self.validators.keys()
                and len(self.stakes) == len(self.validators),
                "SUPPLY",
            )
        offenders = {v for _, v, _ in self.evidence.values()}
        for vid, member in self.active.items():
            v = self.validators.get(vid)
            require(
                v
                and v.status in (ACTIVE, EXITING, JAILED)
                and v.owner == member.owner
                and v.key == member.key
                and member.weight >= max(1, self.parameters[0].minimum),
                "SUPPLY",
            )
            # A mid-epoch slash cannot change the historical voting set.
            locked = self.locked(self.stakes[v.position])
            require(
                vid in offenders if v.status == JAILED else locked >= member.weight,
                "SUPPLY",
            )
            if genesis_state:
                require(
                    v.status == ACTIVE
                    and digest("VALIDATOR", v.key) == vid
                    and locked == member.weight,
                    "SUPPLY",
                )
        checked(sum(m.weight for m in self.active.values()))

    def values(self):
        values = {}
        for tag, table in enumerate(
            [self.accounts, self.lots, self.stakes, self.validators, self.proposals], 1
        ):
            for key, item in table.items():
                values[tag, key] = item.wire()
        for key, (choice, weight) in self.votes.items():
            values[6, key] = u8(choice) + u64(weight)
        for key, (owner, amount, epoch) in self.spends.items():
            values[7, key] = owner + u64(amount) + u64(epoch)
        values[8, ZERO] = b"".join(map(u64, self.supply))
        for epoch, params in self.parameters.items():
            values[9, u64(epoch)] = params.wire()
        for key, (height, offender, slash) in self.evidence.items():
            values[10, key] = u64(height) + offender + u64(slash)
        for height, upgrade in self.upgrades.items():
            values[11, u64(height)] = upgrade.wire()
        values[12, ZERO] = self.proposer_bytes
        values[13, ZERO] = self.live_bytes
        return values


def leaves(values):
    return [
        u8(tag) + blob(key) + blob(data) for (tag, key), data in sorted(values.items())
    ]


def state_root(values):
    return root("state", leaves(values))
