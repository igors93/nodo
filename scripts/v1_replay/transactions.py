"""Parse canonical, signed kind-2 bytes and execute the fixed V1 registry."""

import re
from bisect import insort

from .governance import proposal_fields
from .state import (
    ACTIVE,
    AVAILABLE,
    DEPOSIT,
    EXITED,
    EXITING,
    JAILED,
    PENDING,
    RESERVE,
    SPENT,
    STAKED,
    UNBONDING,
    Position,
    Validator,
)
from .wire import (
    U64_MAX,
    ZERO,
    Reader,
    blob,
    checked,
    digest,
    require,
    u8,
    u32,
    valid_key,
    verify,
)

SURCHARGE = (0, 256, 128, 512, 512, 512, 512, 1024, 384, 384, 768, 768, 512, 1536)
PAYLOAD_SIZE = (0, 32, 0, 32, 32, 32, 32, 64, 32, 32, 72, None, 65, 32)


class Transaction:
    def __init__(self, ledger, encoded):
        self.ledger = ledger
        self.s = ledger.state
        self.params = ledger.params
        self.due = ledger.epoch + self.params.delay
        require(len(encoded) <= 2 * self.params.tx_bytes, "SIZE")
        try:
            raw = bytes.fromhex(encoded)
        except ValueError:
            raw = b""
        r = Reader(raw)
        r.prefix(2)
        chain, genesis, self.kind = r.blob(), r.take(), r.number(1)
        require(re.fullmatch(b"[a-z0-9_-]{1,64}", chain), "ENCODING")
        key = r.take()
        self.nonce, expiry, self.amount, self.fee = (r.number() for _ in range(4))
        count = r.number(4)
        require(r.pos + 32 * count <= len(raw), "ENCODING")
        require(count <= 128, "SIZE")
        self.inputs = [r.take() for _ in range(count)]
        require(self.inputs == sorted(self.inputs), "ENCODING")
        self.payload = r.blob()
        r.take(64)
        r.done()
        require(chain == ledger.chain and genesis == ledger.genesis, "NETWORK")
        require(1 <= self.kind <= 13, "TYPE")
        require(bool(self.amount) == (self.kind <= 6 or self.kind == 11), "TYPE")
        if self.kind == 11:
            proposal_fields(self.payload)
        else:
            require(len(self.payload) == PAYLOAD_SIZE[self.kind], "TYPE")
        if self.kind == 12:
            require(self.payload[32] in (1, 2, 3), "TYPE")

        self.sender = digest("ACCOUNT", key)
        self.account = self.s.accounts.get(self.sender)
        require(
            valid_key(key)
            and self.sender != RESERVE
            and (not self.account or self.account.key in (key, ZERO)),
            "AUTH",
        )
        verify(key, "SIGN/TX", raw, "AUTH")
        self.id = digest("TXID", raw)
        require(
            self.id not in ledger.seen and count == len(set(self.inputs)), "DUPLICATE"
        )
        require(
            ledger.height
            <= expiry
            <= checked(ledger.height + 2 * self.params.length, "HEIGHT"),
            "HEIGHT",
        )
        if self.kind in (3, 4, 6, 7, 8, 9):
            require(self.due < U64_MAX // self.params.length, "HEIGHT")
        require(self.nonce == (self.account.nonce if self.account else 0) + 1, "NONCE")
        ledger.seen.add(self.id)
        ledger.transactions.append(raw)
        ledger.body_size += len(raw) - 4
        self.key = key
        self.base = len(raw) + 92 + 1024 + 128 * count + SURCHARGE[self.kind]
        self.outputs = 0

    def check_price(self, units):
        require(units <= self.params.tx_units, "SIZE")
        require(
            self.params.fee_base + self.ledger.block["price"] * units <= self.fee, "FEE"
        )

    def consume(self):
        debit = self.amount if self.kind in (1, 2, 3, 6, 11) else 0
        needed = checked(self.fee + debit, "FEE")
        total = 0
        for key in self.inputs:
            lot = self.s.lots.get(key)
            require(lot and lot.status == AVAILABLE and lot.owner == self.sender, "LOT")
            total += lot.amount
            lot.status = SPENT
        if self.kind == 1:
            require(self.payload not in (RESERVE, self.sender), "LOT")
        require(self.account and total >= needed, "BALANCE")
        self.account.balance -= total
        self.account.key = self.key
        self.account.nonce = self.nonce
        self.s.supply[2] = checked(
            self.s.supply[2] + self.fee + (debit if self.kind == 2 else 0)
        )
        return total - needed

    def output(
        self, index, amount, status=AVAILABLE, owner=None, origin=None, unlock=0
    ):
        key = digest("LOT", self.id + u32(index))
        owner = owner or self.sender
        self.outputs += 1
        if status == AVAILABLE:
            self.ledger.credit(owner, amount)
        return self.ledger.output(key, origin or self.id, owner, amount, status, unlock)

    def owned(self, pid):
        pos = self.s.stakes.get(pid)
        require(pos and pos.owner == self.sender, "STAKE_OWNER")
        return pos

    def stake(self, change):
        if self.kind == 3:
            require(self.payload not in self.s.validators, "STAKE_STATE")
            pid = digest("POSITION", self.id)
            require(pid not in self.s.stakes, "DUPLICATE")
            lot = self.output(0, self.amount, STAKED)
            self.s.stakes[pid] = Position(
                self.sender, self.payload, [lot], [], checked(self.due, "HEIGHT")
            )
            return
        pos = self.owned(self.payload)
        v = self.s.validators.get(pos.validator)
        bound = v and v.position == self.payload
        if self.kind == 6:
            require(
                not pos.amount
                and len(pos.locked) + len(pos.unbonding) < 128
                and (not bound or v.status not in (EXITING, EXITED)),
                "STAKE_STATE",
            )
            insort(pos.locked, self.output(0, self.amount, STAKED))
            pos.eligible = checked(self.due, "HEIGHT")
        elif self.kind == 4:
            remainder = self.s.locked(pos) - self.amount
            require(not pos.amount and remainder >= 0, "STAKE_STATE")
            if bound:
                require(
                    v.status in (JAILED, EXITED)
                    or (v.status == ACTIVE and remainder >= self.params.minimum),
                    "STAKE_STATE",
                )
            pos.amount, pos.epoch = self.amount, checked(self.due, "HEIGHT")
        else:
            if bound:
                require(
                    all(
                        bytes.fromhex(e["validator"]) != pos.validator
                        for e in self.ledger.block["evidence"]
                    ),
                    "STAKE_STATE",
                )
            due = self.amount
            for key in pos.unbonding.copy():
                old = self.s.lots[key]
                if old.unlock > self.ledger.now:
                    continue
                old.status = SPENT
                pos.unbonding.remove(key)
                due -= old.amount
                if due <= 0:
                    break
            require(due <= 0, "STAKE_STATE")
            self.output(0, change + self.amount)
            if due < 0:
                remainder = self.output(
                    1, -due, UNBONDING, origin=old.origin, unlock=old.unlock
                )
                insort(pos.unbonding, remainder)

    def check_key(self, key):
        require(
            valid_key(key)
            and digest("VALIDATOR", key) not in self.s.validators
            and all(
                key not in (v.key, v.pending_key) for v in self.s.validators.values()
            ),
            "VALIDATOR_KEY",
        )

    def validator(self):
        first = self.payload[:32]
        if self.kind == 7:
            pid = self.payload[32:]
            pos = self.owned(pid)
            self.check_key(first)
            require(digest("VALIDATOR", first) == pos.validator, "VALIDATOR_KEY")
            require(
                not pos.amount and self.s.locked(pos) >= self.params.minimum,
                "VALIDATOR_STATE",
            )
            self.s.validators[pos.validator] = Validator(
                self.sender, first, PENDING, checked(self.due, "HEIGHT"), 0, 0, pid
            )
            return
        if self.kind == 10:
            self.check_key(self.payload[32:64])
        v = self.s.validators.get(first)
        require(v and v.owner == self.sender, "VALIDATOR_STATE")
        pos = self.s.stakes[v.position]
        if self.kind == 8:
            require(v.status in (ACTIVE, PENDING) and not pos.amount, "VALIDATOR_STATE")
            v.exit = checked(self.due, "HEIGHT")
            if v.status == PENDING:
                v.status = EXITED
                pos.amount, pos.epoch = self.s.locked(pos), v.exit
            else:
                v.status = EXITING
            v.pending_key, v.rotation = ZERO, 0
        elif self.kind == 9:
            require(
                v.status == JAILED
                and first not in self.s.active
                and v.jail <= self.ledger.now
                and not pos.amount
                and self.s.locked(pos) >= self.params.minimum,
                "VALIDATOR_STATE",
            )
            v.status, v.activation, v.jail = PENDING, checked(self.due, "HEIGHT"), 0
        else:
            epoch = int.from_bytes(self.payload[64:], "big")
            require(
                v.status == ACTIVE
                and v.pending_key == ZERO
                and self.due <= epoch < U64_MAX // self.params.length,
                "VALIDATOR_STATE",
            )
            v.pending_key, v.rotation = self.payload[32:64], epoch

    def apply(self, governance):
        # On a failing domain predicate only the zero-effect floor is knowable.
        self.check_price(self.base)
        change = self.consume()
        if self.kind == 1:
            self.output(0, self.amount, owner=self.payload)
        elif 3 <= self.kind <= 6:
            self.stake(change)
        elif 7 <= self.kind <= 10:
            self.validator()
        elif self.kind == 11:
            deposit = self.output(0, self.amount, DEPOSIT)
            governance.propose(self.id, self.payload, deposit, self.amount)
        elif self.kind == 12:
            governance.vote(self.payload, self.sender)
        elif self.kind == 13:
            governance.execute(self.payload)
        if change and self.kind != 5:
            self.output(1, change)

        values = self.s.values()
        effects = [
            digest("EFFECT", u8(tag) + blob(key))
            for (tag, key), v in sorted(values.items())
            if self.ledger.previous.get((tag, key)) != v
        ]
        require(len(effects) <= 256 and self.outputs <= 2, "SIZE")
        units = self.base + (32 + 64) * len(effects) + 256 * self.outputs
        self.check_price(units)
        require(self.ledger.units + units <= 3 * self.params.block_units // 4, "SIZE")
        self.ledger.receipt(self.id, units, self.fee, effects, values)
