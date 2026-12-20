"""One private working copy per block. Rejection discards the entire copy."""

from .state import (
    AVAILABLE,
    STAKED,
    SPENT,
    UNBONDING,
    BURNED,
    RESERVE,
    TREASURY,
    Account,
    Lot,
    State,
    decode_set,
    leaves,
    set_bytes,
    set_root,
    state_root,
)
from .wire import (
    I64_MAX,
    U64_MAX,
    ZERO,
    Reader,
    array,
    blob,
    checked,
    digest,
    obj,
    require,
    root,
    u8,
    u16,
    u64,
    valid_key,
)


class Ledger:
    def __init__(self, context):
        self.chain = context["chain"].encode("ascii")
        self.genesis = bytes.fromhex(context["genesis"])
        self.rules = bytes.fromhex(context["rules"])
        require(
            self.rules != ZERO and len(self.rules) == len(self.genesis) == 32, "NETWORK"
        )
        self.history = {
            int(e): decode_set(table) for e, table in context["history"].items()
        }
        self.issuance = context["issuance"]
        self.block = context["block"]
        self.height = checked(self.block["height"], "HEIGHT")
        self.now = self.block["time"]
        require(0 < self.height < U64_MAX and 0 < self.now <= I64_MAX, "HEIGHT")
        require("0" in context["state"]["parameters"], "SUPPLY")
        self.state = State(context["state"], self.height - 1)
        self.epoch, self.offset = divmod(
            self.height - 1, self.state.parameters[0].length
        )
        self.params = self.state.parameters_at(self.epoch)
        self.boundary = self.offset + 1 == self.params.length
        require(
            sum(u.status == 1 for u in self.state.upgrades.values()) <= 1, "NETWORK"
        )
        for height, upgrade in self.state.upgrades.items():
            rules = digest(
                "RULESET",
                u16(upgrade.target)
                + upgrade.bundle
                + upgrade.vectors
                + upgrade.migration,
            )
            require(
                upgrade.source == 1
                and upgrade.target == 2
                and upgrade.previous == self.rules
                and upgrade.rules == rules
                and upgrade.bundle != ZERO
                and upgrade.vectors != ZERO
                and height > 1
                and (height - 1) % self.params.length == 0,
                "NETWORK",
            )
            require(
                upgrade.status == 3 or (upgrade.status == 1 and height > self.height),
                "NETWORK",
            )
        previous = None
        for epoch, params in sorted(self.state.parameters.items()):
            params.validate("SUPPLY")
            require(0 <= epoch < U64_MAX // self.params.length, "SUPPLY")
            if previous:
                changes = {
                    field
                    for field, value in vars(params).items()
                    if getattr(previous, field) != value
                }
                require(
                    len(changes) == 1
                    and changes
                    <= {
                        "fee_base",
                        "fee_floor",
                        "tx_bytes",
                        "block_bytes",
                        "tx_units",
                        "block_units",
                        "spend_cap",
                    },
                    "SUPPLY",
                )
            previous = params
        self.state.audit(self.height - 1, genesis_state=self.height == 1)
        require(len(context["genesis_bytes"]) <= 2 * 1048576, "SIZE")
        self.check_genesis(bytes.fromhex(context["genesis_bytes"]))
        self.audit_context()
        self.previous = self.state.values()
        self.pre_root = state_root(self.previous)
        self.transactions = []
        self.proofs = []
        self.seen = set()
        self.receipts = []
        self.records = []
        self.units = 0
        self.body_size = 20
        # Subtract each actual framed receipt from ADR 0009's transport budget.
        self.remaining_artifact_bytes = 2096313
        require(
            len(self.block["transactions"]) <= 4096
            and len(self.block["evidence"]) <= 32,
            "SIZE",
        )

    def check_genesis(self, raw):
        require(len(raw) <= 1048576, "SIZE")
        require(digest("GENESIS", raw) == self.genesis, "NETWORK")
        s = self.state
        r = Reader(raw, "NETWORK")
        r.prefix(1)
        chain = r.blob()
        genesis_time = r.number(signed=True)
        rules = r.take()
        require(
            chain == self.chain
            and genesis_time > 0
            and rules == self.rules,
            "NETWORK",
        )
        p0 = s.parameters[0]
        require(r.blob() == p0.wire()[8:], "NETWORK")
        require(
            genesis_time + p0.delay * p0.length * p0.interval + p0.jail <= I64_MAX,
            "NETWORK",
        )
        validators = r.blob()
        accounts = r.take(32 * r.count(32))
        for offset in range(0, len(accounts), 32):
            key = accounts[offset : offset + 32]
            account = s.accounts.get(digest("ACCOUNT", key))
            require(account and account.key == key, "SUPPLY")
        lots = [r.blob() for _ in range(r.count(109))]
        genesis_total = 0
        for lot in lots:
            entry = Reader(lot, "SUPPLY")
            key, origin, owner = entry.take(), entry.take(), entry.take()
            units, status = entry.number(), entry.number(1)
            entry.done()
            current = s.lots.get(key)
            require(
                current and current.origin == origin and current.owner == owner
                and not current.created and current.amount == units
                and status in (AVAILABLE, STAKED, TREASURY)
                and (current.status in (status, SPENT)
                     or status == STAKED and current.status in (UNBONDING, BURNED))
                and (status == STAKED or not current.unlock),
                "SUPPLY",
            )
            genesis_total += units
        require(genesis_total == s.supply[0], "SUPPLY")
        if 0 in self.history:
            require(set_bytes(self.history[0])[8:] == validators, "SUPPLY")
        positions = [r.blob() for _ in range(r.count(104))]
        for row in positions:
            entry = Reader(row, "SUPPLY")
            sid, owner, vid = entry.take(), entry.take(), entry.take()
            stake, validator = s.stakes.get(sid), s.validators.get(vid)
            require(stake and stake.owner == owner and stake.validator == vid
                    and validator and validator.position == sid, "SUPPLY")
            for _ in range(entry.count(32)):
                key = entry.take()
                current = s.lots.get(key)
                require(current and (current.status != STAKED or key in stake.locked)
                        and (current.status != UNBONDING or key in stake.unbonding), "SUPPLY")
            entry.done()
        require(r.count(28) == len(self.issuance), "NETWORK")
        previous = -1
        capacity = s.supply[0]
        issued = 0
        # Verify every completed emission, including treasury inputs that
        # have since been consumed. Bound this loop by the actual inventory.
        origins = {key for key, lot in s.lots.items()
                   if lot.owner == RESERVE and lot.created and key == lot.origin}
        for start, end, amount in self.issuance:
            require(previous < start <= end and start > 0 and amount > 0, "SUPPLY")
            require(r.blob() == u64(start) + u64(end) + u64(amount), "NETWORK")
            capacity = checked(capacity + (end - start + 1) * amount)
            if self.epoch > start:
                due = range(start, min(self.epoch, end + 1))
                require(due.stop - due.start <= len(origins), "SUPPLY")
                for epoch in due:
                    key = digest("ISSUANCE", self.genesis + u64(epoch))
                    require(key in origins and s.lots[key].amount == amount
                            and s.lots[key].created == (epoch + 1) * p0.length, "SUPPLY")
                    origins.remove(key)
                    issued += amount
            previous = end
        require(not origins, "SUPPLY")
        r.done()
        # Distinct live stake backs every member, so this bounds all later sets.
        require(capacity < 9620 * s.parameters[0].minimum, "SUPPLY")
        require(issued == s.supply[1], "SUPPLY")
        if self.height != 1:
            return
        require(validators == set_bytes(s.active)[8:], "SUPPLY")
        require(
            accounts == b"".join(a.key for _, a in sorted(s.accounts.items())), "SUPPLY"
        )
        require(
            lots
            == [
                k + x.origin + x.owner + u64(x.amount) + u8(x.status)
                for k, x in sorted(s.lots.items())
            ],
            "SUPPLY",
        )
        require(
            positions
            == [
                k + p.owner + p.validator + array(p.locked)
                for k, p in sorted(s.stakes.items())
            ],
            "SUPPLY",
        )
        require(
            not any((s.votes, s.proposals, s.spends, s.evidence, s.upgrades))
            and len(s.parameters) == 1
            and not any(s.supply[1:])
            and not any(s.priority.values())
            and all(a.nonce == 0 and valid_key(a.key) for a in s.accounts.values())
            and all(
                x.created == 0 and x.status in (AVAILABLE, STAKED, TREASURY)
                for x in s.lots.values()
            )
            and all(
                not (p.amount or p.eligible) and 1 <= len(p.locked) <= 128
                for p in s.stakes.values()
            )
            and all(
                not (v.exit or v.activation or v.rotation or v.jail)
                for v in s.validators.values()
            ),
            "SUPPLY",
        )

    def audit_context(self):
        s = self.state
        require(all(when <= self.epoch for _, _, when in s.spends.values()), "SUPPLY")
        total = sum(m.weight for m in s.active.values())
        self.signers = [bytes.fromhex(k) for k in self.block["signers"]]
        require(self.signers == sorted(set(self.signers)), "AUTH")
        if self.height == 1:
            require(not self.signers, "AUTH")
        elif self.offset:
            require(
                s.active.keys() >= set(self.signers)
                and 3 * sum(s.active[k].weight for k in self.signers) > 2 * total,
                "AUTH",
            )
        observed = max(0, self.offset - 1)
        require(
            all(0 <= n <= observed for n in s.live.values())
            and sum(s.priority.values()) == 0
            and max(s.priority.values()) - min(s.priority.values()) <= 2 * total + 1,
            "SUPPLY",
        )
        require(checked(self.block["price"]) >= self.params.fee_floor, "SUPPLY")
        for snapshot in self.history.values():
            require(all(m.weight > 0 for m in snapshot.values()), "SUPPLY")
            checked(sum(m.weight for m in snapshot.values()))
        for key, (choice, weight) in s.votes.items():
            p = s.proposals.get(key[:32])
            require(p and choice in (1, 2, 3) and weight > 0, "SUPPLY")
            voter = self.history.get(p.opens, {}).get(key[32:])
            require(voter and voter.weight == weight, "SUPPLY")

    def deadline(self, duration):
        require(self.now + duration <= I64_MAX, "HEIGHT")
        return self.now + duration

    def credit(self, owner, amount):
        account = self.state.accounts.setdefault(owner, Account())
        account.balance = checked(account.balance + amount)

    def output(self, key, origin, owner, amount, status, unlock=0):
        require(key not in self.state.lots and checked(amount), "LOT")
        self.state.lots[key] = Lot(origin, owner, amount, self.height, status, unlock)
        return key

    def receipt(self, key, units, fee, effects, values):
        self.state.audit_lots(self.height)
        self.units = checked(self.units + units, "SIZE")
        fields = key + u64(units) + u64(fee) + array(effects) + state_root(values)
        self.remaining_artifact_bytes -= 4 + len(fields)
        require(
            self.units <= self.params.block_units
            and self.body_size <= self.params.block_bytes
            and self.body_size <= self.remaining_artifact_bytes,
            "SIZE",
        )
        self.receipts.append(obj(5, fields))
        self.previous = values

    def record(self, tag, affected, primary, *, set_pair=None, surcharge=0):
        """Commit a transition only after every one of its effects has been applied."""
        values = self.state.values()
        if set_pair is not None:
            before, after = set_pair
        else:
            before, after = self.previous.get(primary), values[primary]
        prior_hash = ZERO if before is None else digest("STATE-VALUE", before)
        value = after if tag == 8 else digest("STATE-VALUE", after)
        record = u8(tag) + affected + prior_hash + blob(value)
        self.records.append(record)
        require(len(self.records) <= 4096, "SIZE")
        self.body_size += 4 + len(record)
        units = 4 + len(record) + 124 + 1024 + 64 + surcharge
        self.receipt(digest("RECORD", record), units, 0, [affected], values)

    def result(self):
        self.state.audit(self.height)
        next_params = self.state.parameters_at(self.epoch + self.boundary)
        next_entry = self.state.upgrades.get(checked(self.height + 1, "HEIGHT"))
        upgrading = next_entry and next_entry.status == 1
        body = obj(
            4,
            array([blob(t[8:]) for t in self.transactions])
            + array([blob(e[8:]) for e in self.proofs])
            + array([blob(r) for r in self.records]),
        )
        require(len(body) == self.body_size, "SIZE")
        return {
            "error": "",
            "body": body.hex(),
            "body_root": digest("BODY", body).hex(),
            "evidence_root": root("evidence", self.proofs).hex(),
            "next_version": next_entry.target if upgrading else 1,
            "next_rules": (next_entry.rules if upgrading else self.rules).hex(),
            "pre_root": self.pre_root.hex(),
            "leaves": [v.hex() for v in leaves(self.previous)],
            "root": state_root(self.previous).hex(),
            "receipts": [r.hex() for r in self.receipts],
            "records": [r.hex() for r in self.records],
            "receipt_root": root("receipt", self.receipts).hex(),
            "tx_root": root("tx", self.transactions).hex(),
            "next_set_root": set_root(self.state.active).hex(),
            "next_parameter_root": digest("PARAMS", next_params.wire()).hex(),
            "units": self.units,
        }
