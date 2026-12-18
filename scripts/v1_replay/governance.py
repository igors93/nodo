"""Snapshot governance. Admission reserves effects, settlement writes them in body order."""

from dataclasses import replace

from .state import (
    APPROVED,
    AVAILABLE,
    BURNED,
    DEPOSIT,
    EXECUTED,
    EXPIRED,
    OPEN,
    REJECTED,
    RESERVE,
    SPENT,
    TREASURY,
    Proposal,
    Upgrade,
)
from .wire import U64_MAX, ZERO, Reader, checked, digest, require, u32, u64

PARAMETER, SPEND, TEXT, UPGRADE, CANCEL = range(1, 6)
FIELDS = (
    "fee_base",
    "fee_floor",
    "tx_bytes",
    "block_bytes",
    "tx_units",
    "block_units",
    "spend_cap",
)
LENGTHS = {PARAMETER: 17, SPEND: 40, TEXT: 0, UPGRADE: 106, CANCEL: 40}


def proposal_fields(payload):
    r = Reader(payload, "TYPE")
    kind = r.number(1)
    r.take()  # title hash, committed only by the transaction
    action, expiry = r.blob(), r.number()
    r.done()
    require(LENGTHS.get(kind) == len(action), "TYPE")
    if kind == PARAMETER:
        require(1 <= action[0] <= len(FIELDS), "TYPE")
    return kind, action, expiry


class Governance:
    def __init__(self, ledger):
        self.ledger = ledger
        self.state = ledger.state
        self.epoch = ledger.epoch
        self.scheduled = self.state.parameters.copy()
        self.upgrades = self.state.upgrades.copy()
        self.remaining = sum(
            l.amount for l in self.state.lots.values() if l.status == TREASURY
        )
        self.spent = sum(
            n for _, n, epoch in self.state.spends.values() if epoch == self.epoch
        )
        self.queue = []
        self.upgrade_action = False

    def action(self, kind, action, code):
        require(LENGTHS.get(kind) == len(action), code)
        r = Reader(action, code)
        if kind == PARAMETER:
            tag, value, epoch = r.number(1), r.number(), r.number()
            last = max(self.scheduled)
            require(
                1 <= tag <= len(FIELDS)
                and self.epoch + 2 <= epoch < U64_MAX // self.ledger.params.length
                and epoch > last,
                code,
            )
            previous = self.scheduled[last]
            proposed = replace(previous, **{FIELDS[tag - 1]: value})
            require(previous != proposed, code)
            proposed.validate(code)
            return epoch, proposed
        if kind == SPEND:
            owner, amount = r.take(), r.number()
            require(owner != RESERVE and amount, code)
            return owner, amount
        if kind == TEXT:
            return None
        require(not self.upgrade_action, code)
        pending = {h for h, v in self.upgrades.items() if v.status == 1}
        if kind == UPGRADE:
            version, height = r.number(2), r.number()
            bundle, vectors, migration = r.take(), r.take(), r.take()
            length = self.ledger.params.length
            require(
                not pending
                and version == 2
                and height not in self.upgrades
                and height >= (self.epoch + 5) * length + 1
                and (height - 1) % length == 0
                and ZERO not in (bundle, vectors),
                code,
            )
            rules = digest("RULESET", action[:2] + action[10:])
            return height, Upgrade(
                1, version, self.ledger.rules, rules, bundle, vectors, migration
            )
        height, rules = r.number(), r.take()
        require(
            pending == {height}
            and height in self.state.upgrades
            and self.ledger.height < height - 1
            and self.upgrades[height].rules == rules,
            code,
        )
        return height, replace(self.upgrades[height], status=3)

    def propose(self, txid, payload, lot, amount):
        kind, action, expiry = proposal_fields(payload)
        closes = self.epoch + 3
        params = self.ledger.params
        require(
            amount >= params.deposit
            and closes + params.timelock < expiry < U64_MAX // params.length,
            "PROPOSAL",
        )
        for epoch in (closes, expiry):
            reserved = sum(
                epoch in (p.closes, p.expiry) for p in self.state.proposals.values()
            )
            require(reserved < 128, "PROPOSAL")
        self.action(kind, action, "PROPOSAL")
        require(txid not in self.state.proposals, "DUPLICATE")
        self.state.proposals[txid] = Proposal(
            kind, action, lot, self.epoch + 1, closes, expiry
        )

    def vote(self, payload, sender):
        pid, choice, vid = payload[:32], payload[32], payload[33:]
        p = self.state.proposals.get(pid)
        require(p and p.decision == OPEN and p.opens <= self.epoch < p.closes, "VOTE")
        snapshot = self.ledger.history.get(p.opens)
        require(snapshot, "SUPPLY")
        voter = snapshot.get(vid)
        require(
            voter and voter.owner == sender and pid + vid not in self.state.votes,
            "VOTE",
        )
        self.state.votes[pid + vid] = choice, voter.weight

    def execute(self, pid):
        p = self.state.proposals.get(pid)
        params = self.ledger.params
        require(
            p
            and p.decision == APPROVED
            and p.kind != TEXT
            and p.closes + params.timelock <= self.epoch < p.expiry,
            "DECISION",
        )
        key, value = self.action(p.kind, p.action, "DECISION")
        if p.kind == SPEND:
            require(
                pid not in self.state.spends
                and value <= self.remaining
                and self.spent + value <= params.spend_cap,
                "TREASURY",
            )
            self.spent += value
            self.remaining -= value
        elif p.kind == PARAMETER:
            self.scheduled[key] = value
        else:
            self.upgrade_action = True
            self.upgrades[key] = value
        self.queue.append((p.kind, pid, key, value))
        p.decision = EXECUTED

    def decide(self, pid, proposal):
        snapshot = self.ledger.history.get(proposal.opens)
        require(snapshot, "SUPPLY")
        total = checked(sum(m.weight for m in snapshot.values()))
        tally = [0, 0, 0, 0]
        for key, (choice, weight) in self.state.votes.items():
            if key[:32] != pid:
                continue
            voter = snapshot.get(key[32:])
            require(voter and voter.weight == weight and choice in (1, 2, 3), "SUPPLY")
            tally[choice] += weight
        _, yes, no, abstain = tally
        approved = 3 * (yes + no + abstain) > 2 * total and yes > 2 * no
        lot = self.state.lots[proposal.deposit]
        require(lot.status == DEPOSIT, "SUPPLY")
        if approved:
            proposal.decision = APPROVED
            lot.status = AVAILABLE
            self.ledger.credit(lot.owner, lot.amount)
        else:
            proposal.decision = REJECTED
            lot.status = BURNED
            self.state.supply[2] = checked(self.state.supply[2] + lot.amount)

    def spend(self, pid, recipient, amount):
        change = -amount
        for _, lot in sorted(self.state.lots.items()):
            if lot.status == TREASURY:
                lot.status = SPENT
                change += lot.amount
                if change >= 0:
                    break
        require(change >= 0, "TREASURY")
        self.ledger.output(
            digest("TREASURY-LOT", pid + u32(0)), pid, recipient, amount, AVAILABLE
        )
        self.ledger.credit(recipient, amount)
        if change:
            self.ledger.output(
                digest("TREASURY-LOT", pid + u32(1)), pid, RESERVE, change, TREASURY
            )
        self.state.spends[pid] = recipient, amount, self.epoch
        self.ledger.record(5, pid, (7, pid))

    def settle(self):
        if self.ledger.offset == 0:
            for pid, proposal in sorted(self.state.proposals.items()):
                if proposal.decision == OPEN and proposal.closes == self.epoch:
                    self.decide(pid, proposal)
                elif proposal.decision == APPROVED and proposal.expiry == self.epoch:
                    proposal.decision = EXPIRED
                else:
                    continue
                self.ledger.record(4, pid, (5, pid))
        for kind, pid, key, value in self.queue:
            if kind == SPEND:
                self.spend(pid, key, value)
            elif kind == PARAMETER:
                self.state.parameters[key] = value
                self.ledger.record(7, digest("PARAMETER-ID", u64(key)), (9, u64(key)))
            else:
                self.state.upgrades[key] = value
                self.ledger.record(8, digest("UPGRADE-ID", u64(key)), (11, u64(key)))
