"""Authenticated evidence, epoch settlement and the two mandatory schedules."""

from bisect import insort
from dataclasses import replace

from .evidence import verify_pair
from .state import (
    ACTIVE,
    BURNED,
    EXITED,
    EXITING,
    JAILED,
    PENDING,
    RESERVE,
    SPENT,
    STAKED,
    TREASURY,
    UNBONDING,
    Member,
    schedule,
    set_bytes,
)
from .wire import U64_MAX, ZERO, checked, digest, obj, require, u8, u64


def jail(v, until):
    v.status, v.jail = JAILED, max(v.jail, until)
    v.pending_key, v.rotation, v.exit = ZERO, 0, 0


def slash(ledger):
    state, params = ledger.state, ledger.params
    previous = None
    for proof in ledger.block["evidence"]:
        eid, vid = bytes.fromhex(proof["id"]), bytes.fromhex(proof["validator"])
        require(previous is None or previous <= eid, "ENCODING")
        require(eid not in state.evidence, "DUPLICATE")
        previous = eid
        kind, h = proof["kind"], proof["height"]
        require(kind in (1, 2), "TYPE")
        max_size = 17 + 2 * (262 if kind == 1 else 721)
        require(len(proof["bytes"]) <= 2 * max_size, "SIZE")
        raw = bytes.fromhex(proof["bytes"])
        size = len(raw)
        require(0 < size <= max_size, "SIZE")
        require(
            digest("EVIDENCE", raw) == eid
            and raw.startswith(obj(9, u8(kind)))
            and proof["size"] == size
            and (kind != 2 or size == 1459),
            "AUTH",
        )
        ledger.proofs.append(raw)
        ledger.units += 2560 + size
        ledger.body_size += size - 4
        require(
            0 < h < ledger.height
            and 0 < proof["parent_time"]
            and 0 <= ledger.now - proof["parent_time"] <= params.evidence_age,
            "HEIGHT",
        )
        old = ledger.history.get((h - 1) // params.length, {}).get(vid)
        require(old and vid in state.validators, "HEIGHT")
        verify_pair(ledger, raw, vid, h, kind, old.key)
        v = state.validators[vid]
        stake = state.stakes[v.position]
        fraction = params.vote_bps if kind == 1 else params.proposal_bps
        target = (old.weight * fraction + 9999) // 10000
        burned = 0
        for key in sorted(stake.locked + stake.unbonding):
            if burned >= target:
                break
            lot = state.lots[key]
            ids = stake.locked if lot.status == STAKED else stake.unbonding
            ids.remove(key)
            amount = min(target - burned, lot.amount)
            if amount == lot.amount:
                lot.status = BURNED
            else:
                remainder = digest("SLASH", eid + key)
                ledger.output(
                    remainder,
                    lot.origin,
                    lot.owner,
                    lot.amount - amount,
                    lot.status,
                    lot.unlock,
                )
                insort(ids, remainder)
                lot.status = SPENT
            burned += amount
        stake.amount, stake.epoch = 0, 0
        jail(v, ledger.deadline(params.jail))
        state.supply[3] = checked(state.supply[3] + burned)
        state.evidence[eid] = ledger.height, vid, burned
        ledger.record(1, eid, (10, eid))


def issue(ledger):
    amount = sum(
        units for first, last, units in ledger.issuance if first <= ledger.epoch <= last
    )
    if amount:
        key = digest("ISSUANCE", ledger.genesis + u64(ledger.epoch))
        ledger.output(key, key, RESERVE, amount, TREASURY)
        supply = ledger.state.supply
        supply[1] = checked(supply[1] + amount)
        checked(supply[0] + supply[1])
        ledger.record(6, key, (8, ZERO))


def release(ledger, pid, amount):
    pos = ledger.state.stakes[pid]
    deadline = ledger.deadline(ledger.params.unbonding)
    if pos.amount:
        pos.amount -= amount
        if not pos.amount:
            pos.epoch = 0
    for key in pos.locked.copy():
        pos.locked.remove(key)
        lot = ledger.state.lots[key]
        if lot.amount <= amount:
            amount -= lot.amount
            lot.status, lot.unlock = UNBONDING, deadline
            insort(pos.unbonding, key)
        else:
            seed = pid + u64(ledger.height) + key
            part = digest("UNLOCK", seed + u8(0))
            rest = digest("UNLOCK", seed + u8(1))
            ledger.output(part, lot.origin, lot.owner, amount, UNBONDING, deadline)
            ledger.output(rest, lot.origin, lot.owner, lot.amount - amount, STAKED)
            lot.status = SPENT
            insort(pos.unbonding, part)
            insort(pos.locked, rest)
            amount = 0
        if amount == 0:
            break
    require(amount == 0, "SUPPLY")
    ledger.record(2, pid, (3, pid))


def select(ledger, observed):
    """Plan in churn order, then commit by position ID before the registry change."""
    state, params = ledger.state, ledger.params
    epoch = ledger.epoch + 1
    registry = {k: replace(v) for k, v in sorted(state.validators.items())}
    weights = {k: m.weight for k, m in state.active.items()}
    budget = sum(weights.values()) * params.churn // 10000
    for vid in sorted(state.active):
        if registry[vid].status == JAILED:
            del weights[vid]
    for vid in sorted(weights):
        v = registry[vid]
        if (
            v.status in (ACTIVE, EXITING)
            and 4 * observed[vid] < 3 * (params.length - 1)
            and weights[vid] <= budget
            and len(weights) > 4
        ):
            budget -= weights.pop(vid)
            jail(v, ledger.deadline(86400))

    due = {
        pid for pid, pos in state.stakes.items() if pos.amount and pos.epoch <= epoch
    }
    due.update(
        v.position for v in registry.values() if v.status == EXITING and v.exit <= epoch
    )
    # Reserve a slot for a split and scan in ascending (validator, position)
    # order until 128 positive releases are planned, skipping stalled zero-
    # release requests so they cannot block later eligible releases.
    candidates = sorted(
        (
            pid
            for pid in due
            if len(state.stakes[pid].locked) + len(state.stakes[pid].unbonding) < 256
        ),
        key=lambda pid: (state.stakes[pid].validator, pid),
    )
    releases = {}
    for pid in candidates:
        if len(releases) == 128:
            break
        pos = state.stakes[pid]
        vid = pos.validator
        v = registry.get(vid)
        if v is not None and v.position == pid and vid in weights:
            locked = state.locked(pos)
            weight = weights[vid]
            reducible = max(0, weight - params.minimum)
            if v.status == EXITING and v.exit <= epoch:
                cut = (
                    weight
                    if budget >= weight and len(weights) > 4
                    else min(budget, reducible)
                )
                amount = locked - weight + cut
            else:
                cut = min(
                    budget, reducible, max(0, pos.amount - (locked - weight))
                )
                amount = min(pos.amount, locked - weight + cut)
            if not amount:
                continue
            budget -= cut
            if cut == weight:
                del weights[vid]
                v.status = EXITED
            else:
                weights[vid] -= cut
        else:
            amount = pos.amount
            if not amount:
                continue
        releases[pid] = amount
    for pid in sorted(releases):
        release(ledger, pid, releases[pid])

    for vid, v in registry.items():
        pos = state.stakes[v.position]
        if (
            v.status in (ACTIVE, PENDING)
            and v.activation <= epoch
            and pos.eligible <= epoch
            and not pos.amount
        ):
            current = weights.get(vid, 0)
            extra = min(budget, state.locked(pos) - current)
            if current + extra >= params.minimum:
                budget -= extra
                weights[vid] = current + extra
                v.status = ACTIVE
        if v.status == ACTIVE and v.rotation == epoch:
            v.key, v.pending_key, v.rotation = v.pending_key, ZERO, 0

    require(weights, "VALIDATOR_STATE")
    selected = {
        k: Member(registry[k].owner, registry[k].key, w) for k, w in weights.items()
    }
    if selected != state.active or registry != state.validators:
        pair = set_bytes(state.active), set_bytes(selected)
        state.active = selected
        state.validators = registry
        ledger.record(3, digest("VALIDATOR-SET"), None, set_pair=pair)


def _weights(members):
    require(members, "SUPPLY")
    require(len(members) <= 9619, "SIZE")
    total = 0
    for vid, member in members.items():
        require(isinstance(vid, bytes) and len(vid) == 32, "SUPPLY")
        require(type(member.weight) is int and member.weight > 0, "SUPPLY")
        total = checked(total + member.weight)
    return total


class Ranking:
    """An immutable sequence of scores for one height, indexed by round."""

    def __init__(self, members, vector):
        self.total = _weights(members)
        require(vector.keys() == members.keys(), "SUPPLY")
        entries = []
        for vid in sorted(members):
            credit = vector[vid]
            require(type(credit) is int and -(1 << 127) <= credit < 1 << 127, "SUPPLY")
            entries.append((vid, credit + members[vid].weight))
        require(
            sum(vector.values()) == 0
            and max(vector.values()) - min(vector.values()) <= 2 * self.total + 1,
            "SUPPLY",
        )
        # Python's stable descending sort preserves raw ID order on ties.
        self.ranked = tuple(sorted(entries, key=lambda pair: pair[1], reverse=True))

    def at(self, number):
        require(type(number) is int and 0 <= number <= U64_MAX, "B_ENCODING")
        return self.ranked[number % len(self.ranked)][0]

    def check(self, proposal):
        created, creator, current, signer = proposal
        pair = self.at(created).hex(), self.at(current).hex()
        require(created <= current, "B_ENCODING")
        require(pair == (creator, signer), "B_PROPOSER")

    def advance(self, new):
        scores = dict(self.ranked)
        scores[self.at(0)] -= self.total
        return _rebase(scores, new)


def proposer_order(active, priority):
    return [k for k, _ in Ranking(active, priority).ranked]


def proposer_at(active, priority, round_number):
    return Ranking(active, priority).at(round_number)


def advance_priorities(active, priority, next_active):
    return Ranking(active, priority).advance(next_active)


def _rebase(scores, new):

    def trunc(value, divisor):
        return value // divisor if value >= 0 else -((-value) // divisor)

    total = _weights(new)
    carried = [scores[k] for k in new if k in scores]
    initial = min(carried) - total if carried else 0
    next_vector = {k: scores.get(k, initial) for k in sorted(new)}
    spread = max(next_vector.values()) - min(next_vector.values())
    scale = max(1, (spread + 2 * total - 1) // (2 * total))
    rounded = {k: trunc(v, scale) for k, v in next_vector.items()}
    average = trunc(sum(rounded.values()), len(rounded))
    residual = sum(rounded.values()) - average * len(rounded)
    sign = 1 if residual > 0 else -1
    return {
        k: v - average - (sign if i < abs(residual) else 0)
        for i, (k, v) in enumerate(rounded.items())
    }


def advance(ledger, ranking):
    state = ledger.state
    old = state.active
    counts = state.live.copy()
    if ledger.offset:
        for k in ledger.signers:
            counts[k] += 1
    if ledger.boundary:
        issue(ledger)
        select(ledger, counts)
        counts = dict.fromkeys(state.active, 0)
    state.live_bytes = schedule(
        state.active, ledger.height, counts, ledger.params.length
    )
    ledger.record(
        10,
        digest("LIVENESS-WINDOW"),
        (13, ZERO),
        surcharge=128 * max(len(old), len(state.active)),
    )
    state.priority = ranking.advance(state.active)
    state.proposer_bytes = schedule(state.active, ledger.height, state.priority)
    ledger.record(9, digest("PROPOSER-SCHEDULE"), (12, ZERO))
