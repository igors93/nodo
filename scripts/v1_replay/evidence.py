"""Bind each slash to two independently verified historical signatures."""

from .wire import Reader, digest, obj, require, valid_key, verify


def vote(ledger, data, height, vid, key):
    require(len(data) <= 1024, "AUTH")
    r = Reader(data, "AUTH")
    r.prefix(6)
    require(r.blob() == ledger.chain and r.take() == ledger.genesis, "AUTH")
    require(r.number() == height, "AUTH")
    round_number, step, present = r.number(), r.number(1), r.number(1)
    require(step in (1, 2) and present in (0, 1), "AUTH")
    block = r.take() if present else None
    require(r.take() == vid and r.number(signed=True) > 0, "AUTH")
    r.take(64)
    r.done()
    verify(key, "SIGN/VOTE", data, "AUTH")
    return (round_number, step), block


def proposal(ledger, data, height, vid, key):
    # The historical proposer assignment is authenticated by the consensus layer.
    require(len(data) == 721, "AUTH")
    r = Reader(data, "AUTH")
    r.prefix(15)
    header = r.blob()
    require(len(header) == 500 + len(ledger.chain), "AUTH")
    h = Reader(header, "AUTH")
    require(h.blob() == ledger.chain and h.take() == ledger.genesis, "AUTH")
    require(
        h.number() == height and h.number(2) == 1 and h.take() == ledger.rules, "AUTH"
    )
    h.take(34)  # next version and rule-set hash
    created = h.number()
    h.take(32)  # parent ID
    require(h.number(signed=True) > 0, "AUTH")
    creator = h.take()
    h.take(9 * 32 + 8 + 4 + 8)  # remaining fixed-width commitments, price and sizes
    h.done()
    require(not any(r.take(564 - len(header))), "AUTH")
    round_number = r.number()
    require(r.take() == vid, "AUTH")
    present, valid_round, qc = r.number(1), r.number(), r.take()
    if present == 0:
        fresh = created == round_number and creator == vid
        require(fresh and valid_round == 0 and not any(qc), "AUTH")
    else:
        # The signer can repropose another validator's certified value.
        require(present == 1 and any(qc), "AUTH")
        require(created <= valid_round < round_number, "AUTH")
    r.take(64)
    r.done()
    verify(key, "SIGN/PROPOSAL", data, "AUTH")
    return round_number, digest("BLOCK", obj(3, header))


def verify_pair(ledger, raw, vid, height, kind, key):
    require(valid_key(key), "AUTH")
    r = Reader(raw, "AUTH")
    r.prefix(9)
    require(r.number(1) == kind, "AUTH")
    first, second = r.blob(), r.blob()
    r.done()
    require(first < second, "AUTH")
    decode = vote if kind == 1 else proposal
    slot_a, block_a = decode(ledger, first, height, vid, key)
    slot_b, block_b = decode(ledger, second, height, vid, key)
    require(slot_a == slot_b and block_a != block_b, "AUTH")
