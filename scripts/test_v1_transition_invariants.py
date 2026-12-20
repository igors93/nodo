"""Semantic checks and adversarial continuations for both V1 state functions."""

import unittest
from copy import deepcopy
from hashlib import sha256
from struct import pack, unpack, unpack_from

import v1_replay
import v1_transition
from v1_replay import settlement
from v1_replay.state import decode_set
from v1_transition_cases import (
    CASH,
    CONSENSUS,
    DAY,
    DEPOSIT,
    EXACT,
    FEE,
    LOCKED,
    OPERATORS,
    OWNER,
    PARAM_BYTES,
    POS,
    PUB,
    START,
    VID,
    ZERO,
    L,
    T,
    blob,
    cases,
    checkpoint,
    evidence,
    h,
    hashes,
    lot_id,
    prefix,
    previous_proposal,
    proposal,
    tx,
)


def decode_leaves(result):
    """Read the published wire bytes without access to either internal state."""
    leaves = {}
    for encoded in result["leaves"]:
        data = bytes.fromhex(encoded)
        tag, n = unpack_from(">BI", data)
        size = unpack_from(">I", data, 5 + n)[0]
        value = data[9 + n :]
        key = tag, data[5 : 5 + n].hex()
        if len(value) != size or key in leaves:
            raise ValueError("invalid or duplicate state leaf")
        leaves[key] = value
    return leaves


def allocate(state, amount):
    """Fund new checkpoint rows by consuming one available lot and making change."""
    state["lots"][CASH][4] = 5
    state["lots"]["ab" * 32] = ["cd" * 32, OWNER[0], 1000000 - amount, 1, 1, 0]
    state["accounts"][OWNER[0]][1] -= amount


def change_proof(proof, data):
    proof.update(
        bytes=data.hex(),
        size=len(data),
        id=sha256(b"NODO/V1/EVIDENCE\0" + data).hexdigest(),
    )


def set_genesis_limits(data, tx_bytes, block_bytes, tx_units):
    """Bind custom resource parameters to both the row and the genesis bytes."""
    params = data["state"]["parameters"]["0"]
    params[3], params[4], params[6] = tx_bytes, block_bytes, tx_units
    payload = pack(">QQQIIQQQQQQQHQQQQQHHQ", *params)
    encoded = bytes.fromhex(data["genesis_bytes"]).replace(PARAM_BYTES, payload)
    data.update(genesis_bytes=encoded.hex(), genesis=h("GENESIS", encoded))
    return payload


class TransitionInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = {c["name"]: c["input"] for c in cases()}

    def execute(self, source, error="", *, proposal=None):
        data = self.inputs[source] if isinstance(source, str) else source
        outputs = []
        for engine in (v1_transition, v1_replay):
            candidate = deepcopy(data)
            result = engine.run(candidate, proposal=proposal)
            self.assertEqual(candidate, data, f"{engine.__name__} changed its input")
            self.assertEqual(result["error"], error, engine.__name__)
            if error:
                self.assertEqual(
                    result, {"error": error}, "rejected block leaked partial results"
                )
            outputs.append(result)
        self.assertEqual(*outputs)
        return outputs[0]

    def test_proposer_rounds_reuse_the_frozen_order(self):
        # Stakes 4001, 2999, 2000, 2000, 1000. IDs 2 and 3 tie on score.
        data = checkpoint()
        state = data["state"]
        active = dict(reversed(state["active"].items()))
        vector = state["priority"]
        expected = VID[:5]
        self.assertLess(VID[2], VID[3])
        native = decode_set(active)
        priorities = dict.fromkeys(native, 0)
        self.assertEqual(v1_transition.proposer_order(active, vector), expected)
        self.assertEqual(
            settlement.proposer_order(native, priorities), list(map(bytes.fromhex, expected))
        )
        reference = self.execute(data)
        for r in (*range(13), 101, 2**64 - 1):
            signer = expected[r % 5]
            self.assertEqual(v1_transition.proposer_at(active, vector, r), signer)
            self.assertEqual(settlement.proposer_at(native, priorities, r).hex(), signer)
            # A fresh value and a later reproposal both use the old ranking.
            # The complete execution result includes the receipt and state roots.
            for created in (0, r):
                proposal = (created, expected[created % 5], r, signer)
                self.assertEqual(self.execute(data, proposal=proposal), reference)
        self.assertEqual(active, state["active"])
        self.assertEqual(vector, dict.fromkeys(expected, 0))
        for proposal in ((0, VID[1], 1, VID[1]), (0, VID[0], 1, VID[0])):
            self.execute(data, "B_PROPOSER", proposal=proposal)
        for r in (-1, 2**64, True):
            self.execute(data, "B_ENCODING", proposal=(0, VID[0], r, VID[0]))
        self.execute(data, "B_ENCODING", proposal=(1, VID[1], 0, VID[0]))

    def test_proposer_roots_at_epoch_changes(self):
        # Expected priorities indexed by the fixture's permanent validator ID.
        # The outgoing set authorizes even the last backup before the boundary.
        for name, priorities in (
            ("admit_and_rebase", [-4416, 6582, 5584, 5583, 4583, -17916]),
            ("exit_full_unbond", [-7499, 3499, None, 2500, 1500]),
            ("issuance_unlock_and_rotation", [-7999, 2999, 2000, 2000, 1000]),
        ):
            with self.subTest(case=name):
                reference = self.execute(name, proposal=(0, VID[0], 0, VID[0]))
                for signing_round in (2, 7, 22):
                    later = self.execute(
                        name, proposal=(0, VID[0], signing_round, VID[2])
                    )
                    self.assertEqual(later, reference)
                leaf = decode_leaves(reference)[12, ZERO]
                expected = {
                    VID[i]: v for i, v in enumerate(priorities) if v is not None
                }
                rows = b"".join(
                    blob(bytes.fromhex(k) + v.to_bytes(16, "big", signed=True))
                    for k, v in sorted(expected.items())
                )
                self.assertEqual(leaf[:32].hex(), reference["next_set_root"])
                self.assertEqual(unpack_from(">Q", leaf, 32)[0], 2 * L)
                self.assertEqual(leaf[48:], pack(">I", len(expected)) + rows)
                self.assertEqual(reference["receipts"][-1][-64:], reference["root"])
                self.assertEqual(reference["records"][-1][-64:], h("STATE-VALUE", leaf))
        self.execute("admit_and_rebase", "B_PROPOSER", proposal=(0, VID[0], 5, VID[5]))

    def test_proposer_rejects_inconsistent_priorities(self):
        for kind in ("missing", "extra", "nonzero_sum", "spread", "out_of_range"):
            data = checkpoint(2)
            p = data["state"]["priority"]
            if kind == "missing":
                del p[VID[0]]
            elif kind == "extra":
                p[VID[5]] = 0
            elif kind == "nonzero_sum":
                p[VID[0]] += 1
            else:
                value = 12001 if kind == "spread" else 1 << 127
                p.update(dict.fromkeys(p, 0))
                p[VID[0]], p[VID[1]] = value, -value
            with self.subTest(kind=kind):
                self.execute(data, "SUPPLY")

    def test_proposer_rebase_rounding_and_no_survivors(self):
        # Consecutive byte IDs expose residual assignment exactly.
        def ordinal(weights):
            return {
                (bytes([i + 1]) * 32).hex(): [ZERO, ZERO, w]
                for i, w in enumerate(weights)
                if w
            }

        for weights, before, after, expected in (
            # 3,3,3,-9 -> scale by two -> 1,1,1,-4. Residual -1.
            ([1, 1, 1, 100], [2, 2, 2, -6], [1, 1, 1, 1], [2, 1, 1, -4]),
            # Exit the primary. Carried 3,2,1,1 has residual +3.
            ([5, 3, 2, 1, 1], [0] * 5, [0, 3, 2, 1, 1], [1, 0, -1, 0]),
            ([1] * 4, [0] * 4, [0] * 4 + [2, 3, 1, 1], [0] * 4),
        ):
            old, new = ordinal(weights), ordinal(after)
            vector = dict(zip(old, before, strict=True))
            first = v1_transition.advance_priorities(old, vector, new)
            second = settlement.advance_priorities(
                decode_set(old),
                {bytes.fromhex(k): v for k, v in vector.items()},
                decode_set(new),
            )
            self.assertEqual(first, dict(zip(new, expected, strict=True)))
            self.assertEqual(first, {k.hex(): v for k, v in second.items()})

    def test_exact_fee_and_account_binding(self):
        result = self.execute("transfer_exact_fee")
        receipt = bytes.fromhex(result["receipts"][0])
        self.assertEqual(unpack_from(">QQI", receipt, 40), (2848, 2849, 6))
        self.assertEqual(result["units"], 6122)
        leaves = decode_leaves(self.execute("bind_recipient_and_spend_change"))
        self.assertEqual(leaves[1, OWNER[0]], pack(">QQ", 2, 969999) + PUB[0])
        self.assertEqual(leaves[1, OWNER[6]], pack(">QQ", 1, 0) + PUB[6])
        self.assertEqual(unpack(">4Q", leaves[8, ZERO]), (1054300, 0, 40000, 0))

    def test_genesis_capacity_and_scheduled_changes(self):
        for limits, code in (
            ((428, 64462, 44552), ""),
            ((427, 64462, 44552), "SUPPLY"),
            ((428, 64461, 44552), "SUPPLY"),
            ((428, 64462, 44551), "SUPPLY"),
        ):
            data = checkpoint()
            set_genesis_limits(data, *limits)
            self.execute(data, code)

        for tag, field, minimum in ((3, 3, 428), (4, 4, 326178), (5, 6, 306268)):
            for value in (minimum, minimum - 1):
                with self.subTest(tag=tag, value=value):
                    invalid = value < minimum
                    action = pack(">BQQ", tag, value, 7)
                    data = checkpoint()
                    data["block"]["transactions"] = [
                        tx(data, 11, proposal(1, action), amount=100)
                    ]
                    self.execute(data, "PROPOSAL" if invalid else "")
                    data = checkpoint(5 * L + 1)
                    pid = previous_proposal(data, 1, action, decision=2)
                    data["block"]["transactions"] = [tx(data, 13, bytes.fromhex(pid))]
                    self.execute(data, "DECISION" if invalid else "")
                    data = checkpoint(2)
                    rows = data["state"]["parameters"]
                    rows["7"] = rows["0"].copy()
                    rows["7"][field] = value
                    self.execute(data, "SUPPLY" if invalid else "")

    def test_aggregate_receipt_budget(self):
        # Isolate the two incremental meters. A receipt fits its individual
        # cap even when the aggregate can no longer fit the range response.
        effects = [bytes([i]) * 32 for i in range(256)]
        data = checkpoint()
        first, second = v1_transition.Block(data), v1_replay.Ledger(data)
        body_bytes = 4194304 - 262 - 8 - 569 - 2 * 1048576 - 200 * 8280
        first.body_used = second.body_size = body_bytes + 1
        for i in range(199):
            key = i.to_bytes(32, "big")
            first.receipt(key, 1, 1, effects)
            second.receipt(key, 1, 1, effects, second.previous)
        self.assertEqual(first.receipts, second.receipts)
        key = bytes.fromhex("ff" * 32)
        with self.assertRaisesRegex(v1_transition.Reject, "^SIZE$"):
            deepcopy(first).receipt(key, 1, 1, effects)
        with self.assertRaisesRegex(v1_replay.Reject, "^SIZE$"):
            deepcopy(second).receipt(key, 1, 1, effects, second.previous)
        first.body_used = second.body_size = body_bytes
        first.receipt(key, 1, 1, effects)
        second.receipt(key, 1, 1, effects, second.previous)
        self.assertEqual(first.receipts, second.receipts)
        self.assertEqual(sum(len(v) - 4 for v in first.receipts), 200 * 8280)

    def test_evidence_size_limits(self):
        for kind, maximum in ((1, 541), (2, 1459)):
            data = checkpoint(2)
            item = evidence(data, kind)
            raw = bytes.fromhex(item["bytes"])
            change_proof(item, raw.ljust(maximum + 1, b"\x00"))
            data["block"]["evidence"] = [item]
            self.execute(data, "SIZE")

    def test_epoch_exact_fit_with_maximum_evidence_and_upgrade(self):
        # At the last height of epoch 5 the entire issuance is still due.
        data = checkpoint(6 * L, issue=True)
        data["issuance"] = [[5, 5, 37]]
        data["genesis_bytes"] = (
            data["genesis_bytes"][:-48] + pack(">QQQ", 5, 5, 37).hex()
        )
        params = set_genesis_limits(data, 452, 64486, 44576)
        action = pack(">HQ", 2, 12 * L + 1) + hashes(2)
        pid = previous_proposal(data, 4, action, decision=2)
        state, block = data["state"], data["block"]
        for i in range(128):
            pos = h("TEST-POSITION", bytes([i]))
            lot = lot_id(pos, 0)
            state["lots"][lot] = [pos, OWNER[0], 1, 1, 2, 0]
            state["stakes"][pos] = [OWNER[0], VID[5], [lot], [], 2, 1, 2]
        allocate(state, 128)
        # Split six units from change to make a seven-input execution.
        extra = [h("TEST-INPUT", bytes([i])) for i in range(6)]
        for key in extra:
            state["lots"][key] = [key, OWNER[0], 1, 1, 1, 0]
        state["lots"]["ab" * 32][2] -= len(extra)
        block["transactions"] = [
            tx(data, 13, bytes.fromhex(pid), inputs=tuple(sorted(extra + [EXACT])))
        ]
        self.assertEqual(len(bytes.fromhex(block["transactions"][0])), 452)

        # Sign 64 distinct body commitments under the fixture's historical key.
        proof = evidence(data, 2)
        template = bytes.fromhex(proof["bytes"])[13 : 13 + 721 - 64]
        end = 12 + unpack_from(">I", template, 8)[0]
        body_at = end - (5 * 32 + 4 + 8)
        old = bytes.fromhex(h("PARAMS", prefix(11) + PARAM_BYTES))
        new = bytes.fromhex(h("PARAMS", prefix(11) + params))
        template = template.replace(old, new)
        for i in range(32):
            signed = []
            for j in (2 * i, 2 * i + 1):
                root = bytes.fromhex(h("TEST-BLOCK", bytes([j])))
                msg = template[:body_at] + root + template[body_at + 32 :]
                sig = OPERATORS[0].sign(bytes.fromhex(h("SIGN/PROPOSAL", msg)))
                signed.append(msg + sig)
            pair = prefix(9) + bytes([2]) + b"".join(map(blob, sorted(signed)))
            self.assertEqual(len(pair), 1459)
            item = proof.copy()
            change_proof(item, pair)
            block["evidence"].append(item)
        block["evidence"].sort(key=lambda item: item["id"])
        result = self.execute(data)
        self.assertEqual(
            [int(r[:2], 16) for r in result["records"]],
            32 * [1] + [8, 6] + 128 * [2] + [3, 10, 9],
        )
        self.assertEqual(len(bytes.fromhex(result["body"])), 64486)
        self.assertEqual(len(result["receipts"]), 166)
        self.assertEqual(
            result["units"], 5312 + 164 * 1317 + 1450 + 128 * 5 + 32 * 4019
        )

    def test_chain_from_genesis_through_execution(self):
        """Link every receipt-bearing height, including an old-key proof after rotation."""
        context = checkpoint(issue=True)
        block = context["block"]
        snapshot = context["state"]
        payment = bytes.fromhex(OWNER[5]) + pack(">Q", 200)
        proposed = tx(
            context, 11, proposal(2, payment), amount=100, inputs=(DEPOSIT,), sender=5
        )
        pid = h("TXID", bytes.fromhex(proposed))
        rotate = tx(context, 10, bytes.fromhex(VID[0]) + CONSENSUS[6] + pack(">Q", 2))
        change = lot_id(h("TXID", bytes.fromhex(rotate)), 1)
        initial = [proposed, rotate]
        votes = {0: EXACT}
        for voter in (1, 2):
            send = tx(
                context,
                1,
                bytes.fromhex(OWNER[voter]),
                amount=FEE,
                inputs=(change,),
                nonce=voter + 1,
            )
            initial.append(send)
            payment_id = h("TXID", bytes.fromhex(send))
            votes[voter] = lot_id(payment_id, 0)
            change = lot_id(payment_id, 1)

        last = None
        signers = []
        for height in range(1, 5 * L + 2):
            block.update(
                height=height,
                time=START + height * T,
                signers=signers,
                transactions=[],
                evidence=[],
            )
            if height == 1:
                block["transactions"] = initial
            if height == L + 1:
                context["history"]["1"] = deepcopy(snapshot["active"])
                for index, lot in votes.items():
                    choice = bytes.fromhex(pid + "01" + VID[index])
                    block["transactions"].append(
                        tx(
                            context,
                            12,
                            choice,
                            inputs=(lot,),
                            sender=index,
                            nonce=4 if not index else 1,
                        )
                    )
            if height == 2 * L + 1:
                self.assertEqual(snapshot["active"][VID[0]][1], CONSENSUS[6].hex())
                block["evidence"] = [evidence(context, 1)]
            if height == 5 * L + 1:
                self.assertEqual(snapshot["proposals"][pid][6], 2)
                block["transactions"] = [
                    tx(context, 13, bytes.fromhex(pid), nonce=5, inputs=(change,))
                ]

            # Finalize immediately in one engine and after a long round skip in
            # the other. Carry state only after matching every leaf, record and root.
            signers = sorted(snapshot["active"])
            order = sorted(
                signers,
                key=lambda v: -(snapshot["active"][v][2] + snapshot["priority"][v]),
            )
            r = 2**64 - 1 - height
            step = v1_transition.Block(context)
            result = step.apply(proposal=(0, order[0], 0, order[0]))
            later = (0, order[0], r, order[r % len(order)])
            self.assertEqual(result, v1_replay.run(context, proposal=later), f"height {height}")
            if last:
                self.assertEqual(result["pre_root"], last)
            last = result["root"]
            context["state"] = snapshot = step.s
        self.assertEqual(snapshot["supply"][1:], [74, 8 * FEE, 201])
        self.assertEqual(snapshot["spends"][pid], [OWNER[5], 200, 5])
        self.assertEqual(snapshot["proposals"][pid][6], 4)
        self.assertNotIn(VID[0], snapshot["active"])

    def test_no_partial_debits_after_late_failure(self):
        data = deepcopy(self.inputs["transfer"])
        transactions = data["block"]["transactions"]
        transactions.append(tx(data, 2, amount=1, nonce=2))
        self.execute(data, "LOT")  # Second transaction reuses the first input.
        signed = bytearray.fromhex(transactions[1])
        signed[-65] ^= 1
        transactions[1] = signed.hex()
        self.execute(data, "ENCODING")  # Bad payload length precedes authentication.
        signed[-65] ^= 1
        signed[-69] ^= 1  # Change a signed input identifier.
        transactions[1] = signed.hex()
        self.execute(data, "AUTH")

    def test_overlapping_ownership_and_key_substitution(self):
        for table, a, b in (
            ("accounts", OWNER[2], OWNER[3]),
            ("lots", LOCKED[2], LOCKED[3]),
            ("stakes", POS[2], POS[3]),
            ("validators", VID[2], VID[3]),
        ):
            with self.subTest(table=table):
                data = checkpoint(2)
                rows = data["state"][table]
                rows[a], rows[b] = rows[b], rows[a]
                self.execute(data, "SUPPLY")
        data = checkpoint(2)
        data["state"]["stakes"][POS[5]] = [OWNER[6], VID[5], [], [], 2, 0, 0]
        self.execute(data, "SUPPLY")
        data = checkpoint(2)
        for table in ("active", "priority", "live"):
            del data["state"][table][VID[4]]
        data["block"]["signers"].remove(VID[4])
        self.execute(data, "SUPPLY")

    def test_issuance_and_treasury_conservation(self):
        name = "issuance_unlock_and_rotation"
        leaves = decode_leaves(self.execute(name))
        self.assertEqual(unpack(">4Q", leaves[8, ZERO]), (1054300, 37, 0, 0))
        self.assertEqual(leaves[4, VID[1]][32:64], CONSENSUS[6])
        genesis = bytes.fromhex(self.inputs[name]["genesis"])
        minted = sha256(b"NODO/V1/ISSUANCE\0" + genesis + pack(">Q", 1)).digest()
        treasury = sha256(b"NODO/V1/TREASURY\0").digest()
        self.assertEqual(
            leaves[2, minted.hex()], minted + treasury + pack(">QQBq", 37, 2 * L, 4, 0)
        )
        leaves = decode_leaves(self.execute("treasury_spend_prior_change"))
        self.assertEqual(unpack_from(">Q", leaves[1, OWNER[1]], 8)[0], 500)
        self.assertEqual(unpack_from(">Q", leaves[1, OWNER[2]], 8)[0], 200)
        lots = [
            unpack_from(">QQB", v, 64)
            for (domain, _), v in leaves.items()
            if domain == 2
        ]
        self.assertFalse(any(status == 4 for _, _, status in lots))
        self.assertEqual(sum(n for n, _, status in lots if status in (1, 2)), 1014300)

    def test_ceil_per_offense_then_cap_at_remaining_collateral(self):
        for name, penalty in (
            ("double_vote_ceil_partial", 201),
            ("double_proposal_forced_removal", 401),
            ("two_offenses_one_validator", 602),
            ("slash_across_unbonding_and_locked", 201),
        ):
            with self.subTest(case=name):
                leaves = decode_leaves(self.execute(name))
                self.assertEqual(
                    unpack(">4Q", leaves[8, ZERO]), (1054300, 0, 0, penalty)
                )
        data = deepcopy(self.inputs["replay_settled_evidence"])
        state = data["state"]
        # Leave only 99 units backing a jailed validator at the checkpoint.
        lot = state["stakes"][POS[0]][2][0]
        state["lots"][lot][2] = 99
        state["supply"][3] = 3902
        next(iter(state["evidence"].values()))[2] = 3902
        data["block"]["evidence"] = self.inputs["double_proposal_forced_removal"][
            "block"
        ]["evidence"]
        leaves = decode_leaves(self.execute(data))
        self.assertEqual(unpack(">4Q", leaves[8, ZERO]), (1054300, 0, 0, 4001))
        self.assertEqual(leaves[2, lot][80], 6)

    def test_qc_threshold_and_last_chance_to_avoid_suspension(self):
        data = checkpoint(2)
        data["block"]["signers"] = sorted((VID[0], VID[1], VID[4]))  # 8000
        self.execute(data, "AUTH")
        data["block"]["signers"] = sorted((VID[0], VID[2], VID[3]))  # 8001
        self.execute(data)
        for name, status in (
            ("last_qc_avoids_suspension", 2),
            ("last_qc_missing_suspension", 4),
        ):
            leaves = decode_leaves(self.execute(name))
            self.assertEqual(leaves[4, VID[1]][64], status)
            self.assertEqual(unpack(">4Q", leaves[8, ZERO]), (1054300, 0, 0, 0))
            self.assertFalse(any(tag == 10 for tag, _ in leaves))
            deadline = START + 2 * DAY if status == 4 else 0
            self.assertEqual(unpack_from(">q", leaves[4, VID[1]], 81)[0], deadline)

    def test_governance_thresholds_and_deposits(self):
        for name, decision, deposit_status in (
            ("quorum_exact_two_thirds", 3, 6),
            ("approval_exact_two_thirds", 3, 6),
            ("abstain_counts_for_quorum", 2, 1),
        ):
            pid, row = next(iter(self.inputs[name]["state"]["proposals"].items()))
            leaves = decode_leaves(self.execute(name))
            self.assertEqual(leaves[5, pid][-1], decision)
            self.assertEqual(leaves[2, row[2]][80], deposit_status)
            burned = unpack_from(">Q", leaves[8, ZERO], 16)[0]
            self.assertEqual(burned, 10000 if decision == 2 else 10100)
        data = deepcopy(self.inputs["abstain_counts_for_quorum"])
        state = data["state"]
        deposit = next(iter(state["proposals"].values()))[2]
        state["lots"][deposit][2] -= 1
        state["lots"]["ab" * 32] = [state["lots"][deposit][0], OWNER[5], 1, 1, 1, 0]
        state["accounts"][OWNER[5]][1] += 1
        self.execute(data, "SUPPLY")

    def test_snapshot_weight_and_forged_votes(self):
        name = "vote_after_consensus_key_rotation"
        leaves = decode_leaves(self.execute(name))
        self.assertEqual(
            [v for (tag, _), v in leaves.items() if tag == 6], [pack(">BQ", 1, 4001)]
        )
        data = deepcopy(self.inputs["abstain_counts_for_quorum"])
        votes = data["state"]["votes"]
        key = next(iter(votes))
        votes[key][1] = 3000
        self.execute(data, "SUPPLY")
        votes[key[:64] + VID[6]] = votes.pop(key)
        self.execute(data, "SUPPLY")
        data["history"].clear()
        self.execute(data, "SUPPLY")

    def test_stored_votes_require_opening_electorate_even_after_close(self):
        for name in ("abstain_counts_for_quorum", "proposal_expiry"):
            for missing in (False, True):
                for wrong_weight in (False, True):
                    with self.subTest(name=name, missing=missing, wrong_weight=wrong_weight):
                        data = deepcopy(self.inputs[name])
                        votes = data["state"]["votes"]
                        key = min(votes)
                        opened = data["state"]["proposals"][key[:64]][3]
                        if missing:
                            del data["history"][str(opened)]
                        if wrong_weight:
                            votes[key][1] += 1
                        self.execute(data, "SUPPLY" if missing or wrong_weight else "")

    def test_cancellations(self):
        canceled = decode_leaves(self.execute("cancel_pending_registration"))
        self.assertEqual(canceled[4, VID[5]][64], 5)
        position = canceled[4, VID[5]][89:121].hex()
        self.assertEqual(canceled[3, position][-16:], pack(">QQ", 1500, 2))
        state = decode_leaves(self.execute("exit_cancels_rotation"))
        self.assertEqual(state[4, VID[0]][64], 3)
        self.assertEqual(state[4, VID[0]][-40:], bytes(40))
        data = deepcopy(self.inputs["evidence_cancels_unlock"])
        data["state"]["validators"][VID[0]][7:] = [CONSENSUS[6].hex(), 2]
        state = decode_leaves(self.execute(data))
        self.assertEqual(state[3, POS[0]][-16:], bytes(16))
        self.assertEqual(state[4, VID[0]][-40:], bytes(40))
        self.assertEqual(state[4, VID[0]][64], 4)
        state = decode_leaves(self.execute("evidence_cancels_exit"))
        self.assertEqual(state[4, VID[0]][73:81], bytes(8))
        result = self.execute("cancel_pending_upgrade")
        self.assertEqual(result["next_version"], 1)
        self.assertEqual(decode_leaves(result)[11, pack(">Q", 12 * L + 1).hex()][-1], 3)

    def test_churn_remainder_and_split_origins(self):
        data = self.inputs["churn_limited_unlock_remainder"]
        leaves = decode_leaves(self.execute(data))
        # The 2000-unit exit leaves 1999 of the 3999-unit budget. The
        # original 3001-unit request must carry 1002 units into epoch two.
        self.assertEqual(leaves[3, POS[0]][-16:], pack(">QQ", 1002, 2))
        self.assertEqual(leaves[2, LOCKED[0]][80], 5)
        old_origin = data["state"]["lots"][LOCKED[0]][0]
        source = bytes.fromhex(POS[0]) + pack(">Q", 2 * L) + bytes.fromhex(LOCKED[0])
        for side, amount, status, deadline in (
            (0, 1999, 3, START + 30 * DAY),
            (1, 2002, 2, 0),
        ):
            key = sha256(b"NODO/V1/UNLOCK\0" + source + bytes([side])).hexdigest()
            value = bytes.fromhex(old_origin + OWNER[0]) + pack(
                ">QQBq", amount, 2 * L, status, deadline
            )
            self.assertEqual(leaves[2, key], value)

    def test_top_up_reserves_room_for_future_splits(self):
        for count in (127, 128):
            data = checkpoint(3)
            state = data["state"]
            old = state["lots"][LOCKED[0]]
            old[4] = 5
            ids = [pack(">QQQQ", 0, 0, 1, i).hex() for i in range(count)]
            for i, key in enumerate(ids):
                state["lots"][key] = [
                    old[0],
                    OWNER[0],
                    4002 - count if i == 0 else 1,
                    2,
                    2,
                    0,
                ]
            state["stakes"][POS[0]][2] = ids
            data["block"]["transactions"] = [
                tx(data, 6, bytes.fromhex(POS[0]), amount=1)
            ]
            result = self.execute(data, "STAKE_STATE" if count == 128 else "")
            if count == 127:
                value = decode_leaves(result)[3, POS[0]]
                self.assertEqual(unpack_from(">I", value, 64)[0], 128)

    def test_maturity_prefix_skips_saturated_positions(self):
        data = checkpoint(2 * L)
        state = data["state"]
        positions = [i.to_bytes(32, "big").hex() for i in range(1, 131)]
        # The first position has no space to split a lot. The second has
        # exactly one free slot. Insert them backwards to expose scan order.
        for i, pos in reversed(list(enumerate(positions))):
            count = 256 - i if i < 2 else 1
            ids = [pack(">QQQQ", 0, 1, i, j).hex() for j in range(count)]
            for lid in ids:
                state["lots"][lid] = [pos, OWNER[0], 2 if i < 2 else 1, 1, 2, 0]
            state["stakes"][pos] = [OWNER[0], VID[5], ids, [], 2, 1, 2]
        allocate(state, 1150)
        result = self.execute(data)
        matured = [row[2:66] for row in result["records"] if row.startswith("02")]
        self.assertEqual(matured, positions[1:129])
        leaves = decode_leaves(result)
        for deferred in (positions[0], positions[-1]):
            self.assertEqual(leaves[3, deferred][-16:], pack(">QQ", 1, 2))
        split = leaves[3, positions[1]]
        self.assertEqual(unpack_from(">I", split, 64)[0], 255)
        self.assertEqual(unpack_from(">I", split, 68 + 255 * 32)[0], 1)
        self.assertEqual(split[-16:], bytes(16))
        # Move one lot to the saturated position. Supply stays unchanged.
        full = state["stakes"][positions[0]][2]
        full.append(state["stakes"][positions[1]][2].pop())
        self.execute(data, "SUPPLY")

    def test_last_proposal_slot(self):
        for count in (127, 128):
            data = checkpoint(2)
            state = data["state"]
            for i in range(count):
                pid = pack(">QQQQ", 1, 0, 0, i).hex()
                lid = lot_id(pid, 0)
                state["lots"][lid] = [pid, OWNER[0], 100, 1, 7, 0]
                state["proposals"][pid] = [3, "", lid, 1, 3, 15, 1]
            allocate(state, count * 100)
            data["block"]["transactions"] = [
                tx(data, 11, proposal(3, b""), sender=5, amount=100, inputs=(DEPOSIT,))
            ]
            result = self.execute(data, "PROPOSAL" if count == 128 else "")
            if count == 127:
                self.assertEqual(sum(tag == 5 for tag, _ in decode_leaves(result)), 128)

    def test_deposit_cannot_be_reassigned_at_restart(self):
        data = deepcopy(self.inputs["quorum_exact_two_thirds"])
        state = data["state"]
        proposal = next(iter(state["proposals"].values()))
        substituted = h("TEST-LOT", b"unrelated")
        state["lots"][substituted] = state["lots"].pop(proposal[2])
        proposal[2] = substituted
        self.execute(data, "SUPPLY")

    def continuation(self, case):
        data = deepcopy(self.inputs[case])
        step = v1_transition.Block(data)
        self.assertEqual(step.apply(), self.execute(data))
        data["state"] = step.s
        block = data["block"]
        block.update(
            height=block["height"] + 1,
            time=block["time"] + T,
            signers=sorted(step.s["active"]),
            transactions=[],
            evidence=[],
        )
        self.execute(data)
        return data

    def test_checkpoint_anchors_consumed_lots_and_issuance(self):
        data = self.continuation("transfer")
        lot = data["state"]["lots"][CASH]
        self.assertEqual(lot[4], 5)
        lot[0] = h("TEST-LOT", b"other")
        self.execute(data, "SUPPLY")

        data = self.continuation("transfer")
        account = data["state"]["accounts"][OWNER[0]]
        account[0], account[2] = 0, ZERO
        self.execute(data, "SUPPLY")

        data = self.continuation("issuance_unlock_and_rotation")
        lots = data["state"]["lots"]
        minted = h("ISSUANCE", bytes.fromhex(data["genesis"]) + pack(">Q", 1))
        synthetic = h("TEST-LOT", b"same amount")
        lots[synthetic] = lots.pop(minted)
        lots[synthetic][0] = synthetic
        self.execute(data, "SUPPLY")

    def test_balanced_unauthorized_disbursements(self):
        data = self.continuation("treasury_two_inputs_change")
        state = data["state"]
        pid, (payee, amount, _) = next(iter(state["spends"].items()))
        payment = h("TREASURY-LOT", bytes.fromhex(pid) + pack(">I", 0))
        change = h("TREASURY-LOT", bytes.fromhex(pid) + pack(">I", 1))
        deposit = state["proposals"][pid][2]
        for lot, owner in ((payment, OWNER[2]), (change, payee)):
            forged = deepcopy(data)
            s = forged["state"]
            value = s["lots"][lot]
            value[1], value[4] = owner, 1
            if lot == payment:
                s["accounts"][payee][1] -= amount
            s["accounts"][owner][1] += value[2]
            self.execute(forged, "SUPPLY")

        refund = state["lots"][deposit]
        refund[4] = 6
        state["accounts"][refund[1]][1] -= refund[2]
        state["supply"][2] += refund[2]
        self.execute(data, "SUPPLY")

    def test_invalid_checkpoint_and_schedule_fields(self):
        data = deepcopy(self.inputs["vote_no_replacement"])
        data["history"].clear()
        self.execute(data, "SUPPLY")
        data = deepcopy(self.inputs["treasury_two_inputs_change"])
        pid = next(iter(data["state"]["proposals"]))
        data["state"]["spends"][pid] = [OWNER[1], 500, 5]
        self.execute(data, "SUPPLY")
        data = checkpoint(2)
        data["state"]["lots"][CASH][5] = -1
        self.execute(data, "SUPPLY")
        data = deepcopy(self.inputs["commit_next_fee_floor"])
        data["state"]["parameters"]["7"][2] += 1
        self.execute(data, "SUPPLY")
        data = deepcopy(self.inputs["upgrade_last_old_height"])
        next(iter(data["state"]["upgrades"].values()))[3] = ZERO
        self.execute(data, "NETWORK")
        data = checkpoint(2)
        del data["state"]["live"][VID[0]]
        self.execute(data, "SUPPLY")
        self.execute(checkpoint(0), "HEIGHT")

    def test_invalid_point_in_genesis_accounts(self):
        data = checkpoint()
        identity = b"\x01" + bytes(31)
        accounts = data["state"]["accounts"]
        original = b"".join(bytes.fromhex(accounts[k][2]) for k in sorted(accounts))
        accounts[h("ACCOUNT", identity)] = [0, 0, identity.hex()]
        replaced = b"".join(bytes.fromhex(accounts[k][2]) for k in sorted(accounts))
        encoded = bytes.fromhex(data["genesis_bytes"]).replace(
            pack(">I", len(accounts) - 1) + original,
            pack(">I", len(accounts)) + replaced,
        )
        data.update(genesis_bytes=encoded.hex(), genesis=h("GENESIS", encoded))
        self.execute(data, "SUPPLY")

    def test_proof_framing_failure_precedes_age(self):
        for name in ("double_vote_ceil_partial", "double_proposal_forced_removal"):
            data = deepcopy(self.inputs[name])
            proof = data["block"]["evidence"][0]
            proof["parent_time"] = data["block"]["time"] + 1
            encoded = bytes.fromhex(proof["bytes"])
            change_proof(
                proof, encoded[:-1] if proof["kind"] == 2 else b"X" + encoded[1:]
            )
            self.execute(data, "AUTH")

    def test_tampered_evidence_rejects_the_entire_block(self):
        for name in ("double_vote_ceil_partial", "double_proposal_forced_removal"):
            with self.subTest(case=name):
                data = deepcopy(self.inputs[name])
                data["block"]["transactions"] = [tx(data, 2, amount=5)]
                original = data["block"]["evidence"][0]
                for changes, code in (
                    ({"validator": VID[1]}, "AUTH"),
                    ({"size": original["size"] + 1}, "AUTH"),
                    ({"parent_time": data["block"]["time"] + 1}, "HEIGHT"),
                ):
                    data["block"]["evidence"] = [{**original, **changes}]
                    self.execute(data, code)
                data["block"]["evidence"] = [original]
                encoded = bytearray.fromhex(original["bytes"])
                encoded[-1] ^= 1
                change_proof(original, encoded)
                self.execute(data, "AUTH")

    def test_valid_signature_cannot_authorize_nonpositive_time(self):
        for name in ("double_vote_ceil_partial", "double_proposal_forced_removal"):
            data = deepcopy(self.inputs[name])
            proof = data["block"]["evidence"][0]
            raw = bytes.fromhex(proof["bytes"])
            size = unpack_from(">I", raw, 9)[0]
            message, other = bytearray(raw[13 : 13 + size]), raw[17 + size :]
            if proof["kind"] == 1:
                offset, domain = len(message) - 72, b"SIGN/VOTE"
            else:
                # Signed commitment prefix, header length, chain, genesis,
                # height, two rule commitments, round and parent ID.
                offset = 12 + 4 + len(data["chain"]) + 32 + 8 + 68 + 8 + 32
                domain = b"SIGN/PROPOSAL"
            for timestamp in (0, -1):
                with self.subTest(case=name, timestamp=timestamp):
                    message[offset : offset + 8] = pack(">q", timestamp)
                    preimage = sha256(
                        b"NODO/V1/" + domain + b"\0" + message[:-64]
                    ).digest()
                    message[-64:] = OPERATORS[0].sign(preimage)
                    pair = sorted((bytes(message), other))
                    change_proof(
                        proof, raw[:9] + b"".join(pack(">I", len(v)) + v for v in pair)
                    )
                    self.execute(data, "AUTH")

    def test_reproposal_and_new_value_in_one_round_conflict(self):
        """The authorizing signer is liable, whoever created either value."""
        data = deepcopy(self.inputs["double_proposal_forced_removal"])
        proof = data["block"]["evidence"][0]
        raw = bytes.fromhex(proof["bytes"])
        size = unpack_from(">I", raw, 9)[0]
        source = raw[13 : 13 + size - 64]
        length = unpack_from(">I", source, 8)[0]
        round_at = 4 + len(data["chain"]) + 32 + 8 + 68

        def sign(created, creator, round_number, certified):
            header = bytearray(source[12 : 12 + length])
            header[round_at : round_at + 8] = pack(">Q", created)
            header[round_at + 48 : round_at + 80] = bytes.fromhex(creator)
            message = source[:12] + header + bytes(564 - length)
            message += pack(">Q", round_number) + bytes.fromhex(VID[0])
            if certified is None:
                message += bytes(41)
            else:
                message += pack(">BQ", 1, certified) + b"\x77" * 32
            preimage = sha256(b"NODO/V1/SIGN/PROPOSAL\0" + message).digest()
            return message + OPERATORS[0].sign(preimage)

        new = sign(5, VID[0], 5, None)
        for created, creator, round_number, certified, error in (
            (1, VID[1], 5, 1, ""),
            (1, VID[1], 5, 4, ""),
            (2, VID[1], 5, 1, "AUTH"),  # Certified before it existed.
            (1, VID[1], 5, 5, "AUTH"),  # Certified in the same round.
            (1, VID[1], 5, None, "AUTH"),  # An old value without its proof.
            (1, VID[1], 6, 4, "AUTH"),  # A different round is no conflict.
        ):
            with self.subTest(created=created, certified=certified):
                pair = sorted((new, sign(created, creator, round_number, certified)))
                change_proof(
                    proof, raw[:9] + b"".join(pack(">I", len(v)) + v for v in pair)
                )
                self.execute(data, error)

    def test_genesis_bounds_every_future_membership(self):
        """Minimum stake and the complete issuance cap the set at 9,619."""
        data = checkpoint(issue=True)
        start, end, amount = data["issuance"][0]
        old = pack(">QQQ", start, end, amount)
        allocated, minimum = data["state"]["supply"][0], 1000
        for members, error in ((9619, ""), (9620, "SUPPLY")):
            changed = deepcopy(data)
            units = (members * minimum + minimum - 1 - allocated) // (end - start + 1)
            changed["issuance"] = [[start, end, units]]
            encoded = bytes.fromhex(data["genesis_bytes"]).replace(
                old, pack(">QQQ", start, end, units)
            )
            changed.update(genesis_bytes=encoded.hex(), genesis=h("GENESIS", encoded))
            self.execute(changed, error)

    def test_mandatory_removals_can_leave_one_to_three_members(self):
        """Only genesis and voluntary changes keep the four-member floor."""
        for remaining in (3, 2, 1):
            with self.subTest(remaining=remaining):
                data = checkpoint(L)
                active = data["state"]["active"]
                data["history"]["0"] = deepcopy(active)
                proofs = []
                for index in range(len(active) - remaining):
                    offender = VID[index]
                    votes = []
                    for block in (b"\x01" * 32, b"\x02" * 32):
                        message = prefix(6) + blob(data["chain"].encode())
                        message += bytes.fromhex(data["genesis"])
                        message += pack(">QQBB", 1, 0, 1, 1) + block
                        message += bytes.fromhex(offender) + pack(">q", START + T)
                        signature = OPERATORS[index].sign(
                            bytes.fromhex(h("SIGN/VOTE", message))
                        )
                        votes.append(message + signature)
                    proof = evidence(data, 1)
                    proof["validator"] = offender
                    change_proof(
                        proof,
                        prefix(9) + b"\x01" + b"".join(map(blob, sorted(votes))),
                    )
                    proofs.append(proof)
                data["block"]["evidence"] = sorted(proofs, key=lambda p: p["id"])
                leaves = decode_leaves(self.execute(data))
                window, schedule = leaves[13, ZERO], leaves[12, ZERO]
                self.assertEqual(unpack_from(">I", window, 64)[0], remaining)
                self.assertEqual(unpack_from(">I", schedule, 48)[0], remaining)
                self.assertEqual(window[:32], schedule[:32])

    def test_vector_decoder_deadline_boundaries(self):
        from verify_v1_vectors import accepts

        genesis = bytes.fromhex(checkpoint()["genesis_bytes"])
        # Standalone parameters use the earliest legal genesis time.
        for start in (1, START):
            limit = 2**63 - 1 - start - 2 * L * T
            for jail in (limit, limit + 1):
                with self.subTest(start=start, jail=jail):
                    payload = PARAM_BYTES[:-8] + pack(">Q", jail)
                    encoded = (
                        prefix(11) + payload
                        if start == 1
                        else genesis.replace(PARAM_BYTES, payload)
                    )
                    self.assertEqual(accepts("top_level", encoded), jail == limit)

    def test_genesis_rejects_impossible_deadline_durations(self):
        """R02: reject durations that make a valid i64 deadline impossible at genesis."""
        i64_max = 2**63 - 1
        first_settlement = START + 2 * L * T
        max_duration = i64_max - first_settlement

        def with_durations(base, unbonding, jail):
            changed = deepcopy(base)
            params = changed["state"]["parameters"]["0"]
            params[14], params[20] = unbonding, jail
            payload = pack(">QQQIIQQQQQQQHQQQQQHHQ", *params)
            encoded = bytes.fromhex(changed["genesis_bytes"]).replace(
                PARAM_BYTES, payload
            )
            changed.update(genesis_bytes=encoded.hex(), genesis=h("GENESIS", encoded))
            return changed

        base = checkpoint()
        # Preserve valid 28-day case and below-minimum rejection.
        self.execute(with_durations(base, 28 * DAY, 28 * DAY), "")
        self.execute(with_durations(base, 28 * DAY - 1, 28 * DAY), "SUPPLY")
        # Reject 2^63 - 1 and any duration overflowing i64 at the first unlock epoch.
        self.execute(with_durations(base, i64_max, i64_max), "SUPPLY")
        self.execute(with_durations(base, max_duration + 1, max_duration + 1), "NETWORK")
        self.execute(with_durations(base, 28 * DAY, max_duration + 1), "NETWORK")
        # Exact boundary is accepted at genesis and at first_settlement, but execution
        # still enforces runtime deadline overflow (HEIGHT) once BFT time advances further.
        self.execute(with_durations(base, max_duration, max_duration), "")

        boundary_unlock = with_durations(
            checkpoint(2 * L), max_duration, max_duration
        )
        # Attach a due unregistered unlock of 1500 units at epoch boundary 2*L.
        allocate(boundary_unlock["state"], 1500)
        r02_lot = h("R02-LOT", b"1")
        boundary_unlock["state"]["lots"][r02_lot] = [r02_lot, OWNER[0], 1500, 1, 2, 0]
        boundary_unlock["state"]["stakes"][POS[5]] = [
            OWNER[0],
            VID[5],
            [r02_lot],
            [],
            0,
            1500,
            2,
        ]
        boundary_unlock["block"]["time"] = first_settlement
        self.execute(boundary_unlock, "")
        late = deepcopy(boundary_unlock)
        late["block"]["time"] = first_settlement + T
        self.execute(late, "HEIGHT")

    def test_stalled_exits_do_not_block_independent_releases(self):
        """R03: 128 zero-release stalled exits must not starve later eligible positions."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from v1_transition_cases import RULES, nested, validator_entries

        def build_scenario(stalled_exits, independent_count):
            data = checkpoint(2 * L)
            state = data["state"]
            params = state["parameters"]["0"]
            params[12] = 1  # 1 bps churn -> floor(128000 / 10000) = 12 < 1000 minimum
            p_bytes = pack(">QQQIIQQQQQQQHQQQQQHHQ", *params)

            # Build 128 active validators with 1000 units each, position IDs 1..128.
            state["lots"] = {}
            state["stakes"] = {}
            state["validators"] = {}
            state["active"] = {}
            owner = OWNER[0]
            state["accounts"] = {owner: [0, 0, PUB[0].hex()]}
            total_supply = 0
            for i in range(1, 129):
                key = Ed25519PrivateKey.from_private_bytes(
                    bytes.fromhex(h("R03-VAL-KEY", pack(">I", i)))
                )
                pub = key.public_key().public_bytes_raw().hex()
                vid = h("VALIDATOR", bytes.fromhex(pub))
                pid = i.to_bytes(32, "big").hex()
                lid = h("R03-VAL-LOT", pack(">I", i))
                state["lots"][lid] = [lid, owner, 1000, 0, 2, 0]
                state["stakes"][pid] = [owner, vid, [lid], [], 0, 0, 0]
                status = 3 if i <= stalled_exits else 2
                exit_epoch = 2 if i <= stalled_exits else 0
                state["validators"][vid] = [
                    owner,
                    pub,
                    status,
                    0,
                    exit_epoch,
                    0,
                    pid,
                    ZERO,
                    0,
                ]
                state["active"][vid] = [owner, pub, 1000]
                total_supply += 1000

            # Build genesis from the 128 validators plus cash for the independent positions.
            cash_amount = independent_count * 1500
            cash_lot = h("R03-CASH", b"0")
            genesis_lots = dict(state["lots"])
            genesis_lots[cash_lot] = [cash_lot, owner, cash_amount, 0, 1, 0]
            genesis = (
                prefix(1)
                + blob(data["chain"].encode())
                + pack(">q", START)
                + bytes.fromhex(RULES)
                + blob(p_bytes)
                + blob(validator_entries(state["active"]))
                + pack(">I", 1)
                + PUB[0]
                + nested(
                    [
                        bytes.fromhex(lid + origin + lot_owner) + pack(">QB", amt, st)
                        for lid, (origin, lot_owner, amt, _, st, _) in genesis_lots.items()
                    ]
                )
                + nested(
                    [
                        bytes.fromhex(pid + s_owner + vid)
                        + pack(">I", 1)
                        + bytes.fromhex(lids[0])
                        for pid, (s_owner, vid, lids, *_) in state["stakes"].items()
                    ]
                )
                + pack(">I", 0)
            )
            data.update(genesis_bytes=genesis.hex(), genesis=h("GENESIS", genesis))

            # Spend cash_lot into `independent_count` later unbound positions due at epoch 2.
            state["lots"][cash_lot] = [cash_lot, owner, cash_amount, 0, 5, 0]
            independent_ids = []
            unbound_vid = "ff" * 32
            for j in range(independent_count):
                pid = (1000 + j).to_bytes(32, "big").hex()
                lid = h("R03-IND-LOT", pack(">I", j))
                state["lots"][lid] = [lid, owner, 1500, 1, 2, 0]
                state["stakes"][pid] = [owner, unbound_vid, [lid], [], 0, 1500, 2]
                independent_ids.append(pid)
                total_supply += 1500

            state["supply"] = [total_supply, 0, 0, 0]
            state["priority"] = dict.fromkeys(state["active"], 0)
            state["live"] = dict.fromkeys(state["active"], L - 2)
            data["block"]["signers"] = sorted(state["active"])
            data["history"] = {"0": deepcopy(state["active"])}
            return data, independent_ids

        for stalled in (127, 128):
            with self.subTest(stalled=stalled):
                data, ind_ids = build_scenario(stalled, 1)
                result = self.execute(data)
                matured = [
                    row[2:66] for row in result["records"] if row.startswith("02")
                ]
                self.assertEqual(matured, ind_ids)
                leaves = decode_leaves(result)
                self.assertEqual(leaves[3, ind_ids[0]][-16:], bytes(16))

        data, ind_ids = build_scenario(128, 130)
        # Select the largest position ID first but emit its receipt last.
        data["state"]["stakes"][ind_ids[-1]][1] = "ff" * 31 + "fe"
        result = self.execute(data)
        matured = [row[2:66] for row in result["records"] if row.startswith("02")]
        self.assertEqual(len(matured), 128)
        self.assertEqual(matured, ind_ids[:127] + [ind_ids[-1]])
        leaves = decode_leaves(result)
        for deferred in ind_ids[127:-1]:
            self.assertEqual(leaves[3, deferred][-16:], pack(">QQ", 1500, 2))


if __name__ == "__main__":
    unittest.main()
