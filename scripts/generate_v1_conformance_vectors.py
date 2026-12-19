"""Regenerate the v1 conformance vectors; requires `cryptography`.

The object vectors (generate_v1_object_vectors.py) hold one example of every
top-level kind. These vectors add what an independent implementation needs to
check itself piece by piece: domain hashes, Merkle roots, identities, complete
signing steps, every transaction payload, state domain, system record and
network message, and inputs that MUST be rejected.

No value here comes from the C++ code. scripts/verify_v1_vectors.py checks the
file with a separate standard-library decoder, and the C++ tests check it with
the node's codec.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from generate_v1_object_vectors import (
    ZERO, blob, h, i64, items, make_vectors, merkle, nested, obj, optional,
    proposal_commitment, pubkey, quorum_certificate, signed, u8, u16, u32, u64,
)

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "spec" / "v1-conformance-vectors.json"

ID_DOMAINS = {
    "genesis": "GENESIS", "transaction": "TXID", "header": "BLOCK",
    "block_body": "BODY", "receipt": "RECEIPT", "vote": "VOTE",
    "proposal": "PROPOSAL", "quorum_certificate": "QC",
    "evidence": "EVIDENCE", "validator_set": "VALSET",
    "parameter_set": "PARAMS", "finalized_artifact": "ARTIFACT",
    "state_snapshot": "SNAPSHOT", "network_envelope": "NET-MSG",
    "signed_proposal_header": "PROPOSAL-HEADER",
}
ORDER = 2 ** 252 + 27742317777372353535851937790883648493


def i128(value: int) -> bytes:
    return value.to_bytes(16, "big", signed=True)


def fill(value: int) -> bytes:
    return bytes([value]) * 32


def make_conformance() -> dict[str, object]:
    objects = make_vectors()
    encoded = {name: bytes.fromhex(v["bytes_hex"])
               for name, v in objects["vectors"].items()}
    seeds = [bytes([n]) * 32 for n in range(1, 5)]
    keys = [Ed25519PrivateKey.from_private_bytes(seed) for seed in seeds]
    pubs = [pubkey(key) for key in keys]
    chain = blob(b"test")
    genesis_hash = h("GENESIS", encoded["genesis"])
    account = h("ACCOUNT", pubs[0])
    validator = h("VALIDATOR", pubs[0])
    lot = fill(0x24)

    # --- Every transaction payload -----------------------------------------
    def action(kind: int, body: bytes) -> bytes:
        return u8(kind) + fill(0x31) + blob(body) + u64(9)

    payloads = [
        (1, "transfer", 100, account),
        (2, "burn", 100, b""),
        (3, "stake_deposit", 100, validator),
        (4, "stake_unlock", 100, fill(0x32)),
        (5, "stake_withdraw", 100, fill(0x32)),
        (6, "stake_top_up", 100, fill(0x32)),
        (7, "validator_register", 0, pubs[1] + fill(0x32)),
        (8, "validator_exit_request", 0, validator),
        (9, "validator_unjail_request", 0, validator),
        (10, "validator_key_rotate", 0, validator + pubs[1] + u64(5)),
        (11, "governance_propose_parameter_change", 100,
         action(1, u8(2) + u64(3) + u64(7))),
        (11, "governance_propose_treasury_spend", 100,
         action(2, account + u64(50))),
        (11, "governance_propose_text", 100, action(3, b"")),
        (11, "governance_propose_protocol_upgrade", 100,
         action(4, u16(2) + u64(90001) + fill(0x11) + fill(0x22) + ZERO)),
        (11, "governance_propose_upgrade_cancel", 100,
         action(5, u64(90001) + fill(0x33))),
        (12, "governance_vote", 0, fill(0x34) + u8(1) + validator),
        (13, "governance_execute", 0, fill(0x34)),
    ]

    def transaction(kind: int, amount: int, payload: bytes, *,
                    lots: list[bytes] | None = None, nonce: int = 1) -> bytes:
        unsigned = obj(2, chain + genesis_hash + u8(kind) + pubs[0]
                       + u64(nonce) + u64(3) + u64(amount) + u64(100)
                       + items([lot] if lots is None else lots)
                       + blob(payload))
        return unsigned + keys[0].sign(h("SIGN/TX", unsigned))

    transactions = []
    for kind, name, amount, payload in payloads:
        raw = transaction(kind, amount, payload)
        transactions.append({
            "type": kind, "name": name, "amount": amount,
            "payload_hex": payload.hex(), "transaction_hex": raw.hex(),
            "txid_hex": h("TXID", raw).hex(),
        })

    # --- Every state domain and system record ------------------------------
    proposer = (fill(0xaa) + u64(1) + u64(6) + items(
        [fill(n) + i128(p) for n, p in ((1, 1), (2, -3), (3, 1), (4, 1))],
        structured=True))
    suffix = [bytes(31) + bytes([n]) for n in range(0, 100)]
    liveness = (suffix[99] + u64(0) + u64(0) + u64(0) + u64(10) + items(
        [suffix[n] + u64(5 - n) + u64(0) for n in range(1, 5)],
        structured=True))
    leaves = [
        (1, "account", account, u64(1) + u64(900) + pubs[0]),
        (2, "coin_lot", lot,
         fill(0x41) + account + u64(1000) + u64(1) + u8(7) + i64(0)),
        (3, "stake", fill(0x32), account + validator + items([fill(0x21)])
         + items([fill(0x22)]) + u64(2) + u64(50) + u64(4)),
        # The ID remains bound to the registration key after rotation.
        (4, "validator", validator,
         account + pubs[1] + u8(2) + u64(0) + u64(0) + i64(0)
         + fill(0x32) + pubs[2] + u64(5)),
        (5, "proposal", fill(0x34), u8(3) + blob(b"") + lot + u64(1) + u64(3)
         + u64(5) + u8(1)),
        (6, "governance_vote", fill(0x34) + validator, u8(1) + u64(100)),
        (7, "treasury_execution", fill(0x34), account + u64(50) + u64(2)),
        (8, "supply", ZERO, u64(1400) + u64(10) + u64(3) + u64(2)),
        (9, "parameter_schedule", u64(2), encoded["parameter_set"]),
        (10, "evidence", h("EVIDENCE", encoded["evidence"]),
         u64(6) + validator + u64(0)),
        (11, "upgrade_schedule", u64(90001),
         u16(1) + u16(2) + fill(0x51) + fill(0x52) + fill(0x11) + fill(0x22)
         + ZERO + u8(1)),
        (12, "proposer_schedule", ZERO, proposer),
        (13, "liveness_window", ZERO, liveness),
    ]
    state_leaves = []
    for domain, name, key, value in leaves:
        leaf = u8(domain) + blob(key) + blob(value)
        state_leaves.append({
            "domain": domain, "name": name, "leaf_hex": leaf.hex(),
            "value_hash_hex": h("STATE-VALUE", value).hex(),
        })

    record_names = (
        "slash", "stake_maturity", "validator_set_change",
        "governance_decision", "treasury_execution", "epoch_issuance",
        "parameter_change", "upgrade_schedule", "proposer_schedule",
        "liveness_window",
    )
    values = {domain: value for domain, _, _, value in leaves}
    record_values = [
        h("STATE-VALUE", values[10]), h("STATE-VALUE", values[3]),
        h("STATE-VALUE", encoded["validator_set"]), h("STATE-VALUE", values[5]),
        h("STATE-VALUE", values[7]), h("STATE-VALUE", values[8]),
        h("STATE-VALUE", values[9]), values[11],
        h("STATE-VALUE", proposer), h("STATE-VALUE", liveness)]
    system_records = []
    for tag, (name, value) in enumerate(zip(record_names, record_values), 1):
        record = u8(tag) + suffix[tag] + fill(0x21) + blob(value)
        system_records.append({
            "tag": tag, "name": name, "record_hex": record.hex(),
            "record_id_hex": h("RECORD", record).hex(),
        })

    # --- Every network message ----------------------------------------------
    def bare(name: str) -> bytes:  # schema bytes, without the 8-byte prefix
        return encoded[name][8:]

    block_id = h("BLOCK", encoded["header"])
    rules = h("RULESET", u16(1) + fill(0x91) + fill(0x92) + ZERO)
    set_root = h("VALSET", encoded["validator_set"])
    peer = h("PEER", pubs[0])
    peer_record = bytes.fromhex(objects["signed_peer_record"]["record_hex"])
    ids = [fill(0x41), fill(0x42)]
    messages = [
        (1, "hello", peer + pubs[0] + fill(0xa1) + u32(1)),
        (2, "challenge", peer + pubs[0] + fill(0xa2) + fill(0xa3)),
        (3, "auth", fill(0xa3) + fill(0xa4) + bytes([0xa5]) * 64),
        (4, "status", u64(1) + block_id
         + h("QC", encoded["quorum_certificate"]) + set_root + u16(1) + rules
         + u64(0) + u16(1) + rules + items([u16(1), u16(2)])),
        (5, "tx_inv", items(ids)),
        (6, "tx_request", u64(7) + items(ids)),
        (7, "tx_body", u64(7) + items([bare("transaction")], structured=True)),
        (8, "proposal", encoded["proposal"]),
        (9, "vote", encoded["vote"]),
        (10, "quorum_certificate", encoded["quorum_certificate"]),
        (11, "finalized", encoded["finalized_artifact"]),
        (12, "block_range_request", u64(9) + u64(1) + u8(2)),
        (13, "block_range_response",
         u64(9) + items([bare("finalized_artifact")], structured=True)),
        (14, "checkpoint", nested(bare("header"))
         + nested(bare("validator_set")) + nested(bare("quorum_certificate"))),
        (15, "evidence_inv", items(ids)),
        (16, "evidence_body",
         u64(11) + items([bare("evidence")], structured=True)),
        (17, "snapshot_manifest",
         u64(12) + nested(bare("header")) + u32(1) + u32(1)),
        (18, "snapshot_chunk", u64(12) + u32(0) + nested(bare("state_snapshot"))),
        (19, "peer_exchange", items([peer_record], structured=True)),
        (20, "ping", u64(42)),
        (21, "pong", u64(42)),
    ]
    network_messages = []
    for kind, name, payload in messages:
        unsigned = obj(14, chain + genesis_hash + u16(kind) + peer + u64(kind)
                       + i64(1062) + u32(30) + blob(payload)
                       + h("NET-PAYLOAD", payload))
        envelope = unsigned + keys[0].sign(h("SIGN/ENVELOPE", unsigned))
        network_messages.append({
            "type": kind, "name": name, "payload_hex": payload.hex(),
            "payload_hash_hex": h("NET-PAYLOAD", payload).hex(),
            "envelope_hex": envelope.hex(),
        })

    # The round-one backup signs both the certified value and a new value.
    members = [h("VALIDATOR", pub) for pub in pubs]
    order = sorted(members)
    backup = order[1]
    backup_index = members.index(backup)
    header = encoded["header"][8:]
    round_at = len(chain) + 32 + 8 + 2 + 32 + 2 + 32
    stamp_at = round_at + 8 + 32
    proposer_at = stamp_at + 8

    def new_value(round_: int, proposer: bytes, time: int = 1060) -> bytes:
        return (header[:round_at] + u64(round_)
                + header[round_at + 8:stamp_at] + i64(time) + proposer
                + header[proposer_at + 32:])

    alternate_header = new_value(1, backup)
    alternate_signed, _ = signed(
        15, "SIGN/PROPOSAL",
        proposal_commitment(alternate_header, 1, backup), keys[backup_index])
    first_header, second_header = sorted((encoded["signed_proposal_header"], obj(15, alternate_signed)))
    double_proposal = obj(9, u8(2) + blob(first_header) + blob(second_header))

    # --- Complete signing steps ---------------------------------------------
    preimages = {
        "transaction": ("SIGN/TX", encoded["transaction"][:-64]),
        "vote": ("SIGN/VOTE", encoded["vote"][:-64]),
        "proposal": ("SIGN/PROPOSAL", encoded["signed_proposal_header"][:-64]),
        "network_envelope": ("SIGN/ENVELOPE", encoded["network_envelope"][:-64]),
        "handshake": ("SIGN/HANDSHAKE", bytes.fromhex(
            objects["handshake_transcript"]["preimage_hex"])),
        "peer_record": ("SIGN/PEER", bytes.fromhex(
            objects["signed_peer_record"]["preimage_hex"])),
    }
    signatures = []
    for name, (domain, preimage) in preimages.items():
        digest = h(domain, preimage)
        index = backup_index if name == "proposal" else 0
        signatures.append({
            "name": name, "domain": domain, "preimage_hex": preimage.hex(),
            "digest_hex": digest.hex(), "secret_seed_hex": seeds[index].hex(),
            "public_key_hex": pubs[index].hex(),
            "signature_hex": keys[index].sign(digest).hex(),
        })

    # Each entry differs from the valid transaction signature in one way.
    tx_preimage = preimages["transaction"][1]
    tx_signature = keys[0].sign(h("SIGN/TX", tx_preimage))
    s = int.from_bytes(tx_signature[32:], "little")
    invalid_signatures = []

    def bad_signature(name: str, rule: str, *, domain: str = "SIGN/TX",
                      preimage: bytes = tx_preimage, key: bytes = pubs[0],
                      signature: bytes = tx_signature) -> None:
        invalid_signatures.append({
            "name": name, "rule": rule, "domain": domain,
            "preimage_hex": preimage.hex(), "public_key_hex": key.hex(),
            "signature_hex": signature.hex(),
        })

    bad_signature("high_s", "S must be below the group order",
                  signature=tx_signature[:32] + (s + ORDER).to_bytes(32, "little"))
    bad_signature("other_domain", "a signature is bound to its domain",
                  domain="SIGN/VOTE")
    bad_signature("unknown_domain", "the signing-domain registry is closed",
                  domain="SIGN/NET",
                  signature=keys[0].sign(h("SIGN/NET", tx_preimage)))
    bad_signature("other_key", "a signature is bound to its key", key=pubs[1])
    bad_signature("raw_preimage", "the signed message is the domain digest",
                  signature=keys[0].sign(tx_preimage))
    bad_signature("changed_r", "R is authenticated",
                  signature=bytes([tx_signature[0] ^ 1]) + tx_signature[1:])
    bad_signature("other_chain", "chain ID is signed",
                  preimage=tx_preimage.replace(chain, blob(b"prod"), 1))

    proposal_preimage = preimages["proposal"][1]
    proposal_signature = encoded["proposal"][-64:]
    bad_signature("proposal_changed_valid_round", "valid_round is signed",
                  domain="SIGN/PROPOSAL", key=pubs[backup_index], signature=proposal_signature,
                  preimage=proposal_preimage[:-33] + b"\x01" + proposal_preimage[-32:])
    bad_signature("proposal_changed_qc_hash", "the PREVOTE QC hash is signed",
                  domain="SIGN/PROPOSAL", key=pubs[backup_index], signature=proposal_signature,
                  preimage=proposal_preimage[:-1] + bytes([proposal_preimage[-1] ^ 1]))

    # --- Inputs every decoder MUST reject ------------------------------------
    invalid = []

    def reject(schema: str, name: str, rule: str, raw: bytes) -> None:
        invalid.append({"schema": schema, "name": name, "rule": rule,
                        "bytes_hex": raw.hex()})

    def patch(raw: bytes, offset: int, value: bytes) -> bytes:
        assert raw[offset:offset + len(value)] != value
        return raw[:offset] + value + raw[offset + len(value):]

    for name, raw in encoded.items():
        reject("top_level", f"{name}_trailing_byte",
               "input must be fully consumed", raw + b"\0")
        reject("top_level", f"{name}_truncated",
               "every field must be complete", raw[:-1])
    time_at = 8 + len(chain)  # offset of genesis_time
    reject("top_level", "genesis_zero_time", "timestamps are positive",
           patch(encoded["genesis"], time_at, bytes(8)))
    reject("top_level", "genesis_zero_rule_set_hash",
           "rule_set_hash is nonzero",
           patch(encoded["genesis"], time_at + 8, ZERO))
    # One byte/unit below the joint bounds. Each field alone is in range.
    params = encoded["parameter_set"]
    block_at = 8 + 3 * 8 + 4
    tx_units_at = block_at + 4 + 8
    short_body = patch(params, block_at, u32(262144 + 64034 - 1))
    short_units = patch(params, tx_units_at, u64(262144 + 44124 - 1))
    reject("top_level", "parameters_body_one_byte_short",
           "reserve maximal user, evidence and settlement", short_body)
    reject("top_level", "parameters_tx_one_unit_short",
           "reserve receipt effects and lot work", short_units)
    reject("top_level", "genesis_body_one_byte_short",
           "genesis enforces joint capacity",
           encoded["genesis"].replace(params[8:], short_body[8:], 1))
    reject("state_leaf", "scheduled_tx_one_unit_short",
           "the complete scheduled parameter row must fit",
           u8(9) + blob(u64(2)) + blob(short_units))
    registration_key = pubkey(Ed25519PrivateKey.from_private_bytes(fill(6)))
    reject("top_level", "genesis_validator_key_mismatch",
           "genesis validator IDs derive from registration keys",
           encoded["genesis"].replace(pubs[0], registration_key, 1))
    reject("top_level", "duplicate_consensus_key",
           "different validators cannot share a consensus key",
           encoded["validator_set"].replace(pubs[1], pubs[0], 1))
    tx = encoded["transaction"]
    type_at = 8 + len(chain) + 32  # offset of transaction type
    lots_at = type_at + 1 + 32 + 32  # offset of the input-lot count
    reject("top_level", "wrong_magic", "magic is NODO", patch(tx, 0, b"X"))
    reject("top_level", "wrong_version", "version is 1", patch(tx, 5, u8(2)))
    reject("top_level", "unknown_kind", "kinds are 1..15", patch(tx, 7, u8(16)))
    reject("top_level", "other_kind", "a kind fixes its schema",
           patch(tx, 7, u8(6)))
    reject("top_level", "chain_id_uppercase", "chain_id is [a-z0-9_-]{1,64}",
           patch(tx, 12, b"T"))
    reject("top_level", "chain_id_length_overrun",
           "lengths must fit the remaining input", patch(tx, 8, b"\xff" * 4))
    reject("top_level", "transaction_type_unknown", "types are 1..13",
           patch(tx, type_at, u8(14)))
    reject("top_level", "transaction_zero_nonce", "nonce is positive",
           transaction(1, 100, account, nonce=0))
    reject("top_level", "transaction_list_count_overrun",
           "counts must fit the remaining input before allocation",
           patch(tx, lots_at, u32(2 ** 20)))
    pair = [fill(0x21), fill(0x22)]
    reject("top_level", "transaction_unsorted_lots", "input lots are sorted",
           transaction(1, 100, account, lots=pair[::-1]))
    reject("top_level", "transaction_duplicate_lots", "input lots are unique",
           transaction(1, 100, account, lots=[pair[0]] * 2))
    reject("top_level", "transaction_extra_payload",
           "a payload has exactly its type's fields",
           transaction(1, 100, account + b"\0"))
    reject("top_level", "transaction_text_action_with_code",
           "a TEXT proposal carries no action",
           transaction(11, 100, action(3, b"\0asm")))
    vote = encoded["vote"]
    flag_at = 8 + len(chain) + 32 + 8 + 8 + 1  # optional flag of block_id
    reject("top_level", "vote_step_unknown", "steps are 1 and 2",
           patch(vote, flag_at - 1, u8(3)))
    reject("top_level", "vote_optional_flag", "optional flags are 0 or 1",
           patch(vote, flag_at, u8(2)))
    qc = encoded["quorum_certificate"]
    reject("top_level", "qc_below_quorum",
           "signed weight reaches floor(2W/3)+1",
           qc[:-16] + u64(266) + qc[-8:])
    reject("top_level", "qc_wrong_required_weight",
           "required weight is floor(2W/3)+1", qc[:-8] + u64(266))
    # Offset of the vote count after the certificate's own network and tuple.
    votes_at = 8 + len(chain) + 32 + 8 + 8 + 1 + 1 + 32 + 32
    size = 4 + 104
    assert qc[votes_at:votes_at + 8] == u32(4) + u32(104)
    first = votes_at + 4
    reject("top_level", "qc_unsorted_voters", "voters are sorted",
           qc[:first] + qc[first + size:first + 2 * size]
           + qc[first:first + size] + qc[first + 2 * size:])
    reject("top_level", "qc_duplicate_voter", "voters are unique",
           qc[:first + size] + qc[first:first + size] + qc[first + 2 * size:])
    # Keep the prefix at V1. These checks need no authenticated chain history.
    raw_header = encoded["header"]
    height_at = 8 + len(chain) + 32
    version_at = height_at + 8
    next_at = version_at + 2 + 32
    parent_at = next_at + 2 + 32 + 8
    qc_at = len(raw_header) - 204
    assert raw_header[version_at:parent_at - 8] == (u16(1) + rules) * 2
    reject("top_level", "header_active_v2_inside_v1",
           "active version matches the top-level prefix",
           patch(raw_header, version_at, (u16(2) + rules) * 2))
    reject("top_level", "header_missing_rules",
           "V1 retains its nonzero genesis rule hash",
           patch(raw_header, version_at, (u16(1) + ZERO) * 2))
    reject("top_level", "header_hash_substitution",
           "an unchanged version retains its rule hash",
           patch(raw_header, next_at + 2, fill(0x42)))
    reject("top_level", "header_skipped_version",
           "only the immediate successor can be announced",
           patch(raw_header, next_at, u16(3) + fill(0x42)))
    genesis_parent = patch(raw_header, height_at, u64(0))
    genesis_header = patch(genesis_parent, parent_at, ZERO)
    reject("top_level", "genesis_header_parent",
           "genesis has no parent", genesis_parent)
    reject("top_level", "genesis_header_parent_qc",
           "genesis has no parent QC", patch(genesis_header, qc_at, fill(1)))
    reject("top_level", "genesis_header_upgrade",
           "genesis cannot announce a successor",
           patch(genesis_header, next_at, u16(2) + fill(0x42)))
    reject("top_level", "header_height_one_parent_qc",
           "height 1 has an all-zero parent_qc_hash",
           patch(raw_header, qc_at, b"\1"))
    reject("top_level", "qc_complete_vote_entry",
           "an entry holds only voter, time and signature",
           qc[:votes_at] + items([bare("vote")] * 4, structured=True) + qc[-24:])
    reject("top_level", "qc_zero_vote_time", "vote times are positive",
           patch(qc, first + 4 + 32, bytes(8)))
    reject("top_level", "qc_without_network",
           "a certificate names its chain and genesis",
           qc[:8] + qc[8 + len(chain) + 32:])

    proposal = encoded["proposal"]
    reject("top_level", "proposal_body_commitment",
           "the header commits to the body",
           proposal.replace(bare("transaction"),
                            bare("transaction")[:-1] + b"\0", 1))

    # Every variant is correctly signed, so only the named rule can fail.
    def certificate(step: int, round_: int, target: bytes | None, *,
                    height: int = 1, network: bytes = chain + genesis_hash,
                    root: bytes = set_root) -> bytes:
        entries = []
        for index, member in enumerate(members):
            unsigned = obj(6, network + u64(height) + u64(round_) + u8(step)
                           + optional(target) + member + i64(1061 + index))
            entries.append((member, 1061 + index,
                            keys[index].sign(h("SIGN/VOTE", unsigned))))
        return quorum_certificate(network, height, round_, step, target, root,
                                  entries, 400, 400)

    def propose(head: bytes, round_: int, *, parent: bytes | None = None,
                valid_round: int | None = None, lock: bytes | None = None,
                proposer: bytes = backup) -> bytes:
        _, signature = signed(15, "SIGN/PROPOSAL", proposal_commitment(
            head, round_, proposer, valid_round, lock), keys[members.index(proposer)])
        return obj(7, nested(head) + nested(bare("block_body")) + u64(round_)
                   + proposer + optional(parent and nested(parent))
                   + optional(None if valid_round is None else u64(valid_round))
                   + optional(lock and nested(lock)) + signature)

    prevotes = certificate(1, 0, block_id)
    assert propose(header, 1, valid_round=0, lock=prevotes) == proposal
    reject("top_level", "proposal_parent_qc_at_height_one",
           "height 1 has no parent QC",
           propose(header, 1, valid_round=0, lock=prevotes,
                   parent=certificate(2, 0, genesis_hash)))
    second = (header[:len(chain) + 32] + u64(2) + header[len(chain) + 40:])
    reject("top_level", "proposal_missing_parent_qc",
           "every height above 1 carries its parent QC",
           propose(second[:round_at] + u64(1) + second[round_at + 8:proposer_at]
                   + order[2] + second[proposer_at + 32:], 1, proposer=order[2]))
    reject("top_level", "proposal_new_value_from_earlier_round",
           "a value without proof belongs to its own round",
           propose(header, 1))
    reject("top_level", "proposal_new_value_by_other_creator",
           "a new value names its signer as proposer",
           propose(new_value(1, order[0]), 1))
    late = new_value(2, order[2])
    reject("top_level", "proposal_proof_before_value",
           "a value cannot be certified before its round",
           propose(late, 3, proposer=order[3], valid_round=1,
                   lock=certificate(1, 1, h("BLOCK", obj(3, late)))))
    reject("top_level", "proposal_proof_not_earlier",
           "valid_round is below the proposal round",
           propose(header, 1, valid_round=1, lock=certificate(1, 1, block_id)))
    for name, rule, lock in (
            ("other_value", "the proof certifies the proposed value",
             certificate(1, 0, fill(0x42))),
            ("nil", "a nil certificate justifies no value",
             certificate(1, 0, None)),
            ("precommit", "the proof consists of PREVOTEs",
             certificate(2, 0, block_id)),
            ("other_set", "the proof uses the height's validator set",
             certificate(1, 0, block_id, root=fill(0x43))),
            ("other_network", "the proof belongs to this network",
             certificate(1, 0, block_id, network=blob(b"prod") + genesis_hash))):
        reject("top_level", f"proposal_proof_{name}", rule,
               propose(header, 1, valid_round=0, lock=lock))

    artifact = encoded["finalized_artifact"]
    final = nested(bare("quorum_certificate"))
    assert artifact.endswith(final)
    reject("top_level", "artifact_other_network",
           "the final certificate belongs to this network",
           artifact[:-len(final)] + nested(certificate(
               2, 1, block_id, network=blob(b"prod") + genesis_hash)))
    reject("top_level", "artifact_final_qc_before_value",
           "a value cannot be final before its round",
           obj(12, nested(late) + artifact[12 + len(header):-len(final)]
               + nested(certificate(2, 1, h("BLOCK", obj(3, late))))))
    reject("top_level", "legacy_full_proposal_evidence",
           "double proposal evidence carries fixed signed headers",
           obj(9, u8(2) + blob(proposal) + blob(second_header)))
    reject("top_level", "signed_header_nonzero_padding",
           "the unused header field bytes are zero",
           patch(encoded["signed_proposal_header"], 12 + len(header), b"\x01"))
    reject("top_level", "double_proposal_unsorted_headers",
           "signed headers are strictly ordered",
           obj(9, u8(2) + blob(second_header) + blob(first_header)))
    for name, rule, round_, proposer, proof in (
            ("other_round", "a new value belongs to its own round",
             2, backup, bytes(41)),
            ("other_creator", "a new value names its signer as proposer",
             1, order[0], bytes(41)),
            ("proof_before_value", "a value cannot be certified before its round",
             5, backup, u8(1) + u64(0) + fill(0x77)),
            ("proof_not_earlier", "valid_round is below the proposal round",
             5, backup, u8(1) + u64(5) + fill(0x77)),
            ("missing_proof_hash", "proof fields are present together",
             5, backup, u8(1) + u64(1) + ZERO),
            ("hidden_proof_hash", "absent proof fields are zero",
             1, backup, u8(0) + u64(0) + fill(0x77))):
        unsigned = obj(15, blob(alternate_header)
                       + bytes(564 - len(alternate_header)) + u64(round_)
                       + proposer + proof)
        reject("top_level", f"signed_header_{name}", rule,
               unsigned + keys[members.index(proposer)].sign(h("SIGN/PROPOSAL", unsigned)))

    # Range pages. The state has seven leaves and a page proves three of them.
    page_leaves = [u8(2) + blob(fill(0x30 + n)) + blob(
        fill(0x41) + account + u64(n + 1) + u64(1) + u8(1) + i64(0))
        for n in range(7)]
    page_header = (header[:-(32 + 4 + 8)] + merkle("state", page_leaves)
                   + header[-12:])
    hashes = [h("MERKLE-LEAF/state", u32(n) + leaf)
              for n, leaf in enumerate(page_leaves)]

    def node(left: bytes, right: bytes) -> bytes:
        return h("MERKLE-NODE/state", left + right)

    # Leaves 2..4: the pair on the left, then leaf 5 and leaf 6.
    complement = [node(hashes[0], hashes[1]), hashes[5], hashes[6]]

    def page(*, count: int = 7, first: int = 2, rows: list[bytes] | None = None,
             proof: list[bytes] | None = None, head: bytes = page_header) -> bytes:
        return obj(13, nested(head) + u32(count) + u32(first)
                   + items(page_leaves[2:5] if rows is None else rows,
                           structured=True)
                   + items(complement if proof is None else proof))

    pages = [{"name": "middle_range", "first": 2, "count": 3, "leaves": 7,
              "bytes_hex": page().hex()},
             {"name": "single_leaf", "first": 6, "count": 1, "leaves": 7,
              "bytes_hex": page(
                  first=6, rows=page_leaves[6:],
                  proof=[node(node(hashes[0], hashes[1]),
                              node(hashes[2], hashes[3])),
                         node(hashes[4], hashes[5])]).hex()},
             {"name": "complete_state", "first": 0, "count": 7, "leaves": 7,
              "bytes_hex": page(first=0, rows=page_leaves, proof=[]).hex()}]
    for name, rule, raw in (
            ("page_empty", "a page holds at least one leaf", page(rows=[])),
            ("page_wrong_index", "the proof binds leaf positions",
             page(first=3)),
            ("page_wrong_count", "the root commits to the leaf count",
             page(count=8)),  # Same tree hash, so only the count differs.
            ("page_outside_state", "the range ends inside the state",
             page(count=4, proof=complement[:1])),
            ("page_missing_proof_hash", "the range proof is complete",
             page(proof=complement[:-1])),
            ("page_extra_proof_hash", "the range proof has no extra hashes",
             page(proof=complement + [ZERO])),
            ("page_reordered_proof", "proof hashes follow tree order",
             page(proof=complement[::-1])),
            ("page_omitted_leaf", "every leaf of the range is present",
             page(rows=[page_leaves[2], page_leaves[4]])),
            ("page_unsorted_leaves", "leaves sort by domain and key",
             page(rows=[page_leaves[3], page_leaves[2], page_leaves[4]])),
            ("page_genesis_height", "genesis state comes from kind 1",
             page(head=page_header[:len(chain) + 32] + u64(0)
                  + page_header[len(chain) + 40:round_at + 8] + ZERO
                  + page_header[stamp_at:]))):
        reject("top_level", name, rule, raw)
    reject("top_level", "snapshot_state_root",
           "the state root commits to the leaves",
           patch(encoded["state_snapshot"],
                 8 + 4 + len(header) - (32 + 4 + 8), ZERO))

    # 1,400 units exist and ten epochs issue. At 100 units per member the
    # first rejected schedule supplies 962,000.
    stake_at = 8 + len(chain) + 8 + 32 + 4 + 16
    assert encoded["genesis"][stake_at:stake_at + 8] == u64(100)
    range_at = len(encoded["genesis"]) - 8
    for name, units in (("genesis_membership_bound", 96060),
                        ("genesis_supply_overflow", 2 ** 63)):
        reject("top_level", name,
               "supply over minimum stake stays below 9,620 and fits u64",
               encoded["genesis"][:range_at] + u64(units))
    reject("top_level", "envelope_payload_hash",
           "payload_hash is H(NET-PAYLOAD, payload)",
           patch(encoded["network_envelope"], -96 + len(
               encoded["network_envelope"]), b"\0" * 32))

    leaf = {entry["name"]: bytes.fromhex(entry["leaf_hex"])
            for entry in state_leaves}
    reject("state_leaf", "unknown_domain", "domains are 1..13",
           patch(leaf["account"], 0, u8(14)))
    reject("state_leaf", "account_key_mismatch",
           "the key is the account ID of the public key",
           patch(leaf["account"], 5, b"\0"))
    reject("state_leaf", "supply_nonzero_key", "singleton keys are zero",
           patch(leaf["supply"], 5, b"\1"))
    reject("state_leaf", "account_key_missing",
           "a nonzero nonce requires a public key", leaf["account"][:-32] + ZERO)
    reject("state_leaf", "coin_lot_status", "lot statuses are 1..7",
           patch(leaf["coin_lot"], len(leaf["coin_lot"]) - 9, u8(8)))
    reject("state_leaf", "stake_unlock_without_epoch",
           "queued unlock requires an epoch", leaf["stake"][:-8] + u64(0))
    reject("state_leaf", "stake_unlock_without_amount",
           "queued unlock requires a positive amount",
           patch(leaf["stake"], len(leaf["stake"]) - 16, u64(0)))
    reject("state_leaf", "validator_rotation_without_epoch",
           "queued key requires an epoch", leaf["validator"][:-8] + u64(0))
    reject("state_leaf", "validator_rotation_without_key",
           "rotation epoch requires a pending key",
           leaf["validator"].replace(pubs[2], ZERO))
    reject("state_leaf", "validator_rotation_same_key",
           "rotation requires a distinct key",
           leaf["validator"].replace(pubs[2], pubs[1]))
    records = {entry["tag"]: bytes.fromhex(entry["record_hex"])
               for entry in system_records}
    reject("system_record", "slash_hash_length",
           "tag 1 carries a 32-byte hash", records[1][:65] + blob(u8(1)))
    reject("system_record", "upgrade_status",
           "tag 8 carries a typed upgrade schedule", records[8][:-1] + u8(0))
    for name, tags in (("proposer_before_liveness", [9, 10]),
                       ("issuance_after_maturity", [2, 6]),
                       ("duplicate_governance_execution", [7, 5, 7])):
        reject("top_level", name, "records follow transition order without duplicates",
               obj(4, items([]) + items([])
                   + items([records[tag] for tag in tags], structured=True)))
    def message(kind: int, payload: bytes) -> bytes:
        unsigned = obj(14, chain + genesis_hash + u16(kind) + peer + u64(kind)
                       + i64(1062) + u32(30) + blob(payload)
                       + h("NET-PAYLOAD", payload))
        return unsigned + keys[0].sign(h("SIGN/ENVELOPE", unsigned))

    reject("top_level", "checkpoint_other_set",
           "the header commits to the supplied validator set",
           message(14, nested(header) + nested(bare("validator_set")[:-9]
                                               + u64(101) + u8(2)) + final))
    reject("top_level", "checkpoint_prevotes",
           "a checkpoint carries a PRECOMMIT certificate",
           message(14, nested(header) + nested(bare("validator_set"))
                   + nested(certificate(1, 1, block_id))))
    reject("top_level", "manifest_without_pages",
           "a manifest announces at least one page",
           message(17, u64(12) + nested(header) + u32(1) + u32(0)))
    reject("top_level", "manifest_more_pages_than_leaves",
           "every page holds a leaf",
           message(17, u64(12) + nested(header) + u32(1) + u32(2)))
    reject("top_level", "chunk_raw_bytes",
           "a chunk carries one complete state page",
           message(18, u64(12) + u32(0) + blob(bytes([1, 2, 3, 4]))))

    record = records[9]
    reject("system_record", "unknown_tag", "tags are 1..10",
           patch(record, 0, u8(11)))
    reject("system_record", "proposer_hash_length",
           "tag 9 carries a 32-byte hash",
           record[:65] + blob(record[69:-1]))
    reject("peer_record", "endpoint_nul", "strings contain no NUL",
           peer_record.replace(b"127.0.0.1", b"127.0.0\0001", 1))
    reject("peer_record", "endpoint_invalid_utf8", "strings are UTF-8",
           peer_record.replace(b"127.0.0.1", b"127.0.0\xff1", 1))
    reject("peer_record", "endpoint_not_nfc", "strings are in NFC",
           peer_record.replace(blob(b"127.0.0.1:4242"),
                               blob("e\u0301:4242".encode()), 1))
    reject("peer_record", "peer_id_mismatch", "peer_id is H(PEER, key)",
           patch(peer_record, len(chain) + 32, b"\0"))

    hash_inputs = [("TXID", b""), ("BLOCK", b""), ("NET-PAYLOAD", b"\0\xff"),
                   ("TREASURY", b""), ("PROPOSER-SCHEDULE", b""),
                   ("UPGRADE-ID", u64(90001)), ("LOT", fill(0x24) + u32(0))]
    trees = [("tx", []), ("tx", [b"\0\xff"]), ("tx", [b"a", b"b", b"c"]),
             ("tx", [b"a", b"b", b"c", b"c"]), ("receipt", [b"a"]),
             ("evidence", [b"a"]), ("state", [b"a"]),
             ("state", [bytes([n]) for n in range(7)])]
    return {
        "format": "nodo-v1-conformance-vectors-1",
        "note": "Published test keys and encoding fixtures; never use these "
                "keys, and do not read them as valid chain state.",
        "hashes": [{"domain": domain, "input_hex": data.hex(),
                    "digest_hex": h(domain, data).hex()}
                   for domain, data in hash_inputs],
        "merkle_roots": [{"kind": kind,
                          "elements_hex": [value.hex() for value in values],
                          "root_hex": merkle(kind, values).hex()}
                         for kind, values in trees],
        "identities": [{"public_key_hex": pub.hex(),
                        "account_id_hex": h("ACCOUNT", pub).hex(),
                        "validator_id_hex": h("VALIDATOR", pub).hex(),
                        "peer_id_hex": h("PEER", pub).hex()} for pub in pubs],
        "object_ids": [{"object": name, "domain": ID_DOMAINS[name],
                        "id_hex": h(ID_DOMAINS[name], raw).hex()}
                       for name, raw in encoded.items()],
        "signatures": signatures,
        "invalid_signatures": invalid_signatures,
        "double_proposal_evidence": [{"bytes_hex": double_proposal.hex(),
                                       "id_hex": h("EVIDENCE", double_proposal).hex()}],
        "transactions": transactions,
        "state_leaves": state_leaves,
        "system_records": system_records,
        "network_messages": network_messages,
        "state_pages": pages,
        "invalid": invalid,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true",
                        help="compare regenerated vectors with the committed file")
    args = parser.parse_args()
    vectors = make_conformance()
    content = json.dumps(vectors, indent=1) + "\n"
    counts = ", ".join(f"{len(value)} {name}" for name, value in vectors.items()
                       if isinstance(value, list))
    if args.check:
        if OUTPUT.read_text(encoding="utf-8") != content:
            raise SystemExit("v1 conformance vectors differ; regenerate them")
        print(f"V1 conformance vectors match: {counts}.")
    else:
        OUTPUT.write_text(content, encoding="utf-8", newline="\n")
        print(f"Wrote {OUTPUT}: {counts}.")


if __name__ == "__main__":
    main()
