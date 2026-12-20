# ADR 0009: Deterministic v1 resource units and congestion fee

**Status.** Accepted v1 design decision. [V1ResourceFee](../../src/economics/V1ResourceFee.cpp)
meters the [V1 verifier](../protocol/v1-verification.md) using the executed
body, created lots, actual receipts and both validator counts. The
[development profile](../protocol/block-capacity.md) uses the same
coefficients with its own canonical bytes, domain effects and fixed
capacity parameters. Both enforce the parent price and
[full fee burn](../economics/monetary-policy.md#fees).

## Decision and units

V1 has one nonnegative, integer resource unit schedule. It is a consensus
accounting measure, not elapsed CPU time. The schedule below is fixed for v1;
changing any coefficient, type surcharge or limit requires a new protocol
version and activation height. All operands are unsigned and arithmetic is
checked; the fixed, bounded meter terms fit u64, while fee and adjustment
products use 128-bit intermediates. Overflow invalidates the candidate; it
never wraps, saturates an offered fee or becomes zero.

A valid transaction is executed hypothetically before fee admission. Its
canonical, complete top-level bytes and resulting canonical, complete receipt
bytes determine the fee. Let `I` be the number of input lots, `O` the number
of newly created coin lots, and `E` the number of receipt effect IDs. The
offered `fee` is already a transaction field, so it determines change and
these counts without a fee fixed point. Invalid execution invalidates the
transaction before any fee is charged.

```text
tx_units = transaction_bytes + receipt_bytes + 1024
         + 128*I + 256*O + 64*E + type_surcharge[type]
```

The 1024 units reserve one Ed25519 verification. Input and output charges
cover coin-lot lookup and creation; effect IDs charge committed state changes.
The fixed type surcharge covers the type's bounded protocol work. These are
protocol prices, not implementation-dependent counters, so an optimizer or
cache cannot change consensus units. The registry is closed under
[ADR 0011](adr-0011-fixed-function-v1.md): there is no v1 VM instruction
meter, contract call or unpriced code path. The exact schedule is:

| Type | Surcharge |
| --- | ---: |
| 1 TRANSFER | 256 |
| 2 BURN | 128 |
| 3 STAKE_DEPOSIT, 4 STAKE_UNLOCK, 5 STAKE_WITHDRAW, 6 STAKE_TOP_UP | 512 |
| 7 VALIDATOR_REGISTER | 1024 |
| 8 VALIDATOR_EXIT_REQUEST, 9 VALIDATOR_UNJAIL_REQUEST | 384 |
| 10 VALIDATOR_KEY_ROTATE, 11 GOVERNANCE_PROPOSE | 768 |
| 12 GOVERNANCE_VOTE | 512 |
| 13 GOVERNANCE_EXECUTE | 1536 |

`I <= 128`, `O <= 2` and `E <= 256` are independent v1 validity limits.
The receipt schema makes its complete size exactly `92 + 32*E` bytes; a
different declared length is invalid. The full transaction and receipt obey
their separate binary size caps. No unbounded iteration over user-provided
lists is permitted during execution.
Validators re-execute each transaction and recompute the receipt, counts,
units and fee; a proposer-supplied receipt or header is not authoritative.
The transaction receipt records its computed `units` and offered `fee`.

Evidence and system transitions are also charged against the block, even
though they carry no transaction fee. The
[proposer-priority transition](adr-0012-proposer-selection.md) emits one
mandatory, bounded tag-9 system record and receipt at every finalized height;
the [liveness-window transition](adr-0013-liveness-accountability.md) emits
one mandatory tag-10 record and receipt. Their units are reserved before
user transaction selection:

```text
evidence_units = complete_evidence_bytes + 2*1024 + 512
system_units   = nested_record_bytes + complete_receipt_bytes
               + 1024 + 64*receipt_effect_ids
liveness_units = system_units + 128*max(old_set_count, next_set_count)
```

`nested_record_bytes` includes its four-byte length prefix. Evidence verifies
two conflicting signatures, and its slashing system record is charged
separately. The liveness surcharge pays for re-encoding and checking every
active counter, including nonsigners; it is never multiplied only by QC
signers. At non-boundary heights the two set counts are equal; a boundary
charges the larger set because both the old assessment and new vector reset
must be processed. A system receipt has `fee = 0`, its computed `units`, and exactly
one effect ID for each V1 record. Count only newly created lots in each
user step. A type 13 execution reserves its action. Treasury outputs belong
to the later system step. The [transition function](state-transitions-v1.md)
defines the zero-effect fee floor, dry run, effect order and record bytes.

## Joint capacity invariant

A legal parameter row must leave room for **one full user transaction**
alongside the largest mandatory phase, 32 full evidence objects, all 32
slash steps and the longest action triggered by that transaction. This is
a resource guarantee for otherwise admissible work. It is independent of
account funds, price, eligibility, proposer selection and transaction order.

Let `X=max_tx_bytes`, `B=max_block_bytes`, `U=max_tx_units` and
`M=max_block_units`. Validate these inclusive inequalities as a group.

| Field | Lower bound | Upper bound |
| --- | ---: | ---: |
| X | 428 | 262144 |
| B | X + 64034 | 1048576 |
| U | X + 44124 | min(4194304, floor(M/2)) |
| M | 5000000 | 16777216 |

All rows must also satisfy `U + 1577278 <= M` and
`B + 28080 <= 2096313`. These follow from the current caps. Check them
explicitly to catch inconsistent future changes. A syntactically valid
single parameter is insufficient. At proposal and execution, substitute
the change into the **last scheduled complete row**, including earlier
reservations in the block. Reject before accepting the change if the
result fails any inequality or fee check. Never narrow a proposed u64
before checking its range. Apply the same checks to genesis, every
stored or imported row and the row selected at activation. A later valid
row cannot repair an invalid one. Do not combine maxima from different
epochs to validate a single candidate.

### Body and receipts

Follow [ADR 0008](adr-0008-canonical-binary.md). A complete object of
size `s` nested as a structured list element costs `s-8+4`. A raw system
record has no top-level prefix. For chain ID length `C <= 64` the following
bounds include all counts, length fields and optional flags where present.

| Object | Derivation | Bytes charged to its container |
| --- | --- | ---: |
| Complete kind 4 body before elements | 8 prefix + 3 × 4 counts | 20 |
| Kind 2 user transaction | Complete `181+C+32*I+payload_size` | complete − 4 |
| Kind 9 evidence | Complete `8+1+2*(4+721)` with two **complete** signed headers. A signed kind 6 is at most 262, so the other variant costs at most 541 complete. | ≤ 1455 |
| Ordinary system record | `4+1+32+32+4+32` including the list length field | 105 |
| Tag 8 upgrade or cancellation | Replace the last 32 by `2+2+5*32+1=165` | 238 |
| Kind 5 user receipt | Complete `92+32*E`, E ≤ 256 | ≤ 8280 |
| Kind 5 system receipt | Exactly one effect | 120 |

The minimum X supports every type with one fee input even on a 64-byte
chain ID. The largest payload is the type 11 upgrade, `45+106=151` bytes,
so `181+64+32+151=428`. With 128 inputs the largest current typed shape is
4492 bytes. Reserve the entire configured X even when a particular type
cannot fill it. The 262144-byte outer cap does not authorize padding.

Since `L*T >= 86400` and `T <= 300`, epochs have at least 288 heights.
The first height (up to 128 combined decisions and expiries) and the last
(up to 128 releases, one issuance and one changed set) are disjoint.
Add tags 10 and 9 at **every** height. At most 132 ordinary records
are due before optional work. A key rotation or partial slash updates
the committed state within its specified step. It creates no extra
per-lot receipt. Each evidence adds one slash record even when the
effective penalty is zero. Each eligible type 13 adds one execution
record, with at most one tag 8 in the block.

```text
body reserve = 20 + (X - 4) + 132*105 + 32*(1455 + 105) + 238
             = X + 64034
framed receipt reserve = 8280 + (132 + 32 + 1)*120 = 28080
```

Thus the reserved case needs one user, 32 proofs, 165 records and 166
receipts. The absolute caps are 4096 users, 32 proofs, 4096 records and
8192 receipts. Additional transactions, effects and action records are
admissible only after charging **all** actual counts, bytes and units.
A producer must shorten the optional list if necessary and re-execute.
Dropping a required effect, splitting a due phase across heights or
repairing a received block is forbidden.

### Unit proof

The largest fee-meter overhead above X is bounded by
`8284 + 1024 + 128*128 + 256*2 + 64*256 + 1536 = 44124`.
This safely combines independent maxima. With `N=max(old_count,next_count)`
an ordinary record costs 1317 units, a tag 8 costs 1450, and participation
adds `128*N` once. The combined non-user bound including the triggered action is

```text
132*1317 + 32*(1459 + 2*1024 + 512 + 1317) + 1450 + 128*N
= 346046 + 128*N <= 1577278 for N <= 9619.
```

At the smallest M, the two standing records alone cost at most 1233866,
below the reserved quarter of 1250000. The whole settlement can exceed
that quarter. Enforce **both** `user_units <= floor(3*M/4)` and
`user_units + evidence_units + system_units <= M`. As `U <= floor(M/2)`
and `1577278 <= floor(M/2)` for every M, even the most expensive permitted
single user fits. Charge actual work to the header exactly once, never
the unused reserve. A block with no users still pays its mandatory units.

### Finality and transport

Use complete body size `b`, total **nested** receipt bytes `r` and
complete certificate sizes `Q`. The longest kind 3 payload is `500+64=564`
bytes, 572 standalone and 568 nested. A kind 8 with `n` non-nil entries
on the longest chain ID costs `218+108*n` bytes, or 1039070 for the largest
set of 9619. Reserve the entire
1048576-byte kind 8 cap for **each** certificate regardless of actual
signers. No candidate may depend on later receiving a smaller certificate.

- Kind 7 with its round, proposer, all optional fields and a 64-byte
  signature costs at most
  `8+568+(b-4)+40+1+(Qparent-4)+9+1+(Qvalid-4)+64`.
  This is `b+679+Qparent+Qvalid`, at most 3146407 with two capped certificates.
- Kind 12 costs at most
  `8+568+(b-4)+4+r+1+(Qparent-4)+(Qfinal-4)`.
  This is `b+r+569+Qparent+Qfinal`. Keep the same reservation at height 1
  even though it omits the parent certificate.
- Kind 14 adds at most 262 bytes. A single-artifact range reply adds a
  further `8+4+4-8=8`. Its 4-byte frame prefix is outside the 4194304-byte
  envelope and within the 5242880-byte transport cap. Batch fewer artifacts
  whenever necessary. Direct finalized gossip is smaller.

Before signing, and again on finalization, replay and import, require
`b+r <= 4194304-262-8-569-2*1048576 = 2096313`. Also enforce every individual
object cap. Even at maximum B the guaranteed case uses at most
`1048576+28080=1076656` combined bytes. Additional receipts can exhaust
this limit before the body fills. Checking only the actual final artifact
or checking receipts individually is insufficient.

The [maximum settlement](../../scripts/test_v1_maximum_settlement.py)
exercises the bound at a boundary with 9619 validators in the historical
and signing sets, a 64-byte chain ID and a 4373-byte governance execution.
Its parent PRECOMMIT certificate authenticates the checkpoint before
participation is counted. Both reference executions must agree on all
effects, receipts, roots and units. The
[native check](../../scripts/check_v1_capacity.py) admits that proposal,
verifies the finalized artifact with both full certificates and checks
the exact charge. Replacing a parent signature and signing the changed
proposal again must fail with `B_QC`, even after a cache hit would have
been possible for the original parent certificate. See the
[reproduction command](vectors-v1.md#joint-capacity-cases).

The meter prices any nonempty set, including a small set after mandatory
penalties. Genesis and voluntary changes retain the distinct four-member
requirements of [ADR 0003](adr-0003-epoch-validator-sets.md).
The 9619 bound is also the largest set that
[ADR 0008](adr-0008-canonical-binary.md#size-limits) can encode, and genesis
guarantees that no later set passes it. The proof covers all legal
certificates including unequal parent and child sizes. Both certificates of a
proposal are present before PREVOTE. A change to the wire caps, membership bounds, receipt layout or
mandatory phases requires re-derivation and fresh vectors.

## Fee price and parameter constraints

The v1 parameter set includes `max_tx_units:u64` after `max_block_units:u64`.
`fee_per_unit` is a positive u64 minimum and the initial congestion price.
`fee_base` is a nonnegative u64 per-transaction charge. Reject a row if
`fee_base + fee_per_unit*max_tx_units` exceeds u64. Fee and limit changes
take effect only at a finalized epoch boundary under the committed
parameter root.

The compact header adds `base_fee_per_unit:u64` immediately after
`parameter_root`. At height 1 it equals the genesis `fee_per_unit`. At height
`h > 1`, let `P` be the parent header's base fee, `U` its checked
`resource_units`, `M` its historical `max_block_units`, `T=floor(M/2)`, and
`F` the child parameter set's `fee_per_unit` floor. The next price is:

```text
if U > T: candidate = min(u64_max, P + max(1, floor(P*(U-T)/(8*T))))
if U = T: candidate = P
if U < T: candidate = P - floor(P*(T-U)/(8*T))
base_fee_per_unit = max(F, candidate)
```

The parent cap and usage determine the adjustment even across an epoch
boundary; the child floor then applies. A positive block is checked against
its own header price. Empty blocks lower the price toward the floor. The
`max(1, ...)` upward step prevents a price of one from becoming stuck under
congestion; u64 saturation cannot wrap. The parent and child parameter roots
identify the exact historical inputs. A mismatch in the header invalidates
the block.

For transaction units `u`, the minimum fee is
`fee_base + base_fee_per_unit*u`, calculated without overflow. The offered
u64 fee must meet or exceed it. The **entire offered fee is burned**; there
is no validator, proposer, treasury or refund split in v1. Overpayment is
also burned. This avoids introducing an unspecified reward or subsidy path.
No fee is charged for an invalid transaction because it cannot appear in a
valid block. If the minimum exceeds u64, that transaction is inadmissible
at that height; empty blocks still permit the base fee to decay.

Mempool admission simulates units against the current committed state and
next expected base fee, then rechecks at proposal time. Local ordering uses
offered fee per unit with exact cross multiplication, then arrival time and
transaction ID; it does not define block validity. Local per-sender pending
counts and resource quotas prevent one sender from monopolizing the pool.
A transaction may become temporarily inadmissible when state, limits or base
fee change; nodes evict or re-evaluate it without inventing a consensus
grandfather rule.

## Rationale and implementation boundary

Charging bytes, cryptographic verification, lot work, recorded state effects
and type-specific operations closes the flat-fee amplification in the
development protocol. Hard byte, count, per-transaction and block unit caps
bound work even when an attacker can pay. The parent usage and committed
child fee floor determine the next congestion price, so no local mempool,
wall clock or proposer vote selects a different price. Fixed coefficients
need independent measurement on the target execution engine before a public
v1 genesis; prices and hard caps must be reviewed together with worst-case
mandatory epoch work. The fixed surcharges do not excuse a state scan with
unbounded cost: every type and system transition must use bounded, indexed
access or a deterministic resumable cursor. Adversarial-state benchmarks
must show that the maximum admitted work fits the target block time and
memory budget; otherwise the limits or versioned cost schedule must change
before genesis.

The [codec](../../src/serialization/V1CanonicalCodec.cpp) checks complete
parameter rows through `V1ResourceFee`. `applyParameterChange` previews a
replacement. `validateBlockCapacity` takes locally derived receipts, created
lot counts and the larger set size. It checks ordered receipt bindings,
system counts, canonical bytes and recomputed units. The arithmetic helper
`blockUnits` alone cannot certify a candidate. State execution must still
derive the exact mandatory effects, verify signatures and fees and compare
the result with the header. The [capacity checks](../protocol/block-capacity.md)
cover production, validation, sync, import and replay under each profile.
The [V1 transition](../../src/consensus/V1Execution.cpp) and the
[development transition](../../src/core/StateTransitionPreview.cpp)
recompute receipts and charges before publishing state. Both pending
queues apply sender quotas and order eligible heads by fee per unit.
The development profile has a separate network identity, ledger and
genesis. Public V1 activation and independent monetary reconciliation
remain separate release gates.

[Programmable V2](../architecture/programmable-l1.md#gas-identity-and-monetary-integrity)
requires its own versioned gas, storage pricing and settlement rules.
V1's full burn, transaction costs and reserved system capacity remain
binding at every V1 height, including historical replay.
