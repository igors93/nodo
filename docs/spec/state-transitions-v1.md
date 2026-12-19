# V1 state transitions

This is the normative execution part of [protocol V1 §§3–4](protocol-v1.md#3-state-machine).
It fixes the mapping from an authenticated parent, historical context and
candidate to one accepted result or one rejection. It has no activation
height. The development transaction executor uses a different ledger.

## Inputs and atomicity

Use the genesis document pinned by hash, the exact parent leaves and their
verified state root, the frozen validator and parameter sets, applicable
rule hash, historical finalized headers, opening electorates and offense
sets. Use the candidate's verified height `h`, BFT time `t`, base price,
transaction sequence, sorted evidence and the signers of the **exact**
verified parent QC committed by the header. These are consensus inputs,
never a local clock, mempool, current peer view or registry substitution.
Section 5 and ADRs 0006, 0009, 0010, 0012 and 0013 authenticate them. Missing
history or a mismatched root stops validation. A different valid parent QC
can give different participation and constitutes a different candidate.
The [proposal carries the certificate](adr-0008-canonical-binary.md#the-exact-parent-certificate),
and [admission](protocol-v1.md#admission-before-prevote) authenticates it
before execution starts.

Let `e=(h-1) div L`, `n=e+1`, `D=activation_delay_epochs`,
`M=min_validator_stake`, `Z=32 zero bytes`. All orderings use unsigned raw
byte order, with no locale or iteration-order dependency. All amounts are
integer raw units. Use exact integers for products, thresholds and sums,
including the entire issuance schedule. Check before conversion to the
wire width. Supply, amounts, heights and weights fit u64, times are positive
i64 except zero sentinels, priorities signed i128. Never wrap. Unsigned
division floors except the stated ceiling rules. New user-scheduled epochs
must be less than `u64_max div L` to leave room for the full epoch and child.
The named upgrade height follows ADR 0010.

Validate and execute on a private copy. Within a block each transaction
sees the entire preceding user prefix, including spent markers, nonce and
change. No user sees subsequent system outputs. Generate mandatory records
locally. Check all supplied bytes, charges, counts and header commitments
against the recomputation. Publish the state, records and receipts only on
complete success. A failure discards everything including successful prefixes,
new IDs, queue changes, nonce increments and fees. Never produce a failed
receipt. A snapshot represents a **completed** height. Intermediate receipt
roots are commitments to steps, never admissible snapshot boundaries.

## Initial state and invariants

The binary genesis fields in [ADR 0008](adr-0008-canonical-binary.md)
are the immutable allocation. Genesis lot IDs, their origin IDs and position
IDs are literal 32-byte fields supplied by the pinned document, sorted and
unique by key within each domain. They are not derived from the genesis hash
(which would be circular). Neither a bootstrap weight nor a cached balance
creates coins. Apply these rules before height 1.

1. Insert one account per initial public key, keyed by `H("ACCOUNT",key)`,
   with nonce zero and the sum of its AVAILABLE lots. Exclude the reserved
   treasury ID `H("TREASURY",empty)`. An ordinary recipient without an account
   acquires one at first credit, key Z and nonce zero. Only a valid signature
   whose public key derives that account ID can bind Z, once, on first debit.
   A bound account retains its key even at zero balance.
2. Insert each positive lot once at height zero with deadline zero. Status 1
   and 2 owners must be initial accounts. Status 4 belongs only to treasury.
   Set `genesis` to their sum, with minted, burned and slashed-burned zero.
   The sum of genesis plus every inclusive issuance range's
   `(last-first+1)*units` must fit u64 and be below `9620*M`, which bounds
   [every later set](adr-0001-validator-weight.md#membership-bound). Ranges start after epoch zero,
   use positive amounts and never overlap. Parameter schedule key zero contains the complete
   kind 11 bytes. Later parameter rows contain full sets too.
3. Require at least four ACTIVE validators. Require exactly one self-owned
   position per initial validator, with exactly its 1–128 STAKED lot IDs, no
   unbonding IDs and all epochs and queued amounts zero. Weight is the
   exact sum of those lots and at least M. Initialize the corresponding
   registry row with position ID, registration key, owner, ACTIVE, zero
   epochs and deadline, no rotation. Reject unassigned, duplicated, foreign
   or underfunded backing. No delegation in V1.
4. Initialize the two schedules on that set, height, epoch, counters and
   priorities all zero. All other domains are empty. The active set used by
   a child is reconstructible from tag 13's IDs and weights and tag 4's
   owner and current key. Every kind 10 entry in that set has status 2 even
   while its registry row is EXITING or newly JAILED. The set root must
   match both schedules and the parent's next-set commitment.

Every STAKED or UNBONDING lot occurs in exactly one corresponding sorted
position list and shares its owner. The two lists are disjoint and contain
at most 256 IDs together. No other
status occurs there. The live DEPOSIT lots are in bijection with OPEN
proposals, one distinct lot per proposal. A proposal keeps its deposit ID
after resolution. Verify both the original proposal ID as the lot origin
and the derivation of output zero, even after the refund is spent.
A validator binds exactly one position with the same
owner and validator ID. An unselected position confers no vote, cannot
be slashed for a different position and can request release. Never erase
a position, validator, execution record, processed evidence ID or tombstone.

Every ordinary account's available balance must equal the sum of its status
1 lots. Treasury is the sum of status 4 lots. Reconcile this equation on
the input, every transaction, each complete monetary operation and the final
state using checked sums. On imported state reconcile the genesis counter
against the pinned allocation, minted against all completed epochs and
slashed_burned against all processed penalties. A balanced insertion of
unissued funds still fails these independent checks.

```text
genesis + minted - burned - slashed_burned
  = AVAILABLE + STAKED + UNBONDING + TREASURY + DEPOSIT
```

Each term on the right is a disjoint sum of positive lot amounts. Status 5
SPENT and 6 BURNED are immutable tombstones. A status change alone preserves
every field except the new status and an explicitly changed deadline.
A live lot has nonzero unlock time exactly when UNBONDING. Every newly
created lot has height h, zero deadline unless specified and a fresh ID
even against tombstones. Splits preserve owner and origin on each descendant
unless explicitly transferred. Never resize a lot or count both its
tombstone and descendants. No sum of cached balances can substitute for this
ledger. A frozen historical voting set remains unchanged by a later burn.
Only a verified slash can reduce backing below an already selected weight
before the next boundary, where that identity must be removed. Never assign
new voting weight without sufficient locked backing.

## User sequence

Use `x=H("TXID",complete_signed_kind_2)` and
`out(i)=H("LOT",x || u32(i))`. Default origin is x. Account, position,
proposal and validator IDs are separate namespaces. No collision resolution
or index compaction. Use the exact fields and signing preimages of §§2–4.
An Ed25519 transaction or newly bound consensus key is the canonical
compressed encoding of a nonidentity point of prime order. Zero is never
a signing key. Verify the canonical signature, including reduced S. A key
change cannot change the transaction sender's account key.

Debit exactly the named AVAILABLE inputs, in ascending ID order, all owned
by the sender. Mark them SPENT. Debit the full input sum from the account
and credit each created AVAILABLE lot to its owner. Increment nonce once.
Burn the entire offered fee, including overpayment, in `burned`. There is
no fee lot. The debit target is fee plus amount for 1, 2, 3, 6 and 11,
otherwise fee alone. Return positive input sum minus target as AVAILABLE
`out(1)` to sender except for type 5, which combines it with withdrawal.
Omit every zero output. The following predicates and changes are exhaustive.

| Type | Conditions and additional writes |
| --- | --- |
| 1 | Recipient differs from sender and treasury. Credit amount as AVAILABLE `out(0)`. |
| 2 | Add amount to `burned`. Only change can be created. |
| 3 | Name a prospective unregistered validator ID. Create STAKED `out(0)` owned by sender. Create `H("POSITION",x)` with sender, that ID, singleton locked list, empty unbonding list, eligibility e+D and zero pending fields. The ID is reserved only by registration. |
| 4 | Owned position, no queued unlock, amount at most locked. If bound, require JAILED, EXITED, or ACTIVE with at least M remaining. Set unlock amount and epoch e+D. Keep all lots locked until actual boundary release. |
| 5 | Owned position. Reject if this block carries evidence against its bound validator. Select only unbonding lots with `unlock_time <= t` in ID order to cover amount. Reject a shortfall. Mark selected lots SPENT and unlink. Credit sender with amount plus change as AVAILABLE `out(0)`. A partially consumed last lot produces UNBONDING `out(1)` with the old origin and deadline, inserted into the unbonding list. |
| 6 | Owned position without pending unlock, fewer than 128 linked lots in total and no bound EXITING or EXITED validator. Insert sender's STAKED `out(0)`. Set eligibility of all unapplied excess to e+D. Existing voting weight is unaffected. |
| 7 | Owned position, unused valid key, `H("VALIDATOR",key)` equal to its target, no pending unlock, locked sum at least M. Insert that validator ID with sender, key, PENDING, activation e+D, exit and jail zero, the selected position and no rotation. |
| 8 | Sender owns ACTIVE or PENDING entry without a queued unlock. Set exit epoch e+D and cancel rotation. Mark ACTIVE as EXITING. For PENDING, cancel admission or re-entry, mark EXITED immediately and queue the entire locked sum for release at e+D. |
| 9 | Sender owns JAILED entry outside the current set. Require `t >= jailed_until`, no queued unlock and locked sum at least M. Set PENDING with activation e+D and clear jail deadline. No automatic re-entry. |
| 10 | Unused valid key. Sender owns ACTIVE entry with no queued key. Requested epoch at least e+D. Set pending key and rotation epoch. |
| 11 | Valid action, amount at least minimum deposit, valid window and free event slots below. Create DEPOSIT `out(0)` owned by sender, inaccessible to ordinary spends. Insert OPEN proposal keyed by x with exact action, deposit ID and epochs. Title hash contributes to x only. |
| 12 | Require OPEN and `open <= e < close`. The opening set must contain the named validator with sender as owner. Insert choice and its **opening** weight under `proposal_id || validator_id` only if absent. |
| 13 | Any fee payer may execute one non-TEXT APPROVED proposal for which `close + timelock <= e < expiry`. Validate and reserve the exact action, mark EXECUTED and enqueue it in transaction order. Neither action substitution nor second execution is possible. |

The registration key defines the **permanent** validator ID. To be unused,
a key must occur in no current or pending row, including exited rows, and
its registration ID must never have been registered. A rotation replaces
only the key, never the ID, owner, position, historical signer, priority
or voter. The old key loses authority at the first height of the activation
epoch. Verify old signatures against the set at their height. A canceled
reservation sets pending key to Z and rotation epoch to zero. A completed
unlock sets both queued fields to zero. No user operation except the
listed exit can cancel a rotation. There is no voluntary cancellation of a
stake release, exit, vote or refund.

Even a zero churn budget permits cancellation of a pending registration
because it removes no voting weight. Its release uses the ordinary maturity
prefix and BFT unbonding deadline. The registered ID remains occupied.
An active exit may still wait indefinitely if the churn allowance is zero
or removal would breach the four-member floor. No rounding exception is
permitted. Network parameters and liveness require separate review.

## Governance and scheduling

Set `open=e+1`, `close=e+3` exclusive, and require
`expiry > close + treasury_timelock_epochs`. Reserve one event at each of
close and expiry. At most 128 proposal events can name any epoch. Count
both fields of every stored proposal, including terminal proposals. Use
the historical kind 10 set authenticated by the boundary opening the epoch.
It fixes each voter ID, owner, weight and the denominator even after later
stake changes, rotation, exit, jail or restart. Only matched unique voters
are summed. A stored vote with an incorrect weight invalidates the state.

First height of close, **after** users, decide by ascending proposal ID.
For YES, NO and ABSTAIN sums Y, N and A, approve iff
`3*(Y+N+A)>2*opening_total` and `3*Y>2*(Y+N)` and `Y>0`.
Equality fails. On approval switch the deposit to AVAILABLE and credit its
original owner. On rejection mark the deposit BURNED and add it to burned.
TEXT can be approved but cannot execute. At the first height of expiry,
after users, change still APPROVED proposals to EXPIRED. Process decisions
and expiries in one ascending pass. EXECUTED and REJECTED are terminal.
There is no separate veto, emergency authority or off-chain override.

Check action validity both on creation and execution against the schedule
including earlier reservations in this block. Reservation is a private
preview. The EXECUTED flag is the only action-specific user write. Apply
the following effects in user execution order **after** decisions. A later
failure rolls back even the flag.

* Parameter change appends a complete kind 11 row, based on the last
  scheduled row, replacing exactly one allowed field in §3. Require a
  different value, activation at least e+2 and strictly later than every
  scheduled epoch. Recheck all joint limits of §1 and ADR 0009 against
  this replacement. Key is the activation epoch encoded as u64. For any
  epoch use the row with greatest key at or below that epoch. Selecting
  an already committed row creates no second record.
* Treasury spend requires a positive amount and non-treasury recipient.
  At execution require enough status 4 funds and the current epoch's
  tag 7 spend sum plus this block's reserved amounts within its cap.
  Consume the shortest ascending-ID prefix covering the amount. Mark
  inputs SPENT and create recipient AVAILABLE and optional treasury
  change TREASURY at `H("TREASURY-LOT",proposal_id || u32(i))`, respectively
  i=0 and i=1, origin proposal ID. Insert tag 7 once. Later treasury
  actions may consume this change. Issuance occurs later.
  At a completed height require a one-to-one correspondence between
  executed spending proposals and tag 7 rows, including the exact
  recipient, amount and a legal execution epoch.
* Upgrade and cancel obey [ADR 0010](adr-0010-protocol-upgrades.md). V1 can
  schedule only version 2 for an unused first height A of a future epoch,
  `A >= (e+5)*L+1`, with valid commitments and no pending entry. Insert the
  exact tag 11 PENDING row. Cancellation identifies the sole previously
  pending A and next-rule hash. Require `h < A-1` and change only its status
  to CANCELED. At most one upgrade or cancellation execution per block.
  No later proposal of either kind in that block. No height reuse. At A-1
  commit the uncanceled successor. At A only the successor's rules can run
  the activation receipt and migration. A V1-only executor fails closed.

## Evidence and epoch work

Apply evidence **before** decisions. Use unique ascending
`q=H("EVIDENCE",complete_kind_9)`. Reject a previously processed q.
Section 5 and ADR 0008 establish the historical signer and conflict.
Require `0 < offense_height < h` and checked age from the authenticated
offense parent's time in the inclusive window. For a double vote use
`double_vote_slash_bps`, for a double proposal `double_proposal_slash_bps`.
For each q in sequence compute

```text
target = (offense_set_weight * applicable_bps + 9999) div 10000
slash  = min(target, current_locked + current_unbonding)
```

Use the bound position of the permanent ID, including pending increases
and still unwithdrawn unbonding lots. Take the sorted union of both lists
once. Remove each consumed ID. Fully consumed lots become BURNED. For a
partial last lot mark the whole old lot SPENT and insert the positive
remainder at `H("SLASH",q || old_lot_id)` in the same list with the same
status and deadline. Increase only `slashed_burned` by slash. Record q,
height, offender and actual slash even if earlier proofs exhausted the
position. Cancel the pending unlock, exit and rotation. Set JAILED and
`jailed_until=max(old,t+jail_seconds)`. Later valid proofs use the remaining
collateral. Neither an old key nor an exit erases liability.

At each height count parent QC participation once by ADR 0013. Height 1
has no parent QC. A first height of a later epoch verifies but excludes the
old boundary QC. For a completed height j the window epoch is `j div L`
and observed count is `max(0,j mod L - 1)`. Increase only the exact listed
signers. At a boundary assess after counting, before resetting. Perform
these additional operations only when `h mod L == 0`.

1. Settle epoch e. If and only if its immutable inclusive range specifies
   a positive amount, add exactly that amount to minted and create a
   TREASURY lot with both ID and origin
   `H("ISSUANCE",genesis_hash || u64(e))`. No catch-up, fee distribution,
   staking reward, annualization or wall-time rounding is permitted.
2. Plan the next set and registry together. Start with old weights,
   `B=(old_total*max_epoch_churn_basis_points) div 10000`. Remove all
   evidence-jailed IDs outside B. Then consider the remaining IDs ascending.
   If `4*signed < 3*(L-1)`, at least four would remain and full weight
   fits B, deduct it, remove the identity, mark JAILED, cancel exit and
   rotation and use `max(old_deadline,t+86400)`. Inactivity never burns,
   cancels an ordinary queued unlock or creates evidence. Otherwise there
   is no suspension and eligibility will be assessed afresh.
3. Determine positions due by n, either an unlock with positive amount and
   epoch at most n or a still EXITING owner's selected position with exit
   epoch at most n. Defer any position with 256 linked lots until withdrawal
   frees capacity. Visit the remaining due positions in ascending
   (validator ID, position ID) order, stopping once 128 positive releases
   have been planned. Let K be locked total and w remaining voting weight
   for that position (zero if unbound or absent). For an exit due by n, cut
   w if w fits B and at least four validators would remain; otherwise cut
   `min(B,w-M)`, and release `K-w+cut`. For queued amount U, instead cut
   `min(B,max(0,w-M),max(0,U-(K-w)))`, release `min(U,K-w+cut)` and reduce U
   by that release. If the computed release is zero, leave the position
   pending without consuming a release slot, budget or weight, and continue
   scanning. Otherwise record the positive release, deduct each cut from B
   and w, remove zero-weight IDs (marking a full exit EXITED and preserving
   its exit epoch), and leave every unselected or incomplete request pending.
   A zero release makes no maturity record.
4. Commit actual releases in **position ID** order. From the ascending
   original locked IDs move whole lots to UNBONDING. Set each new deadline
   to `t+unbonding_seconds`. A partial last lot becomes SPENT. With
   `s=position_id || u64(h) || old_lot_id`, create the released part at
   `H("UNLOCK",s || u8(0))` and locked remainder at
   `H("UNLOCK",s || u8(1))`. Update both sorted lists. Deadlines start
   when weight actually leaves, never at the request. A newly released
   unit therefore remains locked beyond the entire evidence age of its
   last possible vote. All same-block evidence must resolve before any
   subsequent withdrawal is eligible.
5. Visit PENDING and ACTIVE entries by ascending validator ID. If both
   activation and position eligibility are at most n and no unlock remains,
   add `min(B,K-w)` using the remaining locked amount. A new member enters
   only if its resulting weight is at least M, otherwise consume nothing.
   Deduct the actual addition, set ACTIVE and leave the unused excess
   queued as the difference between locked and assigned weight. Apply
   every surviving ACTIVE rotation scheduled for n and clear its queue.
   Rotation alone costs zero churn. No changes reset the activation epoch.
   Commit the registry changes and set together, entries by ascending
   permanent ID. Reject an empty set. Never truncate to a top K. The
   genesis bound keeps every other set encodable.
6. Select parameter and next-rule commitments for h+1. Reset participation
   on the new set. On all heights write tag 13, then tag 12. Advance the
   old priority vector exactly once, debit only the old round-zero primary,
   carry and rebase on the next set and normalize **every height** by
   [ADR 0012](adr-0012-proposer-selection.md). Signed division truncates
   toward zero, with residual corrections in lowest-ID order. Match by
   permanent ID across key and stake changes. The successful round and
   signer are checked against the same ranking as the value's creator.
   Neither enters the priority update. Compute the record and receipt
   from the parent state on each candidate and persist the result only
   once on finalization, even after repeated failed rounds.

## Commitments and order

Use `key_bytes=domain:u8 || bytes(key)` and
`leaf=key_bytes || bytes(value)`. Sort by key_bytes. For each accepted
user transaction compare before and after values. For every inserted or
changed leaf, in this key order, emit exactly
`H("EFFECT",key_bytes)`. Include supply, sender, spent and newly created
lots, as applicable. No duplicates and no separate event for a write
restoring the same value. Use the actual output count and these IDs in
[ADR 0009](adr-0009-resource-fees.md). Emit one full kind 5 receipt per
user transaction with x, units, offered fee, these effects and the root
of the complete state immediately after that transaction.

Then emit one system record and one fee-zero receipt for every operation
in this table in the given sequence. There is no sorting by numeric tag.
All rows within a phase use their indicated order. No duplicate (tag,
affected ID) or no-op record is legal. For each row let v be the **primary**
value, without leaf framing. Store `H("STATE-VALUE",previous_v)` or Z
for insertion and `H("STATE-VALUE",new_v)` in the record's bytes field,
except tag 8 which stores new_v itself. Secondary effects are committed
by the receipt root and exact post-step state root. The record ID is
`H("RECORD",tag:u8 || affected_id || previous_value_hash || bytes(new_value))`.
Its receipt has that record ID, ADR 0009 units, fee zero and precisely one
effect ID, the affected ID. Use the updated root after **all** changes
of that step, including secondary effects. A planned change to a later
leaf takes effect only at its own step. In particular the two schedule
values retain the old height and set until their respective writes.

| Phase and tag | Affected ID | Primary value |
| --- | --- | --- |
| Evidence 1, by q | q | tag 10 entry |
| Decisions and expirations 4, by proposal ID | proposal ID | tag 5 proposal |
| Execution 5, 7 or 8, interleaved by type 13 order | proposal ID for spend, `H("PARAMETER-ID",u64(epoch))` for parameters, `H("UPGRADE-ID",u64(A))` for upgrades | tag 7, 9 or 11 respectively |
| Issuance 6 | issuance lot ID | tag 8 supply |
| Releases 2, by position ID | position ID | tag 3 position |
| Changed validator set 3, once if different | `H("VALIDATOR-SET",empty)` | complete kind 10 set, including prefix |
| Participation 10, always | `H("LIVENESS-WINDOW",empty)` | tag 13 window |
| Priority 9, always | `H("PROPOSER-SCHEDULE",empty)` | tag 12 schedule |

The receipt Merkle root uses the resulting sequence of complete kind 5
objects. The last receipt root field equals the block state root. Body
order is the user list, evidence list and record list with ADR 0008
framing. Evidence units are additional to slash record units. Reserve
mandatory phases before filling the candidate. The fixed limits on
scheduled decisions and maturities above do not depend on user traffic.
An epoch's first height and its boundary cannot coincide. At most 128
maturities, one issuance, one set change and the two schedule records
cost `20+132*105=13880` body bytes including framing in the absence of
optional data. [ADR 0009](adr-0009-resource-fees.md#joint-capacity-invariant)
also reserves 32 maximal proofs, their 32 slash records and a full user
transaction with its longest execution record. Each extra action consumes
its own record and receipt. Charge actual lengths and units incrementally.
Reject `SIZE` if the complete body and nested receipts exceed 2096313 bytes
or any other limit fails. Never omit a mandatory step to make a block fit.

## First failure

Use protocol §5 for envelope-level rejection. Structural limits that
protect allocation are checked as soon as their length or count is
available. Never iterate or allocate beyond a cap to find a later
diagnostic. The transition function receives decoded context before
processing the first transaction. A missing network binding, unsupported
activation or mismatched genesis is NETWORK. Impossible height or time
is HEIGHT. Inconsistent checkpoint balances, supply, pending references,
electorate weights or unbacked stake are SUPPLY. Unauthenticated QC
participants are AUTH. These are local execution diagnostics under the
corresponding block checks.

For each user transaction in body order use §4 in ascending code order,
with the following precise distinctions. Stop at the first failing
transaction. No later transaction or evidence error supersedes it.

* An oversized outer frame is SIZE. A truncated field or impossible
  declared length, descending input, bad outer prefix or trailing outer
  bytes is ENCODING. A framed count over 128 is SIZE. Check network before
  TYPE. Wrong payload shape, amount class, unknown action/parameter tag
  or vote enum is TYPE. Invalid sender binding or signature is AUTH.
  Equal input IDs and repeated transaction IDs are DUPLICATE. Check
  inclusive transaction expiry and representability of e+D before nonce.
* Compute the zero-output, zero-effect ADR 0009 cost first. Excess
  transaction units are SIZE. Debit overflow, unrepresentable minimum or
  fee below this floor is FEE. Then evaluate LOT (including a reserved or
  self transfer), BALANCE, and the applicable predicates in the user
  table. A missing or foreign position is STAKE_OWNER, inadmissible
  release, top-up, deposit or withdrawal is STAKE_STATE. Registration
  checks ownership before key binding. Key collisions, invalid consensus
  points and identity mismatch are VALIDATOR_KEY. Other registry ownership,
  lifecycle or rotation epoch errors are VALIDATOR_STATE.
* Proposal action constraints, deposit, horizon, slot or schedule failure
  at creation are PROPOSAL. Unknown, closed, duplicate or unauthorized
  votes are VOTE. Missing authenticated opening data fails closed.
  Execution status, timelock, expiry, kind or changed scheduling constraints
  are DECISION. Insufficient treasury or epoch capacity is TREASURY.
  Reject an output lot collision as LOT and position or proposal ID reuse
  as DUPLICATE. No identifier may overwrite a different object.
* When a dry run succeeds, compute actual E, O, exact receipt bytes and
  units. Check size and unit caps, then full minimum fee. No fictitious
  outputs or effects are assigned to a failed dry run. Check aggregate
  user and block budgets with each accepted prefix. Any unreconciled
  monetary invariant is SUPPLY. A missing rule halts with INTERNAL_UNDEFINED.
* Process evidence in ID order, rejecting descending order as ENCODING,
  replay as DUPLICATE, unknown tag as TYPE, oversize as SIZE, mismatched
  proof commitment as AUTH, stale, future or unanchored offense as HEIGHT,
  and invalid signed conflict as AUTH. For the remaining phases check in
  record order. Deadline overflow is HEIGHT, impossible membership is
  VALIDATOR_STATE, supply or issuance failure is SUPPLY and budget overflow
  is SIZE. A different supplied root, record, effect, unit or receipt
  invalidates the candidate under §5 even if its transactions succeeded.

The [execution vectors](vectors-v1.md#state-transition-vectors) supply the
input projection, pre-state leaves, accepted results and first rejections.
