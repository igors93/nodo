# Normative genesis and funding vectors

Use the [reference specification](genesis-funding.md) and
[100 fixed cases](genesis-funding-vectors.json). Run the independent
[standard-library checker](../../scripts/verify_genesis_funding_vectors.py)
from the repository root with Python 3.10 or newer.

```sh
python -B scripts/verify_genesis_funding_vectors.py -v
```

Each case isolates one decision. Numeric amounts are raw units unless
marked as subdivisions. Relative timestamps subtract the positive
genesis time. `null` as an expected result means rejection with no
published effects. Zero means a valid decision with nothing to credit.
The checker never regenerates expectations. It assumes verified
historical inputs and does not assert real-world operator independence,
generate signatures, execute a chain or authorize funds.

## Fixed inputs and outputs

| Group | Inputs | Expected |
| --- | --- | --- |
| `genesis` (5) | Operator count for an arithmetic split only | Protection, validator, creator, stake per operator, liquid per operator, treasury |
| `operators` (8) | One change to the approved 24-operator fixture | Whether eligibility still holds |
| `vesting` (23) | Parent progress `v`, authenticated delta `dt`, paid count, preceding and current frozen weights | Next progress, completed post-lock days, paid count, current credit |
| `bootstrap` (10) | Post-lock day, original lot, cumulative slashes and withdrawals, full hold flag | Further withdrawable amount assuming all other conditions met |
| `years` (12) | One-based funding year | Protection, validators, treasury ceilings |
| `windows` (13) | Year and half-open offsets within it | The same three interval ceilings |
| `duty` (6) | Parent height, parent time offset, delta to child | List of duty ceilings by year, credit for one included signer of 24 equal members, treasury increment usable in the closing year |
| `treasury` (8) | Eligible elapsed ceiling, issued and pending this year, balance, request | Both funding limits pass, with no older pending mint |
| `credits` (7) | Matching principal, mint room, unordered eligible whole payments | Ordered source breakdown or rejection of the attempted batch |
| `capacity` (8) | Live supply, two remaining reserves, two encumbrances, pending treasury, preserved legacy issuance and additions | Two potential mint amounts after additions, followed by the global capacity decision |

The operator fixture uses distinct public identities for each role,
each operator's own two lots and preverified credentials and control
review. `twenty-five` splits both rows exactly with the wrong count.
`related` substitutes creator control. `same-owner` and `same-lot`
alias the first two owners or their stake IDs. `unapproved` drops a
required review. `repinned-creator` supplies a different, correctly
signed key while the independent approval still pins the original.
`stake-to-liquid` moves one raw unit within the first operator's rows.
None is admissible.

Each credit input row gives `[ready_height, interval_start, authorization,
phase, beneficiary, raw_amount]`. ASCII identifiers stand for canonically
ordered byte strings with all other tie-breakers fixed. Output rows give
`[authorization, phase, beneficiary, reserve_debit, mint]`. The synthetic
`room` tests only issuance headroom. A shortfall invalidates the
attempted commitment before any existing payment is promised.

In capacity cases, pairs are protection then validators. `held` and
the first two entries of `add` are in **hundredths** of a raw unit.
The third addition is a whole treasury mint commitment. All other
numbers are whole raw units. The test isolates headroom from annual
authorization, service eligibility and migration approval.

## Worked decisions

### Lock and coverage

Twenty-four operators receive 49,900 NODO each in stake and 100 each
liquid. The initial stake is 1,197,600 NODO. The creator's first three
daily credits are 16,438,356,164, 16,438,356,164 and 16,438,356,165 raw
units. Taking a constant floor on every day would lose the remainders.
At the end of four years no installment is due. After the next 365
covered days the cumulative credit is 60,000 NODO.

At installment 1,821 the released total is 29,934,246,575,342 raw
units. The next total is 29,950,684,931,506. Both frozen weights must
reach **119,802,739,726,024**. One raw unit less in either snapshot
keeps the paid cursor at 1,821 and consumes the day. Restoring coverage
later that day earns zero. The next eligible day can release installment
1,822 alone. At installment 7,300 both snapshots need 4,800,000 NODO.

For a founding stake of 4,990,000,000,000 raw units the first day
permits up to 683,561,643. With that amount already withdrawn the
second permits 683,561,644. At day 7,299 after a slash of
2,000,000,000,000 and withdrawals of 2,900,000,000,000, only
90,000,000,000 remain. An evidence hold can still block them all.

### Time, approval and source order

The first 60 seconds of year one allow at most 68,493,150 raw units
for protection. The second minute adds 68,493,151, matching the
[protection fixtures](protection-vectors.md#policy-and-funding-transitions).
For a duty starting two seconds before year end, the validator ceilings
are 1,826,485 and 2,511,415. Divide each by 24 and floor separately.
One included equal-weight signer earns 76,103 + 104,642 = 180,745.
Only 627,853 of elapsed treasury allowance is in the new year.
If two years pass between a parent at second 10 and its child, the
original five-second duty remains payable. Zero seconds qualify for
treasury funding in the child's year.

The last five seconds of uninterrupted year one add 1,141,553 raw
units of treasury room. An already approved need may use that room at
the exact endpoint. A commitment accepted then is pending against
year one until the next height mints it. It still occupies the balance
cap in year two. A later spend cannot refill year one's allowance.

With 10 units of reserve and 5 of mint room, A is ready one height
earlier and consumes 3. C's base credits to e and i consume 1 and 4.
C's supplement to z uses the last 2 and mints 3. B mints 2. A batch
break after i leaves 2 of principal and 5 of room. Permuting the input
does not change any debit.

A protection carry of 99 subdivisions earned in year one followed by
one in year two produces one raw unit. Record both source contributions
and pay that unit once. With no reserve, one whole unit of headroom
already backs the carry before the second credit. The final mint
exchanges the encumbrance for live supply.

### Exhaustion and refusal

The following figures in NODO exercise a **full-ceiling accounting
bound** with no burns, all credits settled and enough treasury spending
to admit further funding. Actual service gaps, excluded QCs, rounding
and administrative approvals can all reduce the amounts. End-of-year
figures include later settlement of the year's accepted commitments.

| Year completed | Maximum cumulative supply under these assumptions | Service principal left |
| ---: | ---: | ---: |
| 1 | 24,072,000 | 20,952,000 |
| 10 | 24,450,000 | 17,550,000 |
| 172 | 26,394,000 | 54,000 |
| 173 | 26,460,000 | 0 |
| 754 | 96,180,000 | 0 |

Over the first ten years the ceilings total 4,500,000. Then the annual
service maximum is 108,000. The two reserves cover another 162.5 such
years. Beyond exhaustion the unconstrained envelope at the end of year
`y >= 173` is `5700000 + 120000*y`. Year 755 would reach 96,300,000.
The current membership bound allows at most **96,199,999.99999999**.
Apply the check to every commitment, regardless of the year.

At six raw units below that limit take service reserves of 7 and 1
against obligations of 9 and 2, with 2 pending treasury units. Potential
issuance is `2+1+2=5`. One more validator unit fits exactly. The next
treasury unit fails. A fully covered service payment can still proceed.
A legacy schedule with 37 raw units remaining independently consumes
37 units of room. The checker pins the historical V1 issuance record
and post-state for `issuance_unlock_and_rotation` in the
[V1 transition vectors](v1-transition-vectors.json).
