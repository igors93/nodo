# Funding persistence fixture

Use the [persistence rules](funding-persistence.md). The
[fixture](funding-persistence-vectors.json) holds the synthetic 2.15
genesis, its pins and two height-ordered fixtures. Each step gives the
carrying height, the record and its decision, stated by hand. The
[writer](../../scripts/generate_funding_persistence_vectors.py) builds the
records with the 2.15 encoders and replays both fixtures through the
[independent 2.15 checker](../../scripts/verify_funding_evidence_vectors.py).
For this replay it extends the checker only with height binding, the rule
schedule and supply totals, and it refuses to write if any decision or
total differs. The [C++ store tests](../../tests/funding/FundingStoreTests.cpp)
decide the same inputs with the node's books.

```sh
python scripts/generate_funding_persistence_vectors.py --check
```

The keys, chains and amounts are public test material. No record creates
a genesis, a spendable lot or a payment.

## Fixtures

| Fixture | Heights | Funding steps | Start |
| --- | --- | ---: | --- |
| `from-genesis` | 1–1,700 | 22 | The verified genesis. Heights 1–1,700 of the [3.21 fixture](protection-persistence-vectors.md) share the store, 1,525 protection records with credits at 816 and 1,536 |
| `lock-end` | 25,228,201–25,263,363 | 40 | An authenticated 2.15 checkpoint at 25,228,200: 5,000 and 3,000 raw units left in the service reserves, 7,000,000 issued and one founding lot slashed by 2,000,000,000 |

With five-second heights from the genesis time, height 25,228,800 starts
year 5 and ends the four-year lock. Height 25,246,080 is the first day
boundary and 25,263,360 the second. Epochs 1459 and 1460 have the full
founding weight. Epoch 1461 is one raw unit short of covering the second
installment.

### from-genesis

A clock, reservations of the first two hours of protection minutes, of the
duty of height 3 and of its treasury room. A slash during the lock and
its replay, a withdrawal on day zero and a rebuilt genesis. Three
protection debits beside the protection credits at height 816, then a
validator debit and a treasury mint. A clock and a clock carried at the
wrong height. Three more protection debits at the credit height 1,536,
and at 1,537 a replayed credit, a stale reserve and a valid debit.

Codes: 16 ACCEPTED, 2 REPLAYED, 2 INCONSISTENT, 1 PREMATURE and 1
CONFLICT.

### lock-end

| Height | Records |
| --- | --- |
| 25,228,201 | A clock, the last ten minutes of year 4 and an advance booking of the first ten minutes of year 5, then an overlapping booking |
| 25,228,202–3 | A withdrawal before the lock ends, a later clock carried early, a second slash of the checkpointed lot and a slash of the grant |
| 25,228,210–11 | Protection debits of 3,000 and 4,000 raw units: the second depletes the reserve and mints 2,000, then a stale reserve, a fully minted debit and a replayed credit |
| 25,228,799–25,228,802 | The last duty and treasury room of year 4 and the first of year 5, and a validator debit that depletes its reserve at the year boundary. Then a duty of epoch 1460, a year 5 debit one raw unit too large and the exact one, and a treasury mint charging both source years |
| 25,228,920 | The rule upgrade: a clock under the old rules, one under the new rules, a new booking overlapping old minutes, a disjoint one and a debit consuming both the old and the new authorization |
| 25,228,921 | A rebuilt genesis after the upgrade |
| 25,246,080–82 | The first coverage test, the first creator installment of 16,438,356,164 raw units and its clock, two bootstrap withdrawals at the day-one limit, a slash beyond the remainder, a slash and its replay |
| 25,263,360–61 | A test failed by the short epoch, its premature installment, the clock that consumes the day and a day-two withdrawal |

Codes: 27 ACCEPTED, 4 INCONSISTENT, 3 CONFLICT, 2 PREMATURE, 2 REPLAYED,
1 UNKNOWN_REFERENCE and 1 WRONG_NETWORK.

## Final books

| Fixture | Paid | Reserves | Supply | Restricted | Liquid | Minted | Burned |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `from-genesis` | 0 | 1,199,999,999,993,980 and 959,999,995,433,790 | 2,399,999,001,141,553 | 2,399,758,995,427,770 | 240,005,713,783 | 1,141,553 | 1,000,000,000 |
| `lock-end` | 1 | 0 and 0 | 2,399,996,515,086,008 | 239,738,010,958,906 | 2,160,258,504,127,102 | 15,086,008 | 3,500,000,000 |

Each fixture also lists the transcript, the clock, the founding lot
states and the numbers of consumed IDs, receipts and lots. The tests
compare them all.

## Targets

The tests restart, checkpoint and interrupt at the listed targets. For
from-genesis these are the credit height 1,536 and height 1,537. For
lock-end they are the protection depletion 25,228,211, the year boundary
25,228,800, the upgrade 25,228,920, the first installment 25,246,080 and
the failed test 25,263,360.
