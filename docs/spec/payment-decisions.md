# Payment decision cases

Use the [checkout rules](everyday-payments.md) and
[privacy policy](payment-privacy.md) with the [104 fixed cases](payment-decisions.json).
From the repository root run the [independent checker](../../scripts/verify_payment_decisions.py)
with Python 3.10 or newer.

```sh
python -B scripts/verify_payment_decisions.py -v
```

These are decisions over **synthetic facts**. Each row changes only
the named inputs of a valid fixture. Empty overrides in this file
mean the complete positive fixture. Never interpret omitted evidence
in a real submission that way. The checker has no node, signing,
network, storage or merchant dependencies. It tests classifications
and state transitions. Real byte interoperability, proof verification,
concurrency, crash recovery and device trials remain in [the roadmap](../roadmap.md).

## Reading the cases

| Group | Count | Base facts and expected result |
| --- | ---: | --- |
| `cases` | 62 | The merchant knows one open order, a synchronized private record and a fresh native destination. A direct credit has been verified by replay at height 105, observed at 110. Each expected pair gives the candidate decision and number of **new instructions**, never a count of deliveries. |
| `signing` | 8 | Verified tip 105, expiry 110, reliable clock, no lag, ordinary available input of 250,010,000 raw units and fee 10,000. `CONFIRM` permits presenting the exact debit for consent. `DEFER` requires fresh evidence, `EXPIRED` ends approval and `REFUSE` prevents signing with those terms. |
| `delivery` | 10 | Each sequence starts after one committed match with one ready instruction. The expected actions are in event order. Restart restores the durable state. |
| `refunds` | 8 | One authenticated order and verified refund destination. The original credit is 250,000,000 raw units. Paid, pending and other receipts start at zero. `RESERVE` permits one durable reservation before spending approval. `repeat` denotes an identical previously authorized request. |
| `queries` | 8 | A finite read grant covers the chosen authenticated endpoint, selected network, pinned genesis, balance lookup on one account, and exactly account and anchor fields. It is valid for elapsed seconds `[0,600)` in this example. True permits this query only. |
| `retention` | 8 | An authorized, reconciled reader with verified elapsed time and an active purpose. True permits local access. `source_remaining` counts seconds left at the instant of copying. No case applies optional expiration to mandatory evidence. |

In `cases` the request opens at 100, ends at 110 inclusive and asks for
250,000,000 raw units. `included` is the claimed inclusion height,
`observed` the verified tip and `credited` the proven amount when
evidence exists. `source` distinguishes full replay and verified light
proofs from provisional observations. `invalid` lists independently
refuted predicates. `missing` lists unavailable prerequisites.
`conflict` requires independent verification of two incompatible final
histories. An allegation supplies neither a certificate nor a veto.

`order` records the private merchant decision, including competing
bindings, a replaced request or an earlier match. `matched` preserves a
prior exact binding across a later key revocation. An unavailable order
store prevents automatic action even when a public credit is proven.
No case authorizes disclosing an order to a third party.

## Worked outcomes

**Height and fee.** A signed request for 2.50 NODO and a 0.0001 NODO
fee needs exactly 250,010,000 raw units. The recipient receives
250,000,000 and 10,000 burn. With 250,009,999 available the signer
refuses. At tip 109 one height remains. At tip 110 do not sign again.
A valid credit included at 110 and proven at 135 still matches. A
transfer at 111 remains a real movement requiring review. Missing
height 107 from a search through 135 prevents closing the order unpaid.

**Proof and match.** A receipt with a correct transaction ID but a
different block or intermediate state root fails the match. If the
effect witness is unavailable, show unresolved until it is recovered
or verified execution establishes the output. If two tills observe
the same verified transfer, one commits the match and instruction.
The other returns the recorded outcome after synchronizing. A distinct
transfer to that address goes to review. Neither case issues a second
instruction.

**Delivery and refund.** In a delivery trace, `claim` is an authenticated
collection attempt. `offline` and `unauthenticated` defer or deny it.
Persist dispatch intent before contacting the delivery system.
`confirmed` and `absent` require verified reconciliation of that same
instruction. A restart does not license another dispatch. `reserve`
holds an undelivered instruction. `full` retires it, `partial` requires
review and `release` is a separate authenticated decision to resume.
A claim with uncertain delivery blocks both a blind retry and a refund.

After 50,000,000 refunded and 100,000,000 still pending against the
original credit, at most 100,000,000 may be newly reserved. One unit
more fails. Another receipt on the same order cannot enlarge this
credit's refund allowance. Repeating an already authorized refund ID
cannot mint, sign or reserve anything again.

**Retention and access.** A cached request is available under the
till's assigned scope at second 899 and expires at 900. A backup made
with 40 seconds remaining expires after 40 seconds even though its
own lifetime is longer. An older backup cannot reinstate a deleted
label, a revoked provider grant or a spent address. Accounting and
signing evidence retain their original rules.

The checker also reads the reference tables, tests all eight optional
store deadlines on both sides and at equality, alters payment, receipt
and effect bindings, checks exact decimal boundaries and removes each
eligible height from the absence decision. The [end-to-end trials](../development/testing-strategy.md#payment-and-privacy-trials)
must repeat these checks with actual clients and signed evidence.
