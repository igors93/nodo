# Proof of Protection

Nodo plans to pay people for verifiable work that keeps its own blockchain
available, consistent and recoverable. A participant can start with zero
NODO, choose how much of a device to use and contribute for as many complete
hours as they wish. Everyone with eligible work shares a limited budget.

**This is a design for a successor protocol.** The development client
has validator reward records and an archival prototype. It cannot start
a protection session or pay these rewards. The fixed-function
[V1 profile](../spec/protocol-v1.md) remains unchanged.
[ADR 0018](../spec/adr-0018-cooperative-protection.md) records the decisions,
the proposed accounting and the open verification requirements.

## Starting a session

The planned client lets a user create or select a payout address, choose
resource limits and start protection. The basic path requires no purchase,
stake, deposit, prepaid fee, large disk allocation or always-on server.
A household computer can contribute using its CPU alone. Mobile devices,
GPUs, FPGAs, ASICs and professional installations may accept the same
assignments when they can run the relevant tasks and meet their deadlines.

- Limit CPU and GPU use independently. Set memory, disk, upload and
  download ceilings. Disable any optional resource.
- Choose a schedule, a low-impact gaming profile or an idle profile.
  Automatic changes stay inside the user's limits. Show unsupported
  controls before starting a task.
- Show the confirmed start, progress toward the next full hour, accepted
  and rejected work, provisional estimates, credits and redistributions.
  Before stopping, show how much of the current hour would be lost.

A 10% CPU setting limits local use. The protocol measures accepted output.
If the same computer delivers ten times as much eligible work at 100%,
it earns ten times the weight. The payout also depends on demand, other
contributors and the budget. A faster device can deliver more at 10%
than another device at 100%. There is no payment for reported utilization,
elapsed process time, idle capacity or repeated copies of the same result.

## How a protection hour works

Each session has its own clock based on finalized network time. A cycle
starts at the confirmed start and repeats every **3,600 seconds of
verified coverage**. A session starting at 10:20 completes its first hour
at 11:20. Changing resource limits preserves progress while coverage
continues. Every hour has to qualify separately.

| Verified session length before stopping | Complete hours | Treatment of the remainder |
| --- | ---: | --- |
| 15 minutes | 0 | All provisional work loses eligibility. |
| 59 minutes 59 seconds | 0 | No time carries into another session. |
| 1 hour | 1 | The first hour qualifies. |
| 1 hour 15 minutes | 1 | Only the final 15 minutes are forfeited. |
| 8 hours 59 minutes | 8 | The first eight hours remain earned. The ninth hour pays this participant zero. |

The unfinished share goes to other participants **in proportion to their
eligible work during the same short intervals**. A later arrival cannot
collect it. If nobody else qualifies for an interval, its allocation stays
unissued. A lone contributor who stops after 59 minutes earns zero.

The proposed payment schedule credits the basic share for each completed
hour once its evidence is final. A second credit settles any redistribution
when the overlapping participants' cycles have closed. A user can leave
after a completed hour and receive both credits offline. This keeps
payments independent of validator epochs and avoids reversing a credit
when another participant leaves early.

## A shared budget

The protocol authorizes a maximum amount for each short interval. Valid
work releases that budget in proportion to a published target, up to the
cap. A sole qualifying contributor who meets the target receives the full
amount. Below the target the unused portion stays unissued. Above the
target contributors share the same capped amount.

Suppose a group meets the target for an interval with a budget of 100 NODO.
These amounts illustrate the rule and set no network rate.

| Participant | Verified work | Provisional share | Cycle outcome | Final credit |
| --- | ---: | ---: | --- | ---: |
| A | 40 | 40 | Complete | 50 |
| B | 25 | 25 | Complete | 31.25 |
| C | 15 | 15 | Complete | 18.75 |
| D | 10 | 10 | Incomplete | 0 |
| E | 10 | 10 | Incomplete | 0 |
| **Total** | **100** | **100** | | **100** |

A, B and C supplied 80 eligible units. A receives half of the 20 forfeited
units of currency, B receives 6.25 and C receives 3.75. Nobody pays back
coins. The estimates for D and E never entered their spendable balances.

## What the network needs

The first priority is useful work for Nodo itself. Proposed tasks include
checking assigned history or snapshot data, verifying integrity, responding
to availability and retrieval challenges, and reconstructing missing data.
Each task needs a reviewed proof of the specific service before it can earn
credit. A signed statement that a machine checked a block cannot establish
that the work took place. The CPU-only path is a release requirement.

[Archival custody](../spec/adr-0014-bounded-storage-and-proof-of-archival.md)
can require a separate bond and long-term commitments. An hourly credit
never proves independent replicas or authorizes deletion. Validators still
need [backed stake](../economics/staking-rewards-and-penalties.md) to vote.
Protection work grants no consensus weight. A validator can participate
under the same terms as anyone else using distinct assignments.

Selling spare capacity to other networks is a possible future project.
The internal service must work without external customers, token price
inputs or commercial demand. See [the roadmap](../roadmap.md) for the
implementation, incentive review and release gates.
