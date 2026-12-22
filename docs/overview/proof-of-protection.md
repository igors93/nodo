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
the accounting and the open verification requirements. The
[reference specification](../spec/cooperative-protection.md) fixes the
test limits. [Worked cases](../spec/protection-vectors.md) show the results
for incomplete hours, overlapping sessions and changes of rules.

## What would my computer calculate?

Imagine a new node needs to recover a year of history. First it needs
the original data. Then it needs to verify how that history produced
the balances it sees today. A protector can help with a small part of
either job. The following services are listed in development priority
order. [ADR 0019](../spec/adr-0019-protection-work.md) specifies the
evidence required for each.

| Service | What the computer does | Main resources |
| --- | --- | --- |
| Preserve and retrieve history | Answer challenges for assigned pieces and serve data for independent recovery tests. | Disk and network, with a separate custody agreement |
| Repair redundancy | Generate requested recovery fragments or reconstruct missing bytes. Check the result against the original segment. | CPU, memory and network |
| Audit finalized history | Replay an assigned range, checking signatures, finality, transfers, supply, rewards and state commitments. | CPU and bounded working memory |
| Prove execution | Produce a verifiable proof for a batch or combine proofs for adjacent batches. | CPU or accelerator, subject to benchmarks |
| Sample availability | Request small, randomly selected parts of newly published data and check their inclusion proofs. | Network and modest memory |

For example, a worker could start from the authenticated state at
height 100,000 and execute blocks 100,001 through 101,000. It checks
that every debit, credit, burn and new coin has a valid origin and
that each block reproduces the recorded state. A smaller machine could
take a shorter range. Returning the known final hash earns nothing.
The network needs independent evidence of the specific work assigned.

The plan keeps a recurring schedule of audits and recovery tests.
New blocks add data to check. Older segments can become overdue for
review or lose a replica. Even without new transactions, a computer
could help restore a missing fragment or verify an aging checkpoint.
The network requests additional copies only when they serve a defined
purpose. Repeating a finished task does not earn another payment.

## Can I help preserve history part time?

Yes, under the [hybrid archival design](../spec/adr-0023-hybrid-archival.md).
Proof of Archival supplies evidence about the storage and recovery of
history. Proof of Protection uses that evidence to credit eligible work
under the same hourly rules and budget as the other services. There is
no separate archival payout.

| What you can offer | What you can do | What you commit to |
| --- | --- | --- |
| A few hours on a home computer | Take assigned work to cache and relay data, reconstruct a missing piece or verify a recovery independently. | Respect each assignment's deadlines. Temporary assistance requires no custody bond. Temporary copies never count toward the required long-term replicas. |
| Continuous storage and retrieval | Accept custody of assigned segments, checkpoints or historical protocol files. Supply data for challenges and independent recovery tests. | Post a bond and maintain availability beyond any paid hour. Arrange a verified handover before leaving custody. |

For example, a household computer could help rebuild a missing segment
and send it to a new custodian. An independent participant must be able
to retrieve and verify it from that custodian. A successful spot check
of a few pieces alone cannot establish that the full segment is recoverable.
Keep the remaining copies safe until the recovery requirements are met.

**Who earns a share?** A helper can earn work units for a distinct
assignment with funding reserved in advance and an independently
verified result. A validator checking a proof as part of consensus or
a custodian serving data already owed under its agreement receives no
extra units for that duty. A second confirmation, ordinary download or
unused disk space earns nothing by itself. Each participant still needs
to qualify for a complete hour.

The archive also preserves the [historical protocol files](../spec/protocol-archive.md)
needed to interpret old blocks. An independent operator should be able
to recover the rules, formats, specifications, verifiers and test cases
for an old version and reproduce its results offline, even if the original
repository and developers are unavailable.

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
- Show when the client is waiting for work, the confirmed start,
  progress toward the next full hour, accepted and rejected work,
  provisional estimates, credits and redistributions. Before stopping,
  show how much of the current hour would be lost and which custody
  duties would continue.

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

In the test profile, the network reserves useful work for all 60 minutes
before admitting an hour. Each minute needs its own timely evidence.
The final answer may arrive up to 60 seconds after the minute ends if
the worker committed it in time. Challenges close 120 seconds after
that minute ends. The client shows coverage, eligibility and payment
separately. A completed hour can still be awaiting proof verification.

| Verified session length before stopping | Complete hours | Treatment of the remainder |
| --- | ---: | --- |
| 15 minutes | 0 | All provisional work loses eligibility. |
| 59 minutes 59 seconds | 0 | No time carries into another session. |
| 1 hour | 1 | The first hour qualifies. |
| 1 hour 15 minutes | 1 | Only the final 15 minutes are forfeited. |
| 8 hours 59 minutes | 8 | The first eight hours remain earned. The ninth hour pays this participant zero. |

The unfinished share goes to other participants **in proportion to their
eligible work during the same short intervals**. A later arrival cannot
collect it. If nobody else qualifies for an interval, its allocation expires
unpaid. A lone contributor who stops after 59 minutes earns zero.

The proposed payment schedule credits the basic share for each completed
hour once its evidence is final. A second credit settles any redistribution
when the overlapping participants' cycles have closed. A user can leave
after a completed hour and receive both credits offline. This keeps
payments independent of validator epochs and avoids reversing a credit
when another participant leaves early.

## Using a credit

Only finalized, spendable lots can fund an [everyday payment](everyday-payments.md).
The wallet separates these lots from provisional amounts, earned fractions
and supplements awaiting settlement. It shows the fee and any extra steps
needed to spend many small lots. Receiving a verified protection credit
requires no purchase or paid claim. Spending it follows ordinary fee rules.

The [privacy requirements](../spec/adr-0022-privacy.md) keep resource
settings and device activity local. The public work record still binds
accepted tasks, sessions, beneficiaries and credits. Changing a receiving
account cannot erase obligations or qualify the same work twice.

## A shared budget

[ADR 0020](../spec/adr-0020-genesis-and-monetary-policy.md#annual-authorization)
assigns half the annual budget to all five protection services together.
The first-year maximum is 360,000 NODO. Verified payments draw first from
the 12,000,000 NODO protection reserve. The creator and the treasury
cannot withdraw from it. An unused allowance expires without moving
principal or creating money.

The protocol authorizes a maximum amount for each short interval. Valid
work releases that budget in proportion to a published target, up to the
cap. A sole qualifying contributor who meets the target receives the full
amount. Below the target the unused portion expires. Above the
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

The client selects compatible assignments within the user's limits.
The network checks for enough useful work and verification capacity
before each new hour. If more machines volunteer than needed, waiting
machines can save power. Waiting earns no credit and starts no clock.
The CPU-only path remains a release requirement.

If a reserved task disappears, the scheduler tries a compatible
replacement until that minute opens. A genuine gap ends eligibility for
the affected hour. The client distinguishes a network shortfall from
a voluntary stop. Neither creates debt. Earlier completed hours stay
earned. Testing must measure how often involuntary gaps occur.

If a repair expires or runs out of attempts, the network keeps track
of the missing replica. A new round requires a fresh check against finalized
evidence that the original need persists. The same repair can earn
credit only once, even if another worker takes over. If a replica is
restored and later lost again, the new loss needs its own evidence.

If a fault is confined to one service's proof verifier, the network
can suspend that version while transfers, consensus and unrelated work
continue. New assignments using the affected verifier stop. Try to
replace unopened jobs. Once a minute opens, a pending result needs an
equivalent verifier approved in advance for that assignment. Otherwise
it earns zero. If no other assigned job covers that minute, the client
shows a network shortfall. [Suspension](../spec/adr-0023-hybrid-archival.md#pause-one-faulty-verifier)
preserves closed results, prior credits and custody obligations.

An hourly credit never proves independent replicas or authorizes
[deletion of history](../spec/adr-0014-bounded-storage-and-proof-of-archival.md#physical-retention).
Validators still need [backed stake](../economics/staking-rewards-and-penalties.md) to vote.
Protection work grants no consensus weight. A validator can participate
under the same terms as anyone else using distinct assignments.

Selling spare capacity to other networks is a possible future project.
The internal service must work without external customers, token price
inputs or commercial demand. The signed records of each stage already
have [test-only formats and checks](../spec/protection-evidence.md), with
payments disabled. See [the roadmap](../roadmap.md) for the
implementation, incentive review and release gates.
