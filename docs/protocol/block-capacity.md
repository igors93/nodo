# Deterministic block capacity

Capacity is a consensus rule. A producer can select fewer users, but its
local mempool settings cannot change which proposals a validator accepts.
A certificate attests to a vote. It cannot make an oversized block valid.

NODO has two distinct representations. The development network uses BLS
and the existing development ledger. The [V1 verifier](v1-verification.md)
uses the Ed25519 wire format and the parameter schedule of the authenticated
parent. Both use [ADR 0009](../spec/adr-0009-resource-fees.md). They have
distinct encodings and genesis identities. See the
[development wire boundary](../spec/adr-0016-runtime-binary-profile.md#metered-blocks-and-receipts)
before opening a data directory.

## Limits

| Dimension | Development network | V1 verifier |
| --- | --- | --- |
| User transactions | Smaller of the genesis network limit and 4,096 | 4,096 |
| Bytes per transaction | 262,144 | Scheduled X, at most 262,144 |
| Block bytes | 1,048,576 including header, both roots and all framed records | Scheduled B, at most 1,048,576 for the canonical body |
| Input lots, created lots, effects per transaction | 128, 2, 256 | 128, 2, 256 |
| Proofs, bytes per proof | 32, 1,459 | 32, 1,459 |
| System records including implicit work | 4,096 | 4,096 |
| Work per transaction | 306,268 | Scheduled U |
| Work per block | 5,000,000 | Scheduled M |
| User work | At most 3,750,000 | At most floor(3M/4) |
| Body and nested receipt budget | 2,096,313 bytes | 2,096,313 bytes |

All limits are inclusive. The user ceiling leaves a quarter of the work
budget for system operations. Mandatory work may use more. The combined
charge must always fit M. The [resource schedule](../spec/adr-0009-resource-fees.md)
also reserves room for at least one maximum transaction alongside worst-case
mandatory work. A producer cannot trade the mandatory suffix for extra users.

## Development network

[BlockCapacity](../../src/core/BlockCapacity.cpp) uses the largest supported
transaction and body sizes and the minimum block work budget in the
[resource meter](../../include/economics/V1ResourceFee.hpp). These are fixed
protocol values. The network transaction count still applies, including
500 on testnet-candidate. Local limits can further reduce selection.

At height one the unit price is 1. The fixed component starts at 0 on
localnet and 1,000 on testnet-candidate. Later blocks use the parent's
price and measured work with a target of 2,500,000 and floor of 1. The
last governance decision on `MINIMUM_FEE_RAW` effective for the incoming
height supplies the fixed component. A decision made while executing
that block can first affect its child. Replay uses the parent state even if
the caller supplies a different operator minimum. An authenticated snapshot
retains the signed parent header and the governance state. Cached recovery
checks the previous price inputs and looks up the fixed component at the
executed height before accepting the tip.

Since `nodo/0.15`, each non-genesis block commits three unsigned 64-bit
fields in order, the price, total units and fixed component. Each transaction
receipt commits an additional 64-bit unit count. Changing any field
changes the signed commitments. The [fee policy](../economics/monetary-policy.md#fees)
burns the complete offer. The [current genesis profile](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
requires a new directory even if the old profile already metered blocks.

1. Build the sorted evidence and the canonical settlement for the height.
   Reserve their exact encoded lengths and the final header before selecting
   a nonce-ordered prefix. Execute the complete candidate. If capacity binds,
   shorten the user prefix and keep the mandatory work intact.
2. The [protocol transition](../../src/core/StateTransitionPreview.cpp) checks
   counts and bytes before execution. It derives user work from each applied
   receipt, the executed input and output lots, the effect count, signature
   and type costs. The account executor creates no coin lots. The coin-lot
   executor counts the outputs of its validated transfer plan.
3. Charge schedule and liveness work, the larger current or projected
   validator set at a boundary, each proof and slash step, each governance
   execution and every encoded epoch record. Budget a system receipt for
   implicit effects. The block stores the receipt root. Peers derive receipts
   locally and the authenticated account cache reconstructs their lengths.
4. Measure again with both roots. The [signing check](../../src/node/consensus/BlockSigningValidation.cpp)
   verifies the current parent, execution and expected epoch records before
   a local proposal or block vote. Finalization, replay, sync and import
   enforce the same protocol transition.
5. [Transport checks](../../src/node/BlockTransportCapacity.cpp) reserve a
   full signer bitmap and timestamp vector for the proposal justification
   and final certificate before voting. At finalization, measure the actual
   encoded record too. The finality record must fit 1 MiB, a one-block sync
   response must fit 2 MiB, and the encrypted message and routed TCP frame
   must fit their respective [wire limits](../../include/core/ProtocolLimits.hpp).

A development epoch can emit two work records, a score and a reward for
each validator plus one epoch summary. The joint reservation includes
these records, 32 maximum proofs and slash steps, both scheduled steps,
the longest governance action and a full user transaction. With the
development encoding and 5,000,000 units, **795 participants** fit and
796 exceed the budget. The genesis, registration, schedule and checkpoint
checks protect this bound. Exited entries remain available for historical
accounting. Earlier development histories that exceed the new rules will
fail validation. Check existing data before upgrading a development network.

### Protection capacity in the proposed successor

The validator bound above covers the development profile. The
[cooperative service](../spec/adr-0018-cooperative-protection.md) will
require its own proof, storage and settlement limits. Size batches against
the full transport envelope, reserve progress for system work and preserve
user capacity. Do not serialize the entire protector population at an
hour or epoch boundary. Roadmap 6.11.7 requires worst-case measurements.

### Local admission and selection

[Admission](../../src/node/TransactionAdmissionPolicy.cpp) simulates the
sender's nonce prefix on disposable accounts and protocol domains. The
meter checks the estimate against the execution result. The default sender
limits are 256 transactions and 4,000,000 units. Selection compares fees
per unit by exact cross multiplication. Replacement must raise both fee
and rate. At capacity only a removable tail can be evicted, preserving
nonce order. Finalization and reload reprice the remaining queues. Local
limits cannot veto an otherwise valid block from a peer. See the
[RPC interface](../development/json-rpc-public-api.md) for estimates.

## V1 verifier

The [codec](../../src/serialization/V1CanonicalCodec.cpp) checks input
capacity before execution. [Execution](../../src/consensus/V1Execution.cpp)
derives system records, receipts, new lots and historical membership, then
checks the complete body, receipt bindings and total work. The declared
header values must match. The singleton range reservation includes the
header, two full 1 MiB certificates and framing within 4 MiB. V1 uses a
bounded epoch settlement and retains its **9,619 validator** ceiling.

[Reproduction instructions](../getting-started/testing.md#block-capacity-checks)
cover the boundaries and signed validation paths. The maximum V1 settlement
fixture includes 32 maximum proofs and a 128-input transaction. The
reference result is 68,407 body bytes, 166 receipts and 1,613,615 units.

At each height the node reads the parent's historical maximum for the
congestion adjustment and applies the child's floor and fixed component.
The [pending queue](v1-verification.md#authenticated-peer-traffic) and
signed proposals use that same calculation. Execution reserves both
schedule records, one slash per proof and the exact regular or extended
record for each action. It charges the larger validator set and includes
all epoch effects in the final check. A received body must match the
locally derived records byte for byte.

[Execution indexes](../../src/consensus/V1ExecutionIndex.cpp) share
unchanged branches across previews. Restore reconstructs them from the
authenticated tables. They track live treasury lots, balances, stake
backing, due requests, validator keys, votes and events. Maturity lookup
skips entire branches whose earliest epoch is still in the future and
visits a bounded prefix in consensus order. Treasury selection starts
at the smallest live ID and stops as soon as the spend is covered.
The cost depends on the number of consumed live lots, independently of
spent tombstones. V1 requires each consumed lot to change status. It
does not impose a new cap on treasury fragmentation. The normative V1 reference still binds ordered leaf positions. Its
insertion cost can depend on the shifted suffix. The development profile
uses [keyed commitments](../architecture/incremental-state-commitment.md).
