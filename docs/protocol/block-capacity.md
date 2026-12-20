# Deterministic block capacity

Capacity is a consensus rule. A producer can select fewer users, but its
local mempool settings cannot change which proposals a validator accepts.
A certificate attests to a vote. It cannot make an oversized block valid.

NODO has two distinct representations. The development network uses BLS
and the existing development ledger. The [V1 verifier](v1-verification.md)
uses the Ed25519 wire format and the parameter schedule of the authenticated
parent. There is no format fallback or fee migration in this change.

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
