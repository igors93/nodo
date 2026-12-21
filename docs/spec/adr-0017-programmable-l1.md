# ADR 0017 — Programmable Layer 1 and commercial launch

**Status.** Accepted architecture and release policy. The V2 execution
profile, parameters and consensus specification are pending Phase 9A.
This decision authorizes no deployment, network profile or protocol bytes.

## Decision

Nodo will launch commercially as a programmable Layer 1. Native BFT
finalizes one chain, including contract execution. [Proof of Protection](adr-0018-cooperative-protection.md)
will reward verified work in complete individual hours under native rules.
Proof of Archival
will protect the history needed to verify that work and rebuild state.
Validators, governance, treasury and monetary policy remain native.
Contracts cannot set their own rules for any of these functions.

1. Complete the entire [roadmap](../roadmap.md) through Phase 9 first.
   Qualify the fixed-function [V1](protocol-v1.md) on noncommercial networks
   with test assets. Retain every implementation, independent review,
   scalability and public test requirement. [ADR 0011](adr-0011-fixed-function-v1.md)
   closes V1 to executable extensions. No VM dependency, dormant interpreter,
   reserved transaction, contract storage or activation switch belongs in V1.
2. After V1 qualification, specify, build, integrate and qualify programmable
   V2 in Phases 9A–9D. Prefer an embedded EVM execution profile for its
   existing contract tooling, published semantics and independent test
   suites. Select it only if it meets the [evaluation criteria](../architecture/programmable-l1.md#execution-profile-selection).
   A different engine needs a reviewed superseding decision and equivalent
   evidence. A failed evaluation delays launch. No compatibility claim
   follows from choosing an instruction set.
3. Rehearse the governed V1 to V2 transition with real clients and test
   assets under [ADR 0010](adr-0010-protocol-upgrades.md). Separately,
   rehearse a fresh V2 genesis with the candidate commercial rules. Require
   both paths to pass before Phase 10. Enable deployment and calls at the
   first user height of the commercial network. A deferred switch, private
   contract allowlist or separate execution network cannot satisfy this gate.

## Why separate the two networks

A V1 commercial launch would expose funds before execution, accounting and
migration have been tested together. Starting with a VM today would expand
the review surface while the underlying finality, storage and economics
gates are open. Noncommercial V1 lets independent operators qualify the
foundation and exercise a real upgrade without making their test balances,
voting power or keys production assets.

An upgrade preserves chain identity, history and liabilities. Commercial
genesis instead needs an independently approved V2 genesis specification,
unique chain and signing identities and an audited allocation. Under
[ADR 0020](adr-0020-genesis-and-monetary-policy.md), one author assembles
genesis from independently supplied public records without a joint ceremony.
Independent operators verify the result before activation. Test data
directories, keys, balances, contracts, governance decisions and
checkpoints cannot be promoted or imported.
Genesis must bind the same qualified execution rules and limits. A material
change requires renewed qualification. Keep `mainnet` blocked until the
[Phase 10](../roadmap.md#phase-10--commercial-mainnet-readiness) decision.

## Consequences

Preserve a single deterministic state transition, authenticated history,
bounded storage and atomic publication across both generations. Select
history by network, finalized height, version and rule hash. Keep executable
content outside native authority. Define VM gas, isolation, new roots,
token semantics, the full burn of charged fees, archival obligations and migration in
a separately versioned specification. The [architecture review](../architecture/programmable-l1.md)
records design constraints, open choices and required evidence. It changes
neither V1 validity nor the [development runtime](adr-0016-runtime-binary-profile.md).

The second qualification cycle costs time, operators and audit effort.
A pass for V1 cannot substitute for independent V2 review. A missed safety,
resource, supply, availability or recovery target keeps the commercial
network closed.
