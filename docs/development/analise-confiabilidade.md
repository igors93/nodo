# Nodo reliability review

**December 19, 2026 · Revision `a7eaeb6` · Software `0.1.3` · Development network `nodo/0.14` · Schema 5**

**R01** has the greatest immediate impact. When initializing a copy of an installation with a missing manifest, Nodo rewrote the metadata and passed a chain audit at height zero. The finalized block file was still on disk. In this scenario, a successful audit describes the newly initialized chain and omits its previous history.

The review identified **16 issues**, [four of high severity](#high-severity), [eight of medium severity](#medium-severity) and [four of low severity](#low-severity). Fifteen were reproduced locally, including through simulations and isolated component tests. R12 was identified by inspecting the POSIX code. The original findings are preserved below; each resolved item records its fix and verification evidence under **Resolution**.

## Scope and interpretation

The review covers the 45 items marked `[x]` in the [roadmap](../roadmap.md), including cases where the phase table and the header indicate different stages. Each specification item was assessed against the written decision and its tests. Phase approval also depends on meeting the exit criteria.

| Items | Areas reviewed | Findings |
| --- | --- | --- |
| 0.1–0.5 | License, executable documentation, tracked files, versions, dependencies and data directory compatibility | R01, R05, R07–R09 |
| 0.6–0.11 | Logging, utilities, module boundaries, comments, parameters and arithmetic | R05, R16 |
| 0.12–0.14 | Test selection and results, local network processes and shutdown | R11, R12 |
| 1.1–1.5 | State transitions, voting weights, quorum, validator set changes, exits and accountability after key rotation | R02–R04, R10 |
| 1.6–1.10 | Headers, BFT time, epochs, admission diagnostics and work limits | R02, R03, R15 |
| 1.11–1.17 | Activation, permitted operations, proposers, participation, modeling, block identity and format capacity | No additional defect isolated within this scope |
| 2.1–2.5 | V1 verification, history, typed hashes, error propagation and Merkle trees | R02, R13 |
| 2.6–2.10 | Signed formats, proof of possession, aggregate certificates, memory and key file handling | R14 |
| 2.11–2.13 | Decoder corpus, state profiles, historical reads, proposals and compact evidence | R01, R04, R14 |
| 4.7 | Proposer selection during round changes, finalization, import and reload | R06 |

High severity indicates a risk of obscuring history, producing unrecoverable state or halting progress under the conditions identified. Medium severity covers operational failures and checks that can incorrectly report success. Low severity indicates a localized inconsistency with limited impact on the workflows tested.

The [V1 verifier](../protocol/v1-verification.md) and the [development daemon](../spec/adr-0016-runtime-binary-profile.md) use distinct profiles. The review excludes pending features such as general storage migration, production V1 consensus, fast sync and V2 deployment. Line numbers refer to the files after the comment review. Function names identify the relevant locations if line numbers change.

## High severity

### R01 · A missing manifest allows reinitialization of an installation with existing history

**0.2, 0.4, 2.12 · Reproduced in the development CLI**

In [NodeDataDirectory.cpp](../../src/node/NodeDataDirectory.cpp#L788), `initialize` loads the manifest and validates the existing schema only when `manifest.nodo` is present. If the file is missing, lines 812–880 write the current schema and genesis data. `isInitialized` also depends on `loadManifest`, so [automatic startup](../../src/node/NodeOrchestrator.cpp#L972) takes the same branch when the manifest is missing.

- **Reproduction.** Copy [schema-4](../../tests/fixtures/storage/schema-4/) to a temporary directory, omitting only `manifest.nodo`. Run `init`, `status`, `node reload` and `chain audit` on that copy. All four commands returned exit code 0. The schema changed from 4 to 5. Nodo rewrote `genesis.nodo`, `peers/local_peer.nodo`, `runtime/consensus_round.nodo` and `runtime/runtime_snapshot.nodo`. The new manifest reports height 0.
- **Observed impact.** `blocks/block_1.nodo` remained byte-for-byte identical. Reload and audit both reported zero blocks loaded. The test showed no physical deletion of the block. The commands no longer reflect the history already on disk.
- **Regression criterion.** Initialization must fail before the first write if a directory contains history or an older schema and lacks a manifest. All files must remain intact. Initialization must still work in a new directory and in one containing only the keys from the genesis ceremony.
- **Resolution (fixed).** [NodeDataDirectory.cpp](../../src/node/NodeDataDirectory.cpp) now inspects existing roots before any write when `manifest.nodo` is absent (`detectExistingInstallationWithoutManifest`), rejecting any directory that contains `storage_schema.nodo`, `genesis.nodo`, `blocks/`, `peers/`, `mempool/`, `runtime/` or `history/` while still permitting empty directories and pre-genesis `keys/` directories. Both `loadManifest` (returning `INVALID_MANIFEST` instead of `NOT_INITIALIZED`) and `initialize` enforce this guard, and [NodeOrchestrator::initOrLoad](../../src/node/NodeOrchestrator.cpp) and [CommandLineInterface::executeNodeRun](../../src/app/CommandLineInterface.cpp) now branch on `NodeDataDirectoryReadStatus::NOT_INITIALIZED` rather than `!isInitialized()`. Verified with new regression tests in [NodeDataDirectoryTests.cpp](../../tests/node/NodeDataDirectoryTests.cpp) (schema-4 copy without manifest, blocks-only directory without manifest, and pre-genesis keys-only ceremony) and CLI end-to-end checks (`init`, `status`, `node run`, `node reload`, `chain audit`) in [check_documented_commands.py](../../scripts/check_documented_commands.py).

### R02 · V1 genesis accepts a duration that prevents epoch completion

**1.1, 1.7, 1.8, 2.1 · Genesis verified in the CLI and consecutive transitions reproduced in both Python reference implementations**

The [genesis limits](../spec/protocol-v1.md#1-network-identity-activation-and-limits) and [V1CanonicalCodec.cpp](../../src/serialization/V1CanonicalCodec.cpp#L1135) allow `unbondingSeconds` and `jailSeconds` to equal `2^63 − 1`. The absolute deadline is a signed 64-bit integer. In [V1Execution.cpp](../../src/consensus/V1Execution.cpp#L46), `deadline` rejects the sum of that duration and any positive BFT time. The [mandatory release](../../src/consensus/V1ExecutionSettlement.cpp#L121) depends on that sum.

- **Reproduction.** In the `unlock_unregistered_position` scenario in [v1_transition_cases.py](../../scripts/v1_transition_cases.py), set `PARAMS[14]` and `PARAMS[20]` to `2^63 − 1`, recalculate `PARAM_BYTES` and rebuild genesis. The `verify-v1 … reload` command accepted both that value and 2,419,200 seconds and rejected 2,419,199. Keep the deposit and the request to release 1,500 units at height 1. Advance without further transactions, with all signers participating, 1,440-block epochs and 60-second intervals.
- **Observed impact.** The [`v1_transition`](../../scripts/v1_transition.py) and [`v1_replay`](../../scripts/v1_replay/) reference implementations agreed through height 2,879. Both returned `HEIGHT` at height 2,880, at timestamp 1,700,172,800 and again 60 seconds later. Waiting longer cannot make the sum representable. This case requires a nondefault configuration. The sequence ran without generating consensus certificates for each height.
- **Regression criterion.** The network definition must reject durations that already make a valid deadline impossible at genesis. Preserve the valid 28-day case, rejection of values below the minimum and overflow handling during execution.
- **Resolution (fixed).** Updated [protocol-v1.md](../spec/protocol-v1.md#1-network-identity-activation-and-limits), [V1CanonicalCodec.cpp](../../src/serialization/V1CanonicalCodec.cpp), [v1_transition.py](../../scripts/v1_transition.py), [v1_replay/state.py](../../scripts/v1_replay/state.py) and [v1_replay/ledger.py](../../scripts/v1_replay/ledger.py) so standalone parameter sets enforce `1 + activation_delay_epochs * L * T + jail_seconds <= 2^63 - 1` and genesis enforces `genesis_time + activation_delay_epochs * L * T + jail_seconds <= 2^63 - 1` (with `jail_seconds >= unbonding_seconds >= 28 days`). Runtime `deadline()` overflow handling (`HEIGHT`) is preserved unchanged. Verified with new regression tests in [V1CanonicalCodecTests.cpp](../../tests/serialization/V1CanonicalCodecTests.cpp), [test_v1_transition_invariants.py](../../scripts/test_v1_transition_invariants.py) (both Python engines, including exact boundary and runtime `HEIGHT` overflow), and native CLI `verify-v1 ... reload` checks in [test_v1_node.py](../../scripts/test_v1_node.py).
- **Follow-up verification.** The independent [vector decoder](../../scripts/verify_v1_vectors.py) also checks both bounds. It accepts the last representable second and rejects the next second for standalone parameters and a concrete genesis.

### R03 · Stalled exits occupy the entire V1 release queue

**1.1, 1.4, 1.10 · Specification rule reproduced in both reference implementations using synthetic checkpoints**

The [settlement rule](../spec/state-transitions-v1.md#evidence-and-epoch-work) and [V1ExecutionSettlement.cpp](../../src/consensus/V1ExecutionSettlement.cpp#L186) select up to 128 positions in ID order before determining how much each can release. A position that releases zero remains pending and takes the same slot again. This also affects later positions that require no reduction in voting weight.

- **Reproduction.** Use 128 validators with 1,000 units each, all at the minimum, position IDs 1 through 128 and a churn limit of 1 basis point. The integer budget is `floor(128,000 / 10,000) = 12`. Request all 128 exits. In a later position with no voting weight, deposit 1,500 units and request their release. Maintain full participation and unchanged weights.
- **Observed impact.** A full exit requires 1,000 units of budget, and the permitted partial reduction is zero. The later position remained pending at every epoch boundary tested through height 5,760. With 127 exit requests, the same release occurred at height 2,880. As long as these conditions persist, the same positions remain at the front of the queue. The delay for the exits themselves is already documented. The additional finding is the effect on the unrelated position.
- **Evidence limit.** The local verifier accepted genesis. Height 1 and epoch boundaries 1,440, 2,880, 4,320 and 5,760 were evaluated with [v1_transition.py](../../scripts/v1_transition.py#L1266) and [v1_replay/settlement.py](../../scripts/v1_replay/settlement.py#L169). Intermediate heights were not replayed.
- **Regression criterion.** Compare 127 and 128 stalled requests. An independent eligible position must make progress within a defined bound while preserving deterministic execution and the maximum work budget. The specification and both engines must agree on the rule.
- **Resolution (fixed).** Updated [state-transitions-v1.md](../spec/state-transitions-v1.md#evidence-and-epoch-work), [V1ExecutionSettlement.cpp](../../src/consensus/V1ExecutionSettlement.cpp), [v1_transition.py](../../scripts/v1_transition.py) and [v1_replay/settlement.py](../../scripts/v1_replay/settlement.py) to scan due non-saturated positions in ascending `(validator ID, position ID)` order and count only positive releases toward the 128-release epoch cap, skipping zero-release stalled requests without consuming a slot or churn budget, then committing the planned positive releases in ascending position ID order. Verified with matching 127- vs 128-stalled-exit and 130-eligible-release-cap regression tests across both Python engines ([test_v1_transition_invariants.py](../../scripts/test_v1_transition_invariants.py)), the native C++ execution engine ([V1ExecutionTransitionTests.cpp](../../tests/consensus/V1ExecutionTransitionTests.cpp)), and [test_v1_maximum_settlement.py](../../scripts/test_v1_maximum_settlement.py).
- **Follow-up verification.** The native and Python regression tests put the largest position ID first in the validator ordering. They verify that selection includes that position in the 128 releases and emits its receipt last.

### R04 · A deposit to the previous address after key rotation creates a registry that cannot be reloaded

**1.5, 2.12 · Reproduced directly in the development C++ library**

[StakingRegistry::rotateValidatorAddress](../../src/node/StakingRegistry.cpp#L792) moves the account from A to B and retains the link between them for historical accountability. [deposit](../../src/node/StakingRegistry.cpp#L347) finds a default account at A and allows it to be recreated. This violates the [registry invariant](../../src/node/StakingRegistry.cpp#L934). Both [admission](../../src/node/TransactionAdmissionPolicy.cpp#L99) and the [executor](../../src/node/ProtocolTransactionDomainExecutor.cpp#L482) check whether the account is tombstoned but do not distinguish a superseded address.

- **Reproduction.** Start with `testStakingRegistryRotatesValidatorAddress` in [ValidatorKeyRotationTests.cpp](../../tests/node/ValidatorKeyRotationTests.cpp#L111). Deposit 2,000,000 units at A at height 10, activate the position, rotate to B and make another ordinary deposit at A at the next height. Using a copy of the state immediately after rotation, repeat the deposit at B.
- **Observed impact.** After rotation and after the deposit at B, `isValid()` remained true and the registry survived an encode/decode round trip unchanged. At A, `deposit` completed without error, `isValid()` became false and `decode(encode())` failed with `Restored StakingRegistry failed structural validation.` [Weight reconciliation](../../src/node/ValidatorStakeWeightUpdater.cpp#L48) also rejects this state. The test isolated the staking component. It did not establish that a block containing this registry could reach finality.
- **Regression criterion.** A deposit to the superseded address must be rejected without changing state. Cover A → B → C, deposits to the current successor and resolution of historical liabilities after reload.
- **Resolution (fixed).** Added `StakingRegistry::isSupersededAddress` in [StakingRegistry.hpp](../../include/node/StakingRegistry.hpp) and [StakingRegistry.cpp](../../src/node/StakingRegistry.cpp), and enforced rejection of superseded rotated addresses in `StakingRegistry::deposit`, `StakingRegistry::setAccount`, [TransactionAdmissionPolicy::validateDomain](../../src/node/TransactionAdmissionPolicy.cpp) (`STAKE_DEPOSIT` and `STAKE_TOP_UP`) and [ProtocolTransactionDomainExecutor::stakeDeposit](../../src/node/ProtocolTransactionDomainExecutor.cpp). Verified with regression tests in [ValidatorKeyRotationTests.cpp](../../tests/node/ValidatorKeyRotationTests.cpp) covering A → B and A → B → C rotations, state-preserving rejection of deposits to superseded addresses, valid deposits to current successors, canonical `decode(encode())` reload, historical slashing resolution after reload, and admission/executor rejection.
- **Follow-up verification.** [Transaction admission](../../src/node/TransactionAdmissionPolicy.cpp) also rejects registration and rotation to a superseded address. The [rotation tests](../../tests/node/ValidatorKeyRotationTests.cpp) reload the staking registry and check that a fresh address still works for both operations.

## Medium severity

### R05 · The first testnet-candidate startup fails after creating the data directory

**0.2, 0.10 · Reproduced in the CLI**

[NetworkParameters::testnetCandidate](../../src/config/NetworkParameters.cpp#L334) allows 64 peers. [Initialization](../../src/node/NodeDataDirectory.cpp#L819) respects that limit and publishes the manifest. [NodeOrchestrator::initOrLoad](../../src/node/NodeOrchestrator.cpp#L988) then creates another configuration with a limit of 128. [NodeRuntimeConfig::isValid](../../src/node/NodeRuntime.cpp#L275) rejects it. [Reload](../../src/node/RuntimeStateLoader.cpp#L295) uses the network limit.

- **Reproduction.** Generate the genesis document for four operators as shown in the [verified commands](../getting-started/verified-commands.md). Start `node run` on `testnet-candidate` with that document as `--genesis-file`, loopback ports and an observer directory containing only the `local-user` key. Skip the initial `init` command.
- **Result.** The process exited with code 1 and `Node runtime config is invalid.` The manifest had been created, and `node reload` on the same directory returned 0. The operator receives a failure after the installation has already changed.
- **Regression criterion.** Initial startup and restart must use the limit of 64, retain the same genesis and work with or without an explicit `init`.
- **Resolution (fixed).** Updated [NodeOrchestrator::initOrLoad](../../src/node/NodeOrchestrator.cpp) to build `NodeRuntimeConfig` with `m_config.genesisConfig().networkParameters().maxPeerCount()` instead of hardcoded `128`, and to validate `runtimeConfig.isValid()` before calling `NodeDataDirectory::initialize`. Verified with a live `testnet-candidate` observer startup and restart test (without prior `init`, confirming `networkName == "testnet-candidate"` and matching `genesisConfigId` over live RPC, plus `node reload`) in [check_documented_commands.py](../../scripts/check_documented_commands.py).
- **Follow-up verification.** The [CLI walkthrough](../../scripts/check_documented_commands.py) now starts and restarts both an explicitly initialized candidate observer and one initialized automatically. Live RPC checks confirm the genesis ID and finalized height in all four sessions.

### R06 · Reload accepts a proposer that differs from the one selected by the frozen validator set

**4.7 · Reproduced in the C++ library and CLI**

[RuntimeStateLoader.cpp](../../src/node/RuntimeStateLoader.cpp#L470) calculates the proposer for the next height, but lines 492–500 apply the stored address whenever the height matches. [ConsensusRecoveryStore](../../src/consensus/ConsensusRecoveryStore.cpp#L115) checks the record structure. The comparison with the proposer calculated for the height and round takes place later, in [NodeOrchestrator::startConsensus](../../src/node/NodeOrchestrator.cpp#L1175).

- **Reproduction.** On a freshly initialized localnet, keep the height, round and timestamp unchanged and write a different `proposerAddress` to `runtime/consensus_round.nodo`. Reload and compare the resulting state with `ProposerSchedule::selectProposer` using `validatorSetHistory().setAt(height)`.
- **Result.** Before the change, reload succeeded and the proposer matched. After the change, reload still succeeded with a different address. Both `node reload` and `chain audit` returned 0. A later check during consensus startup can prevent the node from starting. The test did not demonstrate an improper vote.
- **Regression criterion.** Reload must detect the conflict before presenting the state as valid. Cover the first height of an epoch with a validator set change and preserve legitimate recovery of later rounds.
- **Resolution (fixed).** Added `RuntimeStateLoader::validateRecoveredRoundProposer` in [RuntimeStateLoader.hpp](../../include/node/RuntimeStateLoader.hpp) and [RuntimeStateLoader.cpp](../../src/node/RuntimeStateLoader.cpp), and called it inside `RuntimeStateLoader::replay` before applying `recoveredRound`, rejecting mismatched proposers with `MANIFEST_MISMATCH` before reporting a valid state. Verified with regression tests in [RuntimeStateLoaderTests.cpp](../../tests/node/RuntimeStateLoaderTests.cpp) (legitimate round-3 recovery, rejection of a tampered proposer, and validation across an epoch boundary with a validator set change) and CLI `node reload` / `chain audit` checks in [check_documented_commands.py](../../scripts/check_documented_commands.py).

### R07 · Repeating init reports success for an incompatible network

**0.2, 0.4 · Reproduced in the CLI**

When a readable manifest exists, [NodeDataDirectory::initialize](../../src/node/NodeDataDirectory.cpp#L788) checks the genesis ID without verifying that the other network identifiers agree before returning `alreadyInitialized`.

- **Reproduction.** In copies of a schema 5 localnet, keep `genesisConfigId` unchanged and modify one manifest field at a time. Test `protocolVersion=nodo/0.13`, `chainId=nodo-localnet-2` and `networkName=localnet-soak`.
- **Result.** In all three cases, `init` reported `already initialized` and returned 0. The `status`, `node reload` and `chain audit` commands returned 1. A script that repeats `init` to confirm compatibility receives a false positive.
- **Regression criterion.** Include `init` in the incompatibility cases in [check_documented_commands.py](../../scripts/check_documented_commands.py#L295). Repeated initialization must remain idempotent for the intact copy, and mismatched copies must fail without any writes.
- **Resolution (fixed).** Updated [NodeDataDirectory::initialize](../../src/node/NodeDataDirectory.cpp) to verify `chainId`, `networkName` and `protocolVersion` alongside `genesisConfigId` before returning `ALREADY_INITIALIZED`, rejecting any mismatch with `EXISTS_WITH_DIFFERENT_GENESIS` without writing. Verified with unit tests in [NodeDataDirectoryTests.cpp](../../tests/node/NodeDataDirectoryTests.cpp) and CLI incompatibility checks (including `init` for `protocolVersion`, `chainId` and `networkName` mismatches plus idempotent intact repeat `init`) in [check_documented_commands.py](../../scripts/check_documented_commands.py).

### R08 · Key creation mistakes a manifest read error for the pre-genesis stage

**0.2, 0.4 · Reproduced in the CLI**

[executeKeysCreate](../../src/app/CommandLineInterface.cpp#L1130) allows keys to be created in advance for networks that require an operator-supplied genesis document. The condition uses `!manifest.loaded()`. An invalid manifest or an [incompatible schema](../../src/node/NodeDataDirectory.cpp#L917) also produces this result.

- **Reproduction.** Use a temporary password and run `keys create --network testnet-candidate --type user --key-id peer` in three disposable directories. An intact schema 5 localnet rejected the command. A schema 5 copy with an unreadable manifest and an intact schema 4 copy accepted it.
- **Impact.** The latter two directories received `keys/key_peer.nodo` and `keys/index.nodo` from the other network. An operator can mix key material from different networks in an installation with existing history.
- **Regression criterion.** Preserve the pre-genesis ceremony in a new directory or one containing only compatible keys. A failure to read an existing installation must prevent all writes.
- **Resolution (fixed).** Updated [CommandLineInterface::executeKeysCreate](../../src/app/CommandLineInterface.cpp) so pre-genesis key creation is allowed only when `NodeDataDirectory::loadManifest` returns `NodeDataDirectoryReadStatus::NOT_INITIALIZED` (never on `INVALID_MANIFEST`, `INVALID_CONFIG`, or `IO_ERROR`, including unreadable manifests, schema-4 directories, and missing-manifest installations with existing history), and also verifies that any existing pre-genesis keys belong to the same network profile before writing. Verified with regression tests in [CommandLineGenesisCeremonyTests.cpp](../../tests/app/CommandLineGenesisCeremonyTests.cpp) covering fresh pre-genesis ceremony, intact localnet, unreadable manifest, schema-4 copy, missing-manifest installation, and cross-network keys-only directory.
- **Follow-up verification.** The CLI walkthrough also compares every file before and after rejection on a damaged current installation and on copies of the finalized schema 4 fixture with and without its manifest.

### R09 · Readiness checks report an initialized chain without a readable manifest

**0.2 · Reproduced in the CLI**

[CommandLineInterface.cpp](../../src/app/CommandLineInterface.cpp#L860) substitutes zero for an unavailable height. Lines 910–927 mark checks that never ran as passed. [TestnetReadinessChecker.cpp](../../src/node/TestnetReadinessChecker.cpp#L178) unconditionally sets `chain_initialized` to true.

- **Reproduction.** On localnet, run `init`, `keys create --type both` and `testnet readiness`. In a copy, replace the manifest with the single line `incomplete`. Run `testnet readiness` again and check `status`.
- **Result.** The `status` command rejected the manifest. The readiness report was byte-for-byte identical to the report for the intact installation, including `[PASS] chain_initialized` at height 0. Both installations remained `NOT_READY` because they had no peers. The individual check incorrectly passed and the report omitted the cause.
- **Regression criterion.** Distinguish a confirmed height of zero from an unavailable height. The report must explicitly indicate when audit evidence is missing.
- **Resolution (fixed).** Changed `finalizedHeight` to `std::optional<std::uint64_t>` across [ReadinessContext.hpp](../../include/node/ReadinessContext.hpp), [ReadinessContext.cpp](../../src/node/ReadinessContext.cpp), [TestnetReadinessChecker.hpp](../../include/node/TestnetReadinessChecker.hpp), [TestnetReadinessChecker.cpp](../../src/node/TestnetReadinessChecker.cpp) and [CommandLineInterface.cpp](../../src/app/CommandLineInterface.cpp). When no readable manifest is present, `finalizedHeight` is `std::nullopt` (`Finalized height: unavailable`), `chain_initialized`, `chain_audit_completed` and `treasury_report_consistent` fail explicitly, skipped audits are no longer marked as passed, and the manifest read failure is recorded in the readiness warnings. Verified with regression tests in [TestnetReadinessCheckerTests.cpp](../../tests/node/TestnetReadinessCheckerTests.cpp) and [CommandLineLocalFlowTests.cpp](../../tests/app/CommandLineLocalFlowTests.cpp).
- **Resolution (fixed).** [Readiness](../../src/node/TestnetReadinessChecker.cpp) carries an optional finalized height from the manifest. An absent or invalid manifest produces `NOT_READY`, an unavailable height, the read error and failed checks for initialization, chain audit and treasury consistency. The [CLI tests](../../tests/app/CommandLineInterfaceTests.cpp) cover confirmed height zero and missing evidence with and without a validator key.

### R10 · Transition verifiers accept an incorrect vote weight when the opening electorate is missing

**1.1 · Reproduced in both Python reference implementations**

The [input rule](../spec/state-transitions-v1.md#inputs-and-atomicity) requires historical data, and the [governance rule](../spec/state-transitions-v1.md#governance-and-scheduling) requires the weight at the start of voting. [v1_transition.py](../../scripts/v1_transition.py#L736) and [v1_replay/ledger.py](../../scripts/v1_replay/ledger.py#L240) check the weight only if they find that electorate. The [C++ settlement logic](../../src/consensus/V1ExecutionGovernance.cpp#L173) requires the set when deciding an open proposal.

- **Reproduction.** Obtain `proposal_expiry` from `v1_transition_cases.governance()`. In `state.votes`, add 1 to the weight field of the entry with the smallest key. Run `generate_v1_transition_vectors.execute` to recalculate the input leaves and root. Then remove only `history["1"]` and repeat.
- **Result.** Both engines accepted the original control, rejected the altered weight with `SUPPLY` and accepted the same incorrect weight after the history entry was removed. Agreement between the two engines can mask an inconsistent checkpoint. The test did not establish whether native synchronization from genesis would accept it.
- **Regression criterion.** Test a valid vote, a mismatched weight, a missing electorate and both defects together as separate cases. Include cases after voting has closed.
- **Resolution (fixed).** [Native execution](../../src/consensus/V1ExecutionGovernance.cpp) and both Python implementations now require the opening electorate and matching weight for each stored vote. The [native](../../tests/consensus/V1ExecutionTransitionTests.cpp) and [Python](../../scripts/test_v1_transition_invariants.py) tests check the valid case, each defect separately and both defects together at voting close and after settlement.

### R11 · The four-validator devnet script can succeed without running any tests

**0.12, 0.14 · Reproduced using the script's CTest arguments**

[devnet_real_four_node.sh](../../scripts/devnet_real_four_node.sh#L7) requires `CTestTestfile.cmake` to exist and passes through the result of filtering CTest by name. The presence of the file does not guarantee that the test ran.

- **Reproduction.** In temporary directories, use an empty test inventory first, then an inventory containing only a disabled `node_FourValidatorDevnetTests`. Run the `ctest` command from lines 14–15 in each directory.
- **Result.** CTest 4.4.3 exited with code 0 in both cases without running the scenario. The local script can report success without evidence of finalization. Native CI checks results separately.
- **Regression criterion.** The script must require exactly one successful test execution. Cover all three inventories with the test enabled, absent and disabled.
- **Resolution (fixed).** [The wrapper](../../scripts/devnet_real_four_node.sh) requires a single passing execution in CTest's JUnit report. [Regression tests](../../scripts/test_ci_native.py) verify that only the passing inventory succeeds. Missing, disabled, skipped, failed and duplicate cases all fail.

### R12 · The four-validator test can overlook shutdown failures

**0.12, 0.14 · Static inspection of the POSIX path**

[FourValidatorDevnetTests.cpp](../../tests/node/FourValidatorDevnetTests.cpp#L48) calls `stopAll()` before auditing the directories. In [RealTcpNodeTestSupport.hpp](../../tests/common/RealTcpNodeTestSupport.hpp#L421), cleanup discards the exit status from `waitpid`. After 40 waits of 50 ms each, it can terminate the child with `SIGKILL` without reporting a failure. The individual `stop(index)` method at line 392 checks the exit status.

- **Potential effect.** A child that has already written the block can exit with an error or hang during shutdown. The subsequent audit can approve the files and conceal the process failure. The POSIX scenario was not run on this machine.
- **Regression criterion.** On POSIX, verify that a child exiting with code 2 and a child that fails to shut down each cause the test to fail. Exception cleanup must still reap all child processes.
- **Resolution (fixed).** [The devnet test](../../tests/node/FourValidatorDevnetTests.cpp) checks each exit before auditing. The [process helper](../../tests/common/RealTcpNodeTestSupport.hpp) reports nonzero exits, signals and forced shutdowns and continues cleanup during exception handling. An isolated MSYS2 POSIX test used real child processes with a stand-in daemon and configuration. Three runs confirmed exit code 2 and timeout detection, cleanup of remaining children and normal shutdown. The full four-daemon scenario remains unverified on this Windows host.

## Low severity

### R13 · The Merkle proof API accepts a leaf count that the format cannot represent

**2.4 · Reproduced in the 64-bit C++ library**

[MerkleProof::isValid](../../src/core/MerkleTree.cpp#L211) validates the path using `size_t`. [countedRoot](../../src/core/MerkleTree.cpp#L103) converts the total to `uint32_t` without checking the upper bound. The `hashLeaf` method already restricts the index to the representable range.

- **Reproduction and effect.** Construct synthetic ordered proofs for index 0 with nonzero right siblings and a depth appropriate for each tree size. Both `isValid()` and `reconstructRoot()` accepted 4,294,967,295, 4,294,967,296 and 4,294,967,297 leaves. The last two counts are serialized as 0 and 1. The test exercised the generic API. Actual block limits are lower, and the test did not demonstrate acceptance against a block root.
- **Regression criterion.** Reject sizes above `UINT32_MAX` before calculation while preserving support for the exact upper bound and valid test vectors.
- **Resolution (fixed).** [Ordered Merkle trees](../../src/core/MerkleTree.cpp) now bound the leaf count before building a tree, accepting a proof or writing a 32-bit count. [Shape tests](../../tests/core/MerkleTreeShapeTests.cpp) reconstruct the maximum supported size and reject both larger examples.

### R14 · The migration command accepts partially numeric timestamps in key files

**2.10, 2.11 · Reproduced in the CLI with a temporary key**

[KeyStore::decodeKeyFile](../../src/crypto/KeyStore.cpp#L1182) uses `std::stoll` without checking whether it consumed every character. The full file is compared with its canonical form only for plaintext keys, at line 1201.

- **Reproduction and effect.** Create a password-protected test key using the current envelope format. In copies, change only `createdAt`. The `keys migrate` command reported `ALREADY_UP_TO_DATE` for both the original file and `1900000000oops`. It rejected an entirely nonnumeric value. The command accepts corrupted metadata. No change to the secret was observed.
- **Regression criterion.** Require canonical decimal representation and full consumption of the field during both reading and migration. Verify that rejected input leaves the file byte-for-byte unchanged.
- **Resolution (fixed).** [The key reader](../../src/crypto/KeyStore.cpp) checks the entire positive decimal timestamp before loading key material. [Tests](../../tests/crypto/KeyEncryptionServiceTests.cpp) exercise loading and migration with suffixes, leading zeros, signs, whitespace, zero, empty input and overflow. Each rejected file remains byte-for-byte unchanged.

### R15 · The same vote predating the block receives two different diagnostics

**1.7, 1.9 · Reproduced in C++ with a published test vector**

The `parent_vote_before_block` vector in [v1-proposal-vectors.json](../spec/v1-proposal-vectors.json#L431) contains an authenticated vote that predates the parent block's timestamp. The [V1 rejection order](../spec/protocol-v1.md#admission-before-prevote) classifies this case as `B_TIME`.

- **Reproduction and effect.** With the context and certificate from this vector, [candidate](../../src/consensus/V1ProposalAdmission.cpp#L192) threw `B_QC`. [admit](../../src/consensus/V1ProposalAdmission.cpp#L291) returned `B_TIME`. Both paths rejected the proposal. The discrepancy makes it harder to distinguish a timing error from a certificate failure.
- **Regression criterion.** Check both paths with the same vector. An early vote must produce `B_TIME`, and an unauthenticated certificate must continue to produce `B_QC`.
- **Resolution (fixed).** [Candidate construction](../../src/consensus/V1ProposalAdmission.cpp) authenticates the parent before checking vote times. [Published-vector tests](../../tests/consensus/V1ProposalAdmissionTests.cpp) confirm that both paths return `B_TIME` for an authenticated early vote and `B_QC` for an invalid signature.

### R16 · UTF-8 messages lose accented characters when parsed as JSON

**0.6 · Reproduced with the C++ logger and a JSON parser**

[escapeLogField](../../include/utils/Logger.hpp#L42) converts each byte with its high bit set into a `\u00xx` sequence. This treats each byte of a UTF-8 character as a separate character. The [existing test](../../tests/utils/LoggerTests.cpp#L22) checks a single invalid byte.

- **Reproduction and effect.** Log `ação` in UTF-8 using `log(ERROR, "rpc")`, capture the line and read `message` with `json.loads`. The resulting text was `aÃ§Ã£o`. The JSON document remains readable, but searching for the original text fails.
- **Regression criterion.** Confirm that accented and multibyte characters survive a round trip unchanged. Retain the checks for invalid bytes, quotation marks, slashes and line breaks.
- **Resolution (fixed).** [The logger](../../include/utils/Logger.hpp) preserves valid UTF-8 sequences and escapes malformed bytes individually. [JSON round-trip tests](../../tests/utils/LoggerTests.cpp) cover accented text, three- and four-byte characters, quotes, backslashes, line breaks and malformed input.

## Validation performed

### Original review

Tests that modified data used disposable directories, test keys and copies of test fixtures. The Windows Debug build used GCC 16.2 UCRT64, Ninja, warnings treated as errors and verified local dependencies. An integrity mismatch caused the build system to reject an earlier build directory. The clean build and dependency checks passed with verification enabled.

| Check | Local result |
| --- | --- |
| `ctest --test-dir build/review19 --output-on-failure -j 4` | Both runs passed 390 of 398 registered tests. Eight POSIX scenarios were disabled on Windows. |
| `python -m unittest discover -s scripts -p "test_*.py"` | 62 tests passed with Python 3.12.10. |
| `scripts/check_documented_commands.py` | 168 CLI calls and 4 daemon sessions with loopback RPC. |
| `scripts/test_v1_node.py` | 211 verifier calls through height 2,881. |
| `scripts/check_v1_proposers.py --check` with the native executable | 14 proposer schedules and 58 finalized blocks verified. |
| `scripts/test_v1_maximum_settlement.py` | The scenario with 9,619 signers, a 68,407-byte body and 1,613,615 work units passed. |
| `scripts/check_fuzz_coverage.py` | Native replay of 591 inputs across 14 targets, checked against the version-controlled table. |
| `scripts/check_dependency_pins.py` and `scripts/test_dependencies.py` | Dependency pin checks and offline verification of inputs, tools, headers and libraries passed. |
| Diff review | Only comments changed across 22 C++ implementation, header and test support files. No rules, vectors, assertions or roadmap items changed. |

The published tests and the targeted checks answer different questions. For example, the capacity test confirms that a maximum-size settlement fits within the budget. R03 examines whether an eligible position can enter the batch. Passing the first test leaves the second question open.

This review did not rerun the Linux/macOS matrix or sanitizers, conduct continuous fuzzing, perform an independent BFT review or run sustained load tests. The results identify reproducible failures and one shutdown risk found by inspection. They do not certify production readiness.

### Verification after the R01–R16 fixes

The Windows Debug build passed all 390 enabled native tests and all 67 Python tests. The CLI walkthrough passed 195 calls and eight daemon sessions using live loopback RPC. It checked that rejected operations preserved every file in the affected directories. Both candidate observers retained the expected genesis and height across restarts.

The V1 verifier passed 214 invocations through height 2,881. The maximum settlement case passed with 9,619 signers and 1,613,615 work units. Native proposer checks covered 14 schedules and 58 finalized blocks. The corpus replay covered 591 inputs across 14 targets.

Eight POSIX integration tests were disabled on Windows. R11 was exercised with six CTest inventories. R12 was exercised separately with real child processes as described above. A full four-validator run on a supported POSIX host remains outstanding.
