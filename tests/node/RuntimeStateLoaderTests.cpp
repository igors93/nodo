#include "../common/HashTestSupport.hpp"
#include "node/RuntimeStateLoader.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "config/NetworkParameters.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionType.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signer.hpp"
#include "crypto/SignatureBundle.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "utils/Amount.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisAccountConfig;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::core::Transaction;
using nodo::core::TransactionType;
using nodo::crypto::Bls12381SignatureProvider;
using nodo::crypto::CryptoAlgorithm;
using nodo::crypto::CryptoPolicy;
using nodo::crypto::Ed25519SignatureProvider;
using nodo::crypto::KeyPair;
using nodo::crypto::PrivateKey;
using nodo::crypto::PublicKey;
using nodo::crypto::SecurityContext;
using nodo::crypto::Signer;
using nodo::crypto::SignatureBundle;
using nodo::node::FinalizedBlockStore;
using nodo::node::FinalizedBlockFileCodec;
using nodo::node::NodeDataDirectory;
using nodo::node::NodeDataDirectoryConfig;
using nodo::node::NodeRuntime;
using nodo::node::NodeRuntimeConfig;
using nodo::node::NodeRuntimeFactory;
using nodo::node::PersistentMempoolStore;
using nodo::node::RuntimeBlockPipeline;
using nodo::node::RuntimeBlockPipelineConfig;
using nodo::node::RuntimeStateLoader;
using nodo::p2p::PeerInfo;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& message
) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::filesystem::path tempPath(
    const std::string& suffix
) {
    return std::filesystem::temp_directory_path()
        / ("nodo-runtime-state-loader-tests-" + suffix);
}

void clean(
    const std::filesystem::path& path
) {
    std::error_code error;
    std::filesystem::remove_all(
        path,
        error
    );
}

std::string readFile(
    const std::filesystem::path& path
) {
    std::ifstream input(path, std::ios::in | std::ios::binary);
    return std::string(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>()
    );
}

void writeFile(
    const std::filesystem::path& path,
    const std::string& contents
) {
    std::ofstream output(path, std::ios::out | std::ios::binary | std::ios::trunc);
    output << contents;
}

std::string replaceAll(
    std::string value,
    const std::string& needle,
    const std::string& replacement
) {
    std::size_t position = 0;

    while ((position = value.find(needle, position)) != std::string::npos) {
        value.replace(
            position,
            needle.size(),
            replacement
        );
        position += replacement.size();
    }

    return value;
}

KeyPair localValidatorKeyPair() {
    return KeyPair::createDeterministicBls12381KeyPair(
        "runtime-state-loader-validator"
    );
}

KeyPair localUserKeyPair() {
    return KeyPair::createDeterministicEd25519KeyPair(
        "runtime-state-loader-user"
    );
}

BootstrapValidatorConfig validator(
    const std::string& metadata
) {
    return BootstrapValidatorConfig::funded(
        localValidatorKeyPair(),
        1,
        1'000'000,
        metadata
    );
}

GenesisConfig genesisConfig() {
    const BootstrapValidatorConfig bootstrap =
        validator("runtime-state-loader-validator");

    return GenesisConfig(
        NetworkParameters::developmentLocal(),
        kTimestamp,
        {
            bootstrap
        },
        {
            GenesisAccountConfig(
                localUserKeyPair().address().value(),
                Amount::fromRawUnits(1000000000000),
                0
            )
        },
        "runtime-state-loader-genesis"
    );
}

Signer localValidatorSigner() {
    static const Bls12381SignatureProvider provider;

    return Signer(
        localValidatorKeyPair(),
        provider
    );
}

Signer localUserSigner() {
    static const Ed25519SignatureProvider provider;

    return Signer(
        localUserKeyPair(),
        provider
    );
}

PeerInfo localPeer() {
    return PeerInfo(
        "runtime-state-loader-peer",
        "127.0.0.1:9600",
        "nodo/0.11",
        0,
        kTimestamp
    );
}

Transaction signedTransfer(
    const std::string& suffix,
    std::uint64_t nonce,
    std::int64_t timestamp
) {
    (void)suffix;

    return nodo::core::TransactionBuilder::buildSignedTransfer(
        nodo::core::TransactionBuildRequest(
            "runtime-state-loader-recipient",
            Amount::fromRawUnits(1000),
            Amount::fromRawUnits(10'000),
            nonce,
            timestamp
        ),
        localUserSigner(),
        "nodo-localnet-1"
    );
}

NodeRuntime startRuntime() {
    const auto start =
        NodeRuntimeFactory::startFromGenesis(
            NodeRuntimeConfig(
                genesisConfig(),
                localPeer(),
                16
            )
        );

    requireCondition(
        start.started(),
        "Runtime should start."
    );

    return start.runtime();
}

void testLoadsRuntimeWithPersistedFinalizedBlock() {
    const std::filesystem::path path =
        tempPath("finalized-block");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 1
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    const Transaction transaction =
        signedTransfer(
            "a",
            1,
            kTimestamp + 10
        );

    requireCondition(
        runtime.mutableMempool().admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 11
        ).accepted(),
        "Transaction should enter mempool."
    );

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 20
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize a block."
    );

    try {
        (void)FinalizedBlockFileCodec::decodeBlockFileContents(
            FinalizedBlockStore::finalizedBlockFileContents(pipeline)
            + "unknownField=must-fail\n"
        );

        throw std::runtime_error("Finalized block codec accepted an unknown field.");
    } catch (const std::invalid_argument& error) {
        requireCondition(
            std::string(error.what()).find("unknownField") != std::string::npos,
            "Finalized block codec should name the unknown field."
        );
    }

    requireCondition(
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 30
        ).stored(),
        "Finalized block should persist."
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        loaded.loaded(),
        "Runtime should load from persisted data directory. Status=" +
            nodo::node::runtimeStateLoadStatusToString(loaded.status()) +
            " Reason=" +
            loaded.reason()
    );

    requireCondition(
        loaded.runtime().blockchain().size() == 2U &&
        loaded.runtime().blockchain().latestBlock().hash() == runtime.blockchain().latestBlock().hash(),
        "Loaded runtime should include persisted finalized block."
    );

    requireCondition(
        loaded.loadedBlockCount() == 1U,
        "Loader should report one loaded non-genesis block."
    );

    clean(path);
}

void testLoadsPersistentMempoolIntoRuntime() {
    const std::filesystem::path path =
        tempPath("mempool");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 40
        ).initialized(),
        "Data directory should initialize."
    );

    const Transaction transaction =
        signedTransfer(
            "b",
            1,
            kTimestamp + 50
        );

    requireCondition(
        PersistentMempoolStore::persistTransaction(
            directoryConfig,
            transaction,
            localUserKeyPair().publicKey(),
            kTimestamp + 51
        ).stored(),
        "Persistent mempool transaction should store."
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        loaded.loaded(),
        "Runtime should load with persistent mempool."
    );

    requireCondition(
        loaded.loadedMempoolTransactionCount() == 1U &&
        loaded.runtime().mempool().size() == 1U,
        "Persistent mempool should be loaded into runtime."
    );

    clean(path);
}

void testLoadsConsensusRecoveryRoundIntoRuntime() {
    const std::filesystem::path path =
        tempPath("consensus-recovery-round");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 55
        ).initialized(),
        "Data directory should initialize."
    );

    const NodeRuntime baseline = startRuntime();
    const std::string scheduledRound3Proposer =
        nodo::consensus::ProposerSchedule::selectProposer(
            baseline.validatorSetHistory().setAt(1),
            genesisConfig().networkParameters().chainId(),
            1,
            3
        );
    requireCondition(
        !scheduledRound3Proposer.empty(),
        "Expected scheduled proposer for height 1 round 3."
    );

    requireCondition(
        nodo::consensus::ConsensusRecoveryStore::save(
            directoryConfig.consensusRecoveryPath(),
            nodo::consensus::ConsensusRoundState(
                1,
                3,
                scheduledRound3Proposer,
                kTimestamp + 56
            )
        ),
        "Consensus recovery round should persist before loader test."
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        loaded.loaded(),
        "Runtime should load with persisted consensus round state."
    );

    requireCondition(
        loaded.runtime().consensusRoundManager().currentState().height() == 1 &&
        loaded.runtime().consensusRoundManager().currentState().round() == 3 &&
        loaded.runtime().consensusRoundManager().currentState().proposerAddress() ==
            scheduledRound3Proposer,
        "Runtime loader should restore persisted consensus round state."
    );

    // R06: Tampering the stored proposerAddress must cause reload to fail.
    requireCondition(
        nodo::consensus::ConsensusRecoveryStore::save(
            directoryConfig.consensusRecoveryPath(),
            nodo::consensus::ConsensusRoundState(
                1,
                3,
                "runtime-state-loader-tampered-proposer",
                kTimestamp + 56
            )
        ),
        "Tampered consensus recovery round should persist for negative test."
    );

    const auto rejectedReload =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );
    requireCondition(
        !rejectedReload.loaded() &&
            rejectedReload.status() ==
                nodo::node::RuntimeStateLoadStatus::MANIFEST_MISMATCH &&
            rejectedReload.reason().find("proposer") != std::string::npos,
        "Reload must reject a persisted consensus recovery proposer that differs from the frozen validator set."
    );

    clean(path);
}

void testRecoveredProposerValidatedAcrossEpochBoundarySetChange() {
    // R06: Verify proposer validation at the first height of a new epoch where
    // the frozen validator set changes, for both round 1 and later rounds.
    const std::string chainId = "nodo-r06-epoch-change";
    const auto makeKey = [](const std::string& label) {
        return KeyPair::createDeterministicBls12381KeyPair(label);
    };
    const auto registerVal = [](nodo::core::ValidatorRegistry& reg,
                                const KeyPair& key, const std::string& meta,
                                std::uint64_t stake) {
        const std::string addr = key.address().value();
        const nodo::core::ValidatorRegistrationRecord rec(
            addr, key, 1, meta, kTimestamp);
        const auto res = reg.registerValidator(rec, stake, addr);
        requireCondition(res.success(), "Validator registration failed.");
        return addr;
    };

    const KeyPair k1 = makeKey("r06-val-1");
    const KeyPair k2 = makeKey("r06-val-2");
    const KeyPair k3 = makeKey("r06-val-3");
    const KeyPair k4 = makeKey("r06-val-4");
    const KeyPair k5 = makeKey("r06-val-5");

    nodo::core::ValidatorRegistry epoch1Set;
    const std::uint64_t minStake =
        nodo::core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS;
    (void)registerVal(epoch1Set, k1, "r06-v1", minStake);
    (void)registerVal(epoch1Set, k2, "r06-v2", minStake);
    (void)registerVal(epoch1Set, k3, "r06-v3", minStake);
    (void)registerVal(epoch1Set, k4, "r06-v4", minStake);

    // Epoch 2 target adds v5 (within 33.33% churn of 4*minStake).
    nodo::core::ValidatorRegistry epoch2Target = epoch1Set;
    (void)registerVal(epoch2Target, k5, "r06-v5", minStake);

    const std::uint64_t boundaryHeight = nodo::node::NODO_VALIDATOR_EPOCH_BLOCKS;
    const std::uint64_t firstHeightNewEpoch = boundaryHeight + 1;
    nodo::core::ValidatorSetHistory history;
    requireCondition(history.recordSet(boundaryHeight, epoch1Set),
                     "Recording epoch 1 boundary set failed.");
    requireCondition(
        nodo::node::ValidatorSetSchedule::recordNext(
            boundaryHeight, epoch2Target, history),
        "Recording projected epoch 2 set failed.");
    requireCondition(
        history.setAt(firstHeightNewEpoch).validatorSetRoot() !=
            history.setAt(boundaryHeight).validatorSetRoot(),
        "Test requires distinct validator sets across the epoch boundary.");

    // Find a round where old epoch-1 set and new epoch-2 set pick different proposers.
    std::uint64_t divergingRound = 0;
    std::string oldProposer;
    std::string newProposer;
    for (std::uint64_t round = 1; round <= 64; ++round) {
        const std::string pOld = nodo::consensus::ProposerSchedule::selectProposer(
            history.setAt(boundaryHeight), chainId, firstHeightNewEpoch, round);
        const std::string pNew = nodo::consensus::ProposerSchedule::selectProposer(
            history.setAt(firstHeightNewEpoch), chainId, firstHeightNewEpoch, round);
        if (!pOld.empty() && !pNew.empty() && pOld != pNew) {
            divergingRound = round;
            oldProposer = pOld;
            newProposer = pNew;
            break;
        }
    }
    requireCondition(divergingRound > 0,
                     "Expected a round where epoch-1 and epoch-2 proposers differ.");

    std::string reason;
    requireCondition(
        !RuntimeStateLoader::validateRecoveredRoundProposer(
            history, chainId,
            nodo::consensus::ConsensusRoundState(
                firstHeightNewEpoch, divergingRound, oldProposer, kTimestamp + 100),
            &reason),
        "Old epoch validator set proposer must be rejected at first height of new epoch.");

    requireCondition(
        RuntimeStateLoader::validateRecoveredRoundProposer(
            history, chainId,
            nodo::consensus::ConsensusRoundState(
                firstHeightNewEpoch, divergingRound, newProposer, kTimestamp + 100),
            &reason),
        "New epoch frozen validator set proposer must be accepted at first height of new epoch.");
}

void testRejectsFinalizedBlockWithTamperedPostStateRoot() {
    const std::filesystem::path path =
        tempPath("tampered-state-root");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 60
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    const Transaction transaction =
        signedTransfer(
            "tamper",
            1,
            kTimestamp + 70
        );

    requireCondition(
        runtime.mutableMempool().admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 71
        ).accepted(),
        "Transaction should enter mempool."
    );

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 80
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize a block."
    );

    const auto persisted =
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 90
        );

    requireCondition(
        persisted.stored(),
        "Finalized block should persist before tampering."
    );

    std::string contents =
        readFile(persisted.blockPath());

    const auto expected =
        "postStateRoot=" + pipeline.postStateRoot().toHex();

    const std::size_t position =
        contents.find(expected);

    requireCondition(
        position != std::string::npos,
        "Persisted block should contain expected postStateRoot."
    );

    contents.replace(
        position,
        expected.size(),
        "postStateRoot=bad-state-root"
    );

    writeFile(
        persisted.blockPath(),
        contents
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        !loaded.loaded() &&
        loaded.status() == nodo::node::RuntimeStateLoadStatus::BLOCK_FILE_INVALID &&
        loaded.reason().find("postStateRoot") != std::string::npos,
        "Runtime loader should reject finalized block with tampered postStateRoot."
    );

    clean(path);
}

void testRejectsFinalizedBlockWithTamperedFeeBalance() {
    const std::filesystem::path path =
        tempPath("tampered-fee-balance");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 95
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    const Transaction transaction =
        signedTransfer(
            "tamper-fee",
            1,
            kTimestamp + 96
        );

    requireCondition(
        runtime.mutableMempool().admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 97
        ).accepted(),
        "Transaction should enter mempool."
    );

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 98
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize a block."
    );

    const auto persisted =
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 99
        );

    requireCondition(
        persisted.stored(),
        "Finalized block should persist before fee tampering."
    );

    std::string contents =
        readFile(persisted.blockPath());

    const std::string expected =
        "feeBalance.totalFeeRawUnits=" +
        std::to_string(pipeline.totalFee().rawUnits());

    const std::size_t position =
        contents.find(expected);

    requireCondition(
        position != std::string::npos,
        "Persisted block should contain expected fee balance."
    );

    contents.replace(
        position,
        expected.size(),
        "feeBalance.totalFeeRawUnits=" +
            std::to_string(pipeline.totalFee().rawUnits() + 1)
    );

    writeFile(
        persisted.blockPath(),
        contents
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        !loaded.loaded() &&
        loaded.status() == nodo::node::RuntimeStateLoadStatus::BLOCK_FILE_INVALID &&
        loaded.reason().find("fee") != std::string::npos,
        "Runtime loader should reject finalized block with tampered fee balance."
    );

    clean(path);
}

void testRejectsManifestWithTamperedLatestStateRoot() {
    const std::filesystem::path path =
        tempPath("tampered-manifest-state-root");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    const auto initialized =
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 100
        );

    requireCondition(
        initialized.initialized(),
        "Data directory should initialize."
    );

    std::string manifestContents =
        readFile(directoryConfig.manifestPath());

    manifestContents = replaceAll(
        manifestContents,
        "latestStateRoot=" + initialized.manifest().latestStateRoot().toHex(),
        "latestStateRoot=tampered-state-root"
    );

    writeFile(
        directoryConfig.manifestPath(),
        manifestContents
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        !loaded.loaded() &&
        loaded.status() == nodo::node::RuntimeStateLoadStatus::MANIFEST_MISMATCH &&
        loaded.reason().find("latestStateRoot") != std::string::npos,
        "Runtime loader should reject manifest with tampered latestStateRoot."
    );

    clean(path);
}

void testRejectsFinalizedBlockWithInvalidQuorumCertificate() {
    const std::filesystem::path path =
        tempPath("invalid-quorum");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 110
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    const Transaction transaction =
        signedTransfer(
            "invalid-quorum",
            1,
            kTimestamp + 111
        );

    requireCondition(
        runtime.mutableMempool().admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 112
        ).accepted(),
        "Transaction should enter mempool."
    );

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 113
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize a block."
    );

    const auto persisted =
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 114
        );

    requireCondition(
        persisted.stored(),
        "Finalized block should persist before quorum tampering."
    );

    std::string contents =
        readFile(persisted.blockPath());

    const std::string qcMarker = "quorumCertificate=";
    const std::size_t qcPos = contents.find(qcMarker);
    requireCondition(qcPos != std::string::npos,
                     "Persisted block artifact should contain quorumCertificate.");
    const std::size_t qcValuePos = qcPos + qcMarker.size();
    contents[qcValuePos] = (contents[qcValuePos] == '0') ? '1' : '0';

    writeFile(
        persisted.blockPath(),
        contents
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        !loaded.loaded() &&
        loaded.status() == nodo::node::RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
        "Runtime loader should reject finalized block with invalid quorum certificate."
    );

    clean(path);
}

void testRejectsFinalizedBlockWithDuplicateVote() {
    const std::filesystem::path path =
        tempPath("duplicate-vote");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 120
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    const Transaction transaction =
        signedTransfer(
            "duplicate-vote",
            1,
            kTimestamp + 121
        );

    requireCondition(
        runtime.mutableMempool().admitTransaction(
            transaction,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 122
        ).accepted(),
        "Transaction should enter mempool."
    );

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 123
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize a block."
    );

    const auto persisted =
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 124
        );

    requireCondition(
        persisted.stored(),
        "Finalized block should persist before vote tampering."
    );

    // Flip a padding/phantom bit in the bitmap so it claims an out-of-range
    // validator signer without modifying any other QC fields.
    std::vector<std::uint8_t> tamperedBitmap = pipeline.certificate().signerBitmap();
    tamperedBitmap[0] ^= 0x80U;
    const nodo::consensus::QuorumCertificate tamperedQc(
        pipeline.certificate().blockIndex(),
        pipeline.certificate().blockHash(),
        pipeline.certificate().previousHash(),
        pipeline.certificate().round(),
        pipeline.certificate().requiredVotingWeight(),
        pipeline.certificate().totalVotingWeight(),
        pipeline.certificate().signedVotingWeight(),
        pipeline.certificate().validatorSetRoot(),
        std::move(tamperedBitmap),
        pipeline.certificate().voteTimestamps(),
        pipeline.certificate().voteReason(),
        pipeline.certificate().aggregateSignature()
    );
    const std::string originalQcEncoded = pipeline.certificate().encode();
    const std::string tamperedQcEncoded = tamperedQc.encode();
    const std::string originalQcHex = nodo::crypto::hexEncode(
        reinterpret_cast<const unsigned char*>(originalQcEncoded.data()),
        originalQcEncoded.size()
    );
    const std::string tamperedQcHex = nodo::crypto::hexEncode(
        reinterpret_cast<const unsigned char*>(tamperedQcEncoded.data()),
        tamperedQcEncoded.size()
    );

    std::string contents =
        readFile(persisted.blockPath());

    contents = replaceAll(
        contents,
        "quorumCertificate=" + originalQcHex,
        "quorumCertificate=" + tamperedQcHex
    );

    writeFile(
        persisted.blockPath(),
        contents
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        !loaded.loaded() &&
        loaded.status() == nodo::node::RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
        "Runtime loader should reject finalized block with manipulated signer bitmap."
    );

    clean(path);
}

void testRejectsPersistentMempoolFutureNonce() {
    const std::filesystem::path path =
        tempPath("mempool-future-nonce");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 130
        ).initialized(),
        "Data directory should initialize."
    );

    const Transaction transaction =
        signedTransfer(
            "future",
            2,
            kTimestamp + 131
        );

    requireCondition(
        PersistentMempoolStore::persistTransaction(
            directoryConfig,
            transaction,
            localUserKeyPair().publicKey(),
            kTimestamp + 132
        ).stored(),
        "Persistent mempool transaction should store before reload nonce audit."
    );

    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        !loaded.loaded() &&
        loaded.status() == nodo::node::RuntimeStateLoadStatus::MEMPOOL_LOAD_FAILED &&
        loaded.reason().find("future") != std::string::npos,
        "Runtime loader should reject persistent mempool transaction with future nonce."
    );

    clean(path);
}

void testStatePrunerPopulatedAfterReload() {
    const std::filesystem::path path =
        tempPath("state-pruner-reload");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 1
        ).initialized(),
        "Data directory should initialize for pruner reload test."
    );

    NodeRuntime runtime = startRuntime();

    const Transaction tx = signedTransfer("pruner", 1, kTimestamp + 10);
    requireCondition(
        runtime.mutableMempool().admitTransaction(
            tx,
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 11
        ).accepted(),
        "Transaction should enter mempool for pruner test."
    );

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize a block for pruner test."
    );

    // Persist the block to disk so RuntimeStateLoader can reload it.
    requireCondition(
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 21
        ).stored(),
        "Finalized block should persist for pruner test."
    );

    // Reload the runtime from disk.
    const auto loaded =
        RuntimeStateLoader::loadFromDataDirectory(
            directoryConfig,
            genesisConfig(),
            localPeer()
        );

    requireCondition(
        loaded.loaded(),
        "Runtime should reload from data directory."
    );

    // After reload, the StatePruner should hold the state root for block 1.
    const nodo::node::NodeRuntime& reloaded = loaded.runtime();

    requireCondition(
        reloaded.statePruner().hasStateRoot(1),
        "StatePruner must hold state root for block 1 after reload."
    );

    requireCondition(
        reloaded.statePruner().getStateRoot(1) == pipeline.postStateRoot(),
        "StatePruner state root after reload must match the finalized block postStateRoot."
    );

    clean(path);
}

} // namespace

int main() {
    try {
        testLoadsRuntimeWithPersistedFinalizedBlock();
        testLoadsPersistentMempoolIntoRuntime();
        testLoadsConsensusRecoveryRoundIntoRuntime();
        testRejectsFinalizedBlockWithTamperedPostStateRoot();
        testRejectsFinalizedBlockWithTamperedFeeBalance();
        testRejectsManifestWithTamperedLatestStateRoot();
        testRejectsFinalizedBlockWithInvalidQuorumCertificate();
        testRejectsFinalizedBlockWithDuplicateVote();
        testRejectsPersistentMempoolFutureNonce();
        testStatePrunerPopulatedAfterReload();
        testRecoveredProposerValidatedAcrossEpochBoundarySetChange();

        std::cout << "Nodo runtime state loader tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo runtime state loader tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
