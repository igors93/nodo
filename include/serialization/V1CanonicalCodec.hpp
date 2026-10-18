#ifndef NODO_SERIALIZATION_V1_CANONICAL_CODEC_HPP
#define NODO_SERIALIZATION_V1_CANONICAL_CODEC_HPP

#include "consensus/V1FixedFunctionPolicy.hpp"
#include "consensus/V1LivenessAccountability.hpp"
#include "consensus/V1WeightedProposerSchedule.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace nodo::serialization {

namespace v1 {

using Digest = V1EncodingPrimitives::Digest;
using PublicKeyBytes = std::array<unsigned char, 32>;
using PrivateKeyBytes = std::array<unsigned char, 32>;
using SignatureBytes = std::array<unsigned char, 64>;
using Int128 = __int128;
using Kind = V1EncodingPrimitives::Kind;

// --- Kind 11: PARAMETER_SET ---
struct ParameterSet {
  std::uint16_t protocolVersion = 1;
  std::uint64_t epochLengthBlocks = 0;
  std::uint32_t targetBlockSeconds = 0;
  std::uint32_t maxFutureSkewSeconds = 0;
  std::uint16_t maxActiveValidators = 0;
  std::uint64_t minValidatorStake = 0;
  std::uint16_t maxWeightChurnBps = 0;
  std::uint32_t activationDelayEpochs = 0;
  std::uint64_t unbondingSeconds = 0;
  std::uint64_t evidenceMaxAgeSeconds = 0;
  std::uint64_t jailSeconds = 0;
  std::uint64_t weakSubjectivitySeconds = 0;
  std::uint16_t doubleVoteSlashBps = 0;
  std::uint16_t doubleProposalSlashBps = 0;
  std::uint64_t feeBase = 0;
  std::uint64_t feePerUnit = 0;
  std::uint32_t maxTxBytes = 0;
  std::uint32_t maxBlockBytes = 0;
  std::uint64_t maxTxUnits = 0;
  std::uint64_t maxBlockUnits = 0;
  std::uint64_t minProposalDeposit = 0;
  std::uint32_t votingPeriodEpochs = 0;
  std::uint32_t treasuryTimelockEpochs = 0;
  std::uint64_t maxTreasurySpendPerEpoch = 0;

  bool operator==(const ParameterSet &) const = default;
};

// --- Kind 10: VALIDATOR_SET ---
struct ValidatorEntry {
  Digest validatorId{};
  Digest owner{};
  PublicKeyBytes consensusKey{};
  std::uint64_t weight = 0;
  std::uint8_t status = 0;

  bool operator==(const ValidatorEntry &) const = default;
};

struct ValidatorSet {
  std::vector<ValidatorEntry> entries;

  bool operator==(const ValidatorSet &) const = default;
};

// --- Kind 1: GENESIS ---
struct GenesisLot {
  Digest lotId{};
  Digest originId{};
  Digest owner{};
  std::uint64_t amount = 0;
  std::uint8_t status = 0;

  bool operator==(const GenesisLot &) const = default;
};

struct GenesisStake {
  Digest positionId{};
  Digest owner{};
  Digest validatorId{};
  std::vector<Digest> lotIds;

  bool operator==(const GenesisStake &) const = default;
};

struct IssuanceRange {
  std::uint64_t firstEpoch = 0;
  std::uint64_t lastEpoch = 0;
  std::uint64_t unitsPerEpoch = 0;

  bool operator==(const IssuanceRange &) const = default;
};

struct Genesis {
  std::string chainId;
  std::int64_t genesisTime = 0;
  Digest ruleSetHash{};
  ParameterSet parameters;
  ValidatorSet validators;
  std::vector<PublicKeyBytes> initialAccounts;
  std::vector<GenesisLot> initialLots;
  std::vector<GenesisStake> initialStakes;
  std::vector<IssuanceRange> issuanceRanges;

  bool operator==(const Genesis &) const = default;
};

// --- Governance Actions (1..5) ---
struct ParameterChangeAction {
  std::uint8_t parameterTag = 0;
  std::uint64_t newValue = 0;
  std::uint64_t activationEpoch = 0;

  bool operator==(const ParameterChangeAction &) const = default;
};

struct TreasurySpendAction {
  Digest recipient{};
  std::uint64_t amount = 0;

  bool operator==(const TreasurySpendAction &) const = default;
};

struct TextAction {
  bool operator==(const TextAction &) const = default;
};

struct ProtocolUpgradeAction {
  std::uint16_t nextVersion = 0;
  std::uint64_t activationHeight = 0;
  Digest ruleBundleHash{};
  Digest vectorsHash{};
  Digest migrationHash{};

  bool operator==(const ProtocolUpgradeAction &) const = default;
};

struct UpgradeCancelAction {
  std::uint64_t activationHeight = 0;
  Digest ruleSetHash{};

  bool operator==(const UpgradeCancelAction &) const = default;
};

using GovernanceActionVariant =
    std::variant<ParameterChangeAction, TreasurySpendAction, TextAction,
                 ProtocolUpgradeAction, UpgradeCancelAction>;

struct GovernanceAction {
  std::uint8_t kind = 0;
  GovernanceActionVariant action;

  bool operator==(const GovernanceAction &) const = default;
};

// --- Transaction Payloads (1..13) ---
struct TransferPayload {
  Digest recipient{};
  bool operator==(const TransferPayload &) const = default;
};

struct BurnPayload {
  bool operator==(const BurnPayload &) const = default;
};

struct StakeDepositPayload {
  Digest validator{};
  bool operator==(const StakeDepositPayload &) const = default;
};

struct StakeUnlockPayload {
  Digest position{};
  bool operator==(const StakeUnlockPayload &) const = default;
};

struct StakeWithdrawPayload {
  Digest position{};
  bool operator==(const StakeWithdrawPayload &) const = default;
};

struct StakeTopUpPayload {
  Digest position{};
  bool operator==(const StakeTopUpPayload &) const = default;
};

struct ValidatorRegisterPayload {
  PublicKeyBytes consensusKey{};
  Digest position{};
  bool operator==(const ValidatorRegisterPayload &) const = default;
};

struct ValidatorExitRequestPayload {
  Digest validator{};
  bool operator==(const ValidatorExitRequestPayload &) const = default;
};

struct ValidatorUnjailRequestPayload {
  Digest validator{};
  bool operator==(const ValidatorUnjailRequestPayload &) const = default;
};

struct ValidatorKeyRotatePayload {
  Digest validator{};
  PublicKeyBytes newKey{};
  std::uint64_t activationEpoch = 0;
  bool operator==(const ValidatorKeyRotatePayload &) const = default;
};

struct GovernanceProposePayload {
  std::uint8_t kind = 0;
  Digest titleHash{};
  std::vector<unsigned char> actionBytes;
  GovernanceAction decodedAction;
  std::uint64_t expiryEpoch = 0;
  bool operator==(const GovernanceProposePayload &) const = default;
};

struct GovernanceVotePayload {
  Digest proposal{};
  std::uint8_t choice = 0;
  Digest validator{};
  bool operator==(const GovernanceVotePayload &) const = default;
};

struct GovernanceExecutePayload {
  Digest proposal{};
  bool operator==(const GovernanceExecutePayload &) const = default;
};

using TransactionPayloadVariant =
    std::variant<TransferPayload, BurnPayload, StakeDepositPayload,
                 StakeUnlockPayload, StakeWithdrawPayload, StakeTopUpPayload,
                 ValidatorRegisterPayload, ValidatorExitRequestPayload,
                 ValidatorUnjailRequestPayload, ValidatorKeyRotatePayload,
                 GovernanceProposePayload, GovernanceVotePayload,
                 GovernanceExecutePayload>;

// --- Kind 2: TRANSACTION ---
struct Transaction {
  std::string chainId;
  Digest genesisHash{};
  std::uint8_t type = 0;
  PublicKeyBytes senderKey{};
  std::uint64_t nonce = 0;
  std::uint64_t expiryHeight = 0;
  std::uint64_t amount = 0;
  std::uint64_t fee = 0;
  std::vector<Digest> inputLots;
  std::vector<unsigned char> payloadBytes;
  TransactionPayloadVariant decodedPayload;
  SignatureBytes signature{};

  bool operator==(const Transaction &) const = default;
};

// --- Kind 3: HEADER ---
struct Header {
  std::string chainId;
  Digest genesisHash{};
  std::uint64_t height = 0;
  std::uint16_t protocolVersion = 1;
  Digest ruleSetHash{};
  std::uint16_t nextProtocolVersion = 1;
  Digest nextRuleSetHash{};
  std::uint64_t round = 0;
  Digest parentId{};
  std::int64_t time = 0;
  Digest proposer{};
  Digest validatorSetRoot{};
  Digest nextValidatorSetRoot{};
  Digest parameterRoot{};
  std::uint64_t baseFeePerUnit = 0;
  Digest parentQcHash{};
  Digest bodyRoot{};
  Digest txRoot{};
  Digest receiptRoot{};
  Digest evidenceRoot{};
  Digest stateRoot{};
  std::uint32_t bodyBytes = 0;
  std::uint64_t resourceUnits = 0;

  bool operator==(const Header &) const = default;
};

// --- System Transition Records (Tags 1..10) ---
struct EpochIssuanceRecord {
  std::uint64_t epoch = 0;
  std::uint64_t amount = 0;
  Digest createdLotId{};
  bool operator==(const EpochIssuanceRecord &) const = default;
};

struct ValidatorSetTransitionRecord {
  std::uint64_t nextEpoch = 0;
  Digest previousSetRoot{};
  Digest nextSetRoot{};
  std::vector<Digest> activated;
  std::vector<Digest> exited;
  std::vector<Digest> jailed;
  bool operator==(const ValidatorSetTransitionRecord &) const = default;
};

struct ProposalDecisionRecord {
  Digest proposalId{};
  std::uint64_t epoch = 0;
  std::uint8_t status = 0;
  std::uint64_t yesWeight = 0;
  std::uint64_t noWeight = 0;
  std::uint64_t abstainWeight = 0;
  Digest refundedOrBurnedLotId{};
  bool operator==(const ProposalDecisionRecord &) const = default;
};

struct ProposalExpireRecord {
  Digest proposalId{};
  std::uint64_t epoch = 0;
  bool operator==(const ProposalExpireRecord &) const = default;
};

struct ParameterActivationRecord {
  std::uint64_t epoch = 0;
  std::uint8_t parameterTag = 0;
  std::uint64_t oldValue = 0;
  std::uint64_t newValue = 0;
  Digest parameterRoot{};
  bool operator==(const ParameterActivationRecord &) const = default;
};

struct ProtocolUpgradeScheduleRecord {
  Digest proposalId{};
  std::uint16_t nextVersion = 0;
  std::uint64_t activationHeight = 0;
  Digest ruleBundleHash{};
  Digest vectorsHash{};
  Digest migrationHash{};
  bool operator==(const ProtocolUpgradeScheduleRecord &) const = default;
};

struct ProtocolUpgradeCancelRecord {
  Digest proposalId{};
  std::uint64_t cancelledActivationHeight = 0;
  Digest cancelledRuleSetHash{};
  bool operator==(const ProtocolUpgradeCancelRecord &) const = default;
};

struct ProposerPriorityTransitionRecord {
  std::uint64_t height = 0;
  std::uint64_t round = 0;
  Digest scheduledPrimary{};
  Digest headerProposer{};
  bool rebased = false;
  Digest nextScheduleValueHash{};
  bool operator==(const ProposerPriorityTransitionRecord &) const = default;
};

struct LivenessWindowTransitionRecord {
  std::uint64_t height = 0;
  std::uint64_t parentQcHeight = 0;
  Digest parentSetRoot{};
  std::vector<Digest> signedValidators;
  bool boundaryReset = false;
  Digest nextLivenessValueHash{};
  bool operator==(const LivenessWindowTransitionRecord &) const = default;
};

struct InactivityJailTransitionRecord {
  std::uint64_t nextEpoch = 0;
  Digest validatorId{};
  std::uint32_t signedHeights = 0;
  std::uint32_t observedHeights = 0;
  std::int64_t jailUntilTime = 0;
  bool operator==(const InactivityJailTransitionRecord &) const = default;
};

using SystemRecordVariant =
    std::variant<EpochIssuanceRecord, ValidatorSetTransitionRecord,
                 ProposalDecisionRecord, ProposalExpireRecord,
                 ParameterActivationRecord, ProtocolUpgradeScheduleRecord,
                 ProtocolUpgradeCancelRecord, ProposerPriorityTransitionRecord,
                 LivenessWindowTransitionRecord,
                 InactivityJailTransitionRecord>;

struct SystemRecord {
  std::uint8_t tag = 0;
  SystemRecordVariant record;

  bool operator==(const SystemRecord &) const = default;
};

// --- Kind 9: EVIDENCE ---
struct Evidence {
  std::uint8_t kind = 0;
  std::vector<unsigned char> firstSignedObject;
  std::vector<unsigned char> secondSignedObject;

  bool operator==(const Evidence &) const = default;
};

// --- Kind 4: BLOCK_BODY ---
struct BlockBody {
  std::vector<Transaction> transactions;
  std::vector<Evidence> evidence;
  std::vector<SystemRecord> systemRecords;

  bool operator==(const BlockBody &) const = default;
};

// --- Kind 5: RECEIPT ---
struct Receipt {
  Digest txOrRecordId{};
  std::uint64_t units = 0;
  std::uint64_t fee = 0;
  std::vector<Digest> effectIds;
  Digest postStateRoot{};

  bool operator==(const Receipt &) const = default;
};

// --- Kind 6: VOTE ---
struct Vote {
  std::string chainId;
  Digest genesisHash{};
  std::uint64_t height = 0;
  std::uint64_t round = 0;
  std::uint8_t step = 0;
  std::optional<Digest> blockId;
  Digest validatorId{};
  std::int64_t voteTime = 0;
  SignatureBytes signature{};

  bool operator==(const Vote &) const = default;
};

// --- Kind 8: QUORUM_CERTIFICATE ---
struct QuorumCertificate {
  std::uint64_t height = 0;
  std::uint64_t round = 0;
  std::uint8_t step = 0;
  std::optional<Digest> blockId;
  Digest setRoot{};
  std::vector<Vote> votes;
  std::uint64_t totalWeight = 0;
  std::uint64_t signedWeight = 0;
  std::uint64_t requiredWeight = 0;

  bool operator==(const QuorumCertificate &) const = default;
};

// --- Kind 7: PROPOSAL ---
struct Proposal {
  Header header;
  BlockBody body;
  std::optional<std::uint64_t> validRound;
  std::optional<QuorumCertificate> validPrevoteQc;
  SignatureBytes signature{};

  bool operator==(const Proposal &) const = default;
};

// --- Kind 12: FINALIZED_ARTIFACT ---
struct FinalizedArtifact {
  Header header;
  BlockBody body;
  std::vector<Receipt> receipts;
  std::optional<QuorumCertificate> parentQc;
  QuorumCertificate finalQc;

  bool operator==(const FinalizedArtifact &) const = default;
};

// --- State Leaf Domains (1..13) ---
struct AccountStateValue {
  Digest accountId{};
  std::optional<PublicKeyBytes> publicKey;
  std::uint64_t nonce = 0;
  bool operator==(const AccountStateValue &) const = default;
};

struct CoinLotStateValue {
  Digest lotId{};
  Digest originId{};
  Digest owner{};
  std::uint64_t amount = 0;
  std::uint64_t createdHeight = 0;
  std::uint8_t status = 0;
  std::optional<Digest> lockRef;
  bool operator==(const CoinLotStateValue &) const = default;
};

struct StakePositionStateValue {
  Digest positionId{};
  Digest owner{};
  Digest validatorId{};
  std::uint64_t lockedAmount = 0;
  std::uint64_t unbondingAmount = 0;
  std::optional<std::int64_t> unlockTime;
  std::vector<Digest> lotIds;
  bool operator==(const StakePositionStateValue &) const = default;
};

struct ValidatorStateValue {
  Digest validatorId{};
  Digest owner{};
  PublicKeyBytes consensusKey{};
  std::optional<PublicKeyBytes> pendingKey;
  std::optional<std::uint64_t> keyActivationEpoch;
  std::uint64_t weight = 0;
  std::uint8_t status = 0;
  std::uint64_t activationEpoch = 0;
  std::optional<std::uint64_t> exitEpoch;
  std::optional<std::int64_t> jailUntilTime;
  bool operator==(const ValidatorStateValue &) const = default;
};

struct EpochSetStateValue {
  std::uint64_t epoch = 0;
  Digest setRoot{};
  std::uint64_t totalWeight = 0;
  std::vector<ValidatorEntry> entries;
  bool operator==(const EpochSetStateValue &) const = default;
};

struct ProposalStateValue {
  Digest proposalId{};
  Digest proposer{};
  std::uint8_t kind = 0;
  Digest titleHash{};
  std::vector<unsigned char> actionBytes;
  GovernanceAction decodedAction;
  std::uint64_t deposit = 0;
  Digest depositLotId{};
  std::uint64_t openEpoch = 0;
  std::uint64_t closeEpoch = 0;
  std::uint64_t expiryEpoch = 0;
  Digest snapshotSetRoot{};
  std::uint64_t snapshotTotalWeight = 0;
  std::uint8_t status = 0;
  bool operator==(const ProposalStateValue &) const = default;
};

struct GovernanceVoteStateValue {
  Digest proposalId{};
  Digest validatorId{};
  Digest voter{};
  std::uint8_t choice = 0;
  std::uint64_t weight = 0;
  bool operator==(const GovernanceVoteStateValue &) const = default;
};

struct StagedParameterChange {
  std::uint8_t parameterTag = 0;
  std::uint64_t newValue = 0;
  std::uint64_t activationEpoch = 0;
  bool operator==(const StagedParameterChange &) const = default;
};

struct ParameterStateValue {
  ParameterSet active;
  std::vector<StagedParameterChange> staged;
  bool operator==(const ParameterStateValue &) const = default;
};

struct TreasuryStateValue {
  std::uint64_t availableBalance = 0;
  std::uint64_t epochIndex = 0;
  std::uint64_t spentInEpoch = 0;
  std::vector<Digest> lotIds;
  bool operator==(const TreasuryStateValue &) const = default;
};

struct EvidenceRecordStateValue {
  Digest evidenceId{};
  std::uint8_t kind = 0;
  Digest offender{};
  std::uint64_t offenseHeight = 0;
  std::uint64_t inclusionHeight = 0;
  std::uint64_t burnedAmount = 0;
  std::int64_t jailUntilTime = 0;
  bool operator==(const EvidenceRecordStateValue &) const = default;
};

struct SupplySummaryStateValue {
  std::uint64_t initialSupply = 0;
  std::uint64_t issuedSupply = 0;
  std::uint64_t burnedSupply = 0;
  std::uint64_t circulatingSupply = 0;
  std::uint64_t stakedSupply = 0;
  std::uint64_t unbondingSupply = 0;
  std::uint64_t treasurySupply = 0;
  bool operator==(const SupplySummaryStateValue &) const = default;
};

struct ProposerPriorityEntry {
  Digest validatorId{};
  Int128 priority = 0;
  bool operator==(const ProposerPriorityEntry &) const = default;
};

struct ProposerScheduleStateValue {
  Digest setRoot{};
  std::uint64_t epoch = 0;
  std::uint64_t height = 0;
  std::uint64_t totalWeight = 0;
  std::vector<ProposerPriorityEntry> entries;
  bool operator==(const ProposerScheduleStateValue &) const = default;
};

struct LivenessCounterEntry {
  Digest validatorId{};
  std::uint64_t weight = 0;
  std::uint32_t signedHeights = 0;
  std::uint32_t observedHeights = 0;
  bool operator==(const LivenessCounterEntry &) const = default;
};

struct LivenessWindowStateValue {
  std::uint64_t epoch = 0;
  std::uint64_t windowStartHeight = 0;
  std::uint64_t lastObservedHeight = 0;
  Digest setRoot{};
  std::uint64_t totalWeight = 0;
  std::vector<LivenessCounterEntry> entries;
  bool operator==(const LivenessWindowStateValue &) const = default;
};

using StateValueVariant =
    std::variant<AccountStateValue, CoinLotStateValue, StakePositionStateValue,
                 ValidatorStateValue, EpochSetStateValue, ProposalStateValue,
                 GovernanceVoteStateValue, ParameterStateValue,
                 TreasuryStateValue, EvidenceRecordStateValue,
                 SupplySummaryStateValue, ProposerScheduleStateValue,
                 LivenessWindowStateValue>;

struct StateLeaf {
  std::uint8_t domain = 0;
  Digest key{};
  std::vector<unsigned char> valueBytes;
  StateValueVariant decodedValue;

  bool operator==(const StateLeaf &) const = default;
};

// --- Kind 13: STATE_SNAPSHOT ---
struct StateSnapshot {
  std::uint64_t height = 0;
  Digest headerId{};
  std::uint16_t protocolVersion = 1;
  Digest ruleSetHash{};
  Digest stateRoot{};
  std::vector<StateLeaf> stateLeaves;
  std::vector<QuorumCertificate> finalityPath;

  bool operator==(const StateSnapshot &) const = default;
};

// --- SignedPeerRecord and HandshakeTranscript ---
struct SignedPeerRecord {
  std::string chainId;
  Digest genesisHash{};
  Digest peerId{};
  PublicKeyBytes publicKey{};
  std::vector<std::string> endpoints;
  std::uint64_t sequence = 0;
  std::int64_t expiresAt = 0;
  SignatureBytes signature{};

  bool operator==(const SignedPeerRecord &) const = default;
};

struct HandshakeTranscript {
  std::string chainId;
  Digest genesisHash{};
  std::uint8_t role = 0;
  Digest helloHash{};
  Digest challengeHash{};
  Digest initiatorPeerId{};
  Digest responderPeerId{};
  PublicKeyBytes initiatorEphemeralKey{};
  PublicKeyBytes responderEphemeralKey{};
  Digest initiatorNonce{};
  Digest responderNonce{};
  Digest sessionKeyCommitment{};

  bool operator==(const HandshakeTranscript &) const = default;
};

// --- Network Message Payloads (Tags 1..21) ---
struct HelloMessage {
  Digest peerId{};
  PublicKeyBytes ephemeralKey{};
  Digest nonce{};
  std::uint32_t capabilities = 0;
  bool operator==(const HelloMessage &) const = default;
};

struct ChallengeMessage {
  Digest peerId{};
  PublicKeyBytes ephemeralKey{};
  Digest nonce{};
  Digest helloHash{};
  bool operator==(const ChallengeMessage &) const = default;
};

struct AuthMessage {
  Digest helloHash{};
  Digest challengeHash{};
  SignatureBytes transcriptSignature{};
  bool operator==(const AuthMessage &) const = default;
};

struct StatusMessage {
  std::uint64_t height = 0;
  Digest blockId{};
  Digest qcHash{};
  Digest setRoot{};
  std::uint16_t protocolVersion = 1;
  Digest ruleSetHash{};
  std::uint64_t nextActivationHeight = 0;
  std::uint16_t nextProtocolVersion = 1;
  Digest nextRuleSetHash{};
  std::vector<std::uint16_t> supportedVersions;
  bool operator==(const StatusMessage &) const = default;
};

struct TxInvMessage {
  std::vector<Digest> ids;
  bool operator==(const TxInvMessage &) const = default;
};

struct TxRequestMessage {
  std::uint64_t requestId = 0;
  std::vector<Digest> ids;
  bool operator==(const TxRequestMessage &) const = default;
};

struct TxBodyMessage {
  std::uint64_t requestId = 0;
  std::vector<Transaction> transactions;
  bool operator==(const TxBodyMessage &) const = default;
};

struct ProposalMessage {
  Proposal proposal;
  bool operator==(const ProposalMessage &) const = default;
};

struct VoteMessage {
  Vote vote;
  bool operator==(const VoteMessage &) const = default;
};

struct QcMessage {
  QuorumCertificate qc;
  bool operator==(const QcMessage &) const = default;
};

struct FinalizedMessage {
  FinalizedArtifact artifact;
  bool operator==(const FinalizedMessage &) const = default;
};

struct BlockRangeRequestMessage {
  std::uint64_t requestId = 0;
  std::uint64_t firstHeight = 0;
  std::uint8_t count = 0;
  bool operator==(const BlockRangeRequestMessage &) const = default;
};

struct BlockRangeResponseMessage {
  std::uint64_t requestId = 0;
  std::vector<FinalizedArtifact> artifacts;
  bool operator==(const BlockRangeResponseMessage &) const = default;
};

struct CheckpointMessage {
  std::uint64_t height = 0;
  Digest blockId{};
  std::uint16_t protocolVersion = 1;
  Digest ruleSetHash{};
  Digest stateRoot{};
  QuorumCertificate qc;
  bool operator==(const CheckpointMessage &) const = default;
};

struct EvidenceInvMessage {
  std::vector<Digest> ids;
  bool operator==(const EvidenceInvMessage &) const = default;
};

struct EvidenceBodyMessage {
  std::uint64_t requestId = 0;
  std::vector<Evidence> evidence;
  bool operator==(const EvidenceBodyMessage &) const = default;
};

struct SnapshotManifestMessage {
  std::uint64_t requestId = 0;
  std::uint64_t height = 0;
  Digest headerId{};
  std::uint16_t protocolVersion = 1;
  Digest ruleSetHash{};
  Digest stateRoot{};
  std::vector<Digest> chunkRoots;
  bool operator==(const SnapshotManifestMessage &) const = default;
};

struct SnapshotChunkMessage {
  std::uint64_t requestId = 0;
  std::uint32_t index = 0;
  std::vector<unsigned char> bytes;
  std::vector<Digest> proof;
  bool operator==(const SnapshotChunkMessage &) const = default;
};

struct PeerExchangeMessage {
  std::vector<SignedPeerRecord> peers;
  bool operator==(const PeerExchangeMessage &) const = default;
};

struct PingMessage {
  std::uint64_t nonce = 0;
  bool operator==(const PingMessage &) const = default;
};

struct PongMessage {
  std::uint64_t nonce = 0;
  bool operator==(const PongMessage &) const = default;
};

using NetworkMessageVariant =
    std::variant<HelloMessage, ChallengeMessage, AuthMessage, StatusMessage,
                 TxInvMessage, TxRequestMessage, TxBodyMessage, ProposalMessage,
                 VoteMessage, QcMessage, FinalizedMessage,
                 BlockRangeRequestMessage, BlockRangeResponseMessage,
                 CheckpointMessage, EvidenceInvMessage, EvidenceBodyMessage,
                 SnapshotManifestMessage, SnapshotChunkMessage,
                 PeerExchangeMessage, PingMessage, PongMessage>;

// --- Kind 14: NETWORK_ENVELOPE ---
struct NetworkEnvelope {
  std::string chainId;
  Digest genesisHash{};
  std::uint16_t type = 0;
  Digest senderId{};
  std::uint64_t sequence = 0;
  std::int64_t createdAt = 0;
  std::uint32_t ttlSeconds = 0;
  std::vector<unsigned char> payloadBytes;
  NetworkMessageVariant decodedPayload;
  Digest payloadHash{};
  SignatureBytes signature{};

  bool operator==(const NetworkEnvelope &) const = default;
};

using TopLevelObjectVariant =
    std::variant<Genesis, Transaction, Header, BlockBody, Receipt, Vote,
                 Proposal, QuorumCertificate, Evidence, ValidatorSet,
                 ParameterSet, FinalizedArtifact, StateSnapshot,
                 NetworkEnvelope>;

struct TopLevelObject {
  Kind kind = Kind::GENESIS;
  TopLevelObjectVariant object;

  bool operator==(const TopLevelObject &) const = default;
};

} // namespace v1

class V1CanonicalCodec {
public:
  using Digest = v1::Digest;
  using PublicKeyBytes = v1::PublicKeyBytes;
  using PrivateKeyBytes = v1::PrivateKeyBytes;
  using SignatureBytes = v1::SignatureBytes;
  using Int128 = v1::Int128;
  using Kind = v1::Kind;

  static constexpr std::size_t MAX_NETWORK_FRAME_BYTES = 5U * 1024U * 1024U;
  static constexpr std::size_t MAX_HANDSHAKE_ENVELOPE_BYTES = 4096U;
  static constexpr std::size_t MAX_SNAPSHOT_CHUNK_BYTES = 262144U;

  using ParameterSet = v1::ParameterSet;
  using ValidatorEntry = v1::ValidatorEntry;
  using ValidatorSet = v1::ValidatorSet;
  using GenesisLot = v1::GenesisLot;
  using GenesisStake = v1::GenesisStake;
  using IssuanceRange = v1::IssuanceRange;
  using Genesis = v1::Genesis;

  using ParameterChangeAction = v1::ParameterChangeAction;
  using TreasurySpendAction = v1::TreasurySpendAction;
  using TextAction = v1::TextAction;
  using ProtocolUpgradeAction = v1::ProtocolUpgradeAction;
  using UpgradeCancelAction = v1::UpgradeCancelAction;
  using GovernanceActionVariant = v1::GovernanceActionVariant;
  using GovernanceAction = v1::GovernanceAction;

  using TransferPayload = v1::TransferPayload;
  using BurnPayload = v1::BurnPayload;
  using StakeDepositPayload = v1::StakeDepositPayload;
  using StakeUnlockPayload = v1::StakeUnlockPayload;
  using StakeWithdrawPayload = v1::StakeWithdrawPayload;
  using StakeTopUpPayload = v1::StakeTopUpPayload;
  using ValidatorRegisterPayload = v1::ValidatorRegisterPayload;
  using ValidatorExitRequestPayload = v1::ValidatorExitRequestPayload;
  using ValidatorUnjailRequestPayload = v1::ValidatorUnjailRequestPayload;
  using ValidatorKeyRotatePayload = v1::ValidatorKeyRotatePayload;
  using GovernanceProposePayload = v1::GovernanceProposePayload;
  using GovernanceVotePayload = v1::GovernanceVotePayload;
  using GovernanceExecutePayload = v1::GovernanceExecutePayload;
  using TransactionPayloadVariant = v1::TransactionPayloadVariant;
  using Transaction = v1::Transaction;

  using Header = v1::Header;
  using EpochIssuanceRecord = v1::EpochIssuanceRecord;
  using ValidatorSetTransitionRecord = v1::ValidatorSetTransitionRecord;
  using ProposalDecisionRecord = v1::ProposalDecisionRecord;
  using ProposalExpireRecord = v1::ProposalExpireRecord;
  using ParameterActivationRecord = v1::ParameterActivationRecord;
  using ProtocolUpgradeScheduleRecord = v1::ProtocolUpgradeScheduleRecord;
  using ProtocolUpgradeCancelRecord = v1::ProtocolUpgradeCancelRecord;
  using ProposerPriorityTransitionRecord = v1::ProposerPriorityTransitionRecord;
  using LivenessWindowTransitionRecord = v1::LivenessWindowTransitionRecord;
  using InactivityJailTransitionRecord = v1::InactivityJailTransitionRecord;
  using SystemRecordVariant = v1::SystemRecordVariant;
  using SystemRecord = v1::SystemRecord;

  using Evidence = v1::Evidence;
  using BlockBody = v1::BlockBody;
  using Receipt = v1::Receipt;
  using Vote = v1::Vote;
  using QuorumCertificate = v1::QuorumCertificate;
  using Proposal = v1::Proposal;
  using FinalizedArtifact = v1::FinalizedArtifact;

  using AccountStateValue = v1::AccountStateValue;
  using CoinLotStateValue = v1::CoinLotStateValue;
  using StakePositionStateValue = v1::StakePositionStateValue;
  using ValidatorStateValue = v1::ValidatorStateValue;
  using EpochSetStateValue = v1::EpochSetStateValue;
  using ProposalStateValue = v1::ProposalStateValue;
  using GovernanceVoteStateValue = v1::GovernanceVoteStateValue;
  using StagedParameterChange = v1::StagedParameterChange;
  using ParameterStateValue = v1::ParameterStateValue;
  using TreasuryStateValue = v1::TreasuryStateValue;
  using EvidenceRecordStateValue = v1::EvidenceRecordStateValue;
  using SupplySummaryStateValue = v1::SupplySummaryStateValue;
  using ProposerPriorityEntry = v1::ProposerPriorityEntry;
  using ProposerScheduleStateValue = v1::ProposerScheduleStateValue;
  using LivenessCounterEntry = v1::LivenessCounterEntry;
  using LivenessWindowStateValue = v1::LivenessWindowStateValue;
  using StateValueVariant = v1::StateValueVariant;
  using StateLeaf = v1::StateLeaf;
  using StateSnapshot = v1::StateSnapshot;

  using SignedPeerRecord = v1::SignedPeerRecord;
  using HandshakeTranscript = v1::HandshakeTranscript;

  using HelloMessage = v1::HelloMessage;
  using ChallengeMessage = v1::ChallengeMessage;
  using AuthMessage = v1::AuthMessage;
  using StatusMessage = v1::StatusMessage;
  using TxInvMessage = v1::TxInvMessage;
  using TxRequestMessage = v1::TxRequestMessage;
  using TxBodyMessage = v1::TxBodyMessage;
  using ProposalMessage = v1::ProposalMessage;
  using VoteMessage = v1::VoteMessage;
  using QcMessage = v1::QcMessage;
  using FinalizedMessage = v1::FinalizedMessage;
  using BlockRangeRequestMessage = v1::BlockRangeRequestMessage;
  using BlockRangeResponseMessage = v1::BlockRangeResponseMessage;
  using CheckpointMessage = v1::CheckpointMessage;
  using EvidenceInvMessage = v1::EvidenceInvMessage;
  using EvidenceBodyMessage = v1::EvidenceBodyMessage;
  using SnapshotManifestMessage = v1::SnapshotManifestMessage;
  using SnapshotChunkMessage = v1::SnapshotChunkMessage;
  using PeerExchangeMessage = v1::PeerExchangeMessage;
  using PingMessage = v1::PingMessage;
  using PongMessage = v1::PongMessage;
  using NetworkMessageVariant = v1::NetworkMessageVariant;
  using NetworkEnvelope = v1::NetworkEnvelope;

  using TopLevelObjectVariant = v1::TopLevelObjectVariant;
  using TopLevelObject = v1::TopLevelObject;

  static Digest deriveAccountId(const PublicKeyBytes &publicKey);
  static Digest deriveValidatorId(const PublicKeyBytes &consensusKey);
  static Digest derivePeerId(const PublicKeyBytes &publicKey);

  static Digest hashGenesis(const Genesis &genesis);
  static Digest hashTransaction(const Transaction &tx);
  static Digest hashHeader(const Header &header);
  static Digest hashBlockBody(const BlockBody &body);
  static Digest hashReceipt(const Receipt &receipt);
  static Digest hashVote(const Vote &vote);
  static Digest hashProposal(const Proposal &proposal);
  static Digest hashQuorumCertificate(const QuorumCertificate &qc);
  static Digest hashEvidence(const Evidence &evidence);
  static Digest hashValidatorSet(const ValidatorSet &set);
  static Digest hashParameterSet(const ParameterSet &params);
  static Digest hashFinalizedArtifact(const FinalizedArtifact &artifact);
  static Digest hashStateSnapshot(const StateSnapshot &snapshot);
  static Digest hashNetworkEnvelope(const NetworkEnvelope &envelope);
  static Digest hashHandshakeEnvelope(const NetworkEnvelope &envelope);
  static Digest hashSystemRecord(const SystemRecord &record);
  static Digest hashStateLeaf(const StateLeaf &leaf);
  static Digest hashStateValue(const std::vector<unsigned char> &valueBytes);

  static PublicKeyBytes deriveEd25519PublicKey(const PrivateKeyBytes &seed);
  static SignatureBytes signDomainPreimage(
      std::string_view signDomain,
      const std::vector<unsigned char> &unsignedPreimage,
      const PrivateKeyBytes &privateKeySeed);
  static bool verifyDomainPreimage(
      std::string_view signDomain,
      const std::vector<unsigned char> &unsignedPreimage,
      const PublicKeyBytes &publicKey, const SignatureBytes &signature);

  static std::vector<unsigned char>
  encodeTransactionUnsignedPreimage(const Transaction &tx);
  static std::vector<unsigned char> encodeVoteUnsignedPreimage(const Vote &vote);
  static std::vector<unsigned char>
  encodeProposalUnsignedPreimage(const Proposal &proposal);
  static std::vector<unsigned char>
  encodeNetworkEnvelopeUnsignedPreimage(const NetworkEnvelope &envelope);
  static std::vector<unsigned char>
  encodeSignedPeerRecordUnsignedPreimage(const SignedPeerRecord &record);
  static std::vector<unsigned char>
  encodeHandshakeTranscript(const HandshakeTranscript &transcript);

  static bool verifyTransactionSignature(const Transaction &tx);
  static bool verifyVoteSignature(const Vote &vote,
                                  const PublicKeyBytes &consensusKey);
  static bool verifyProposalSignature(const Proposal &proposal,
                                      const PublicKeyBytes &consensusKey);
  static bool verifyNetworkEnvelopeSignature(const NetworkEnvelope &envelope,
                                             const PublicKeyBytes &peerKey);
  static bool verifySignedPeerRecord(const SignedPeerRecord &record);
  static bool verifyHandshakeAuth(const HandshakeTranscript &transcript,
                                  const AuthMessage &auth,
                                  const PublicKeyBytes &signerKey);

  static std::vector<unsigned char>
  encodeGovernanceAction(const GovernanceAction &action);
  static GovernanceAction
  decodeGovernanceAction(std::uint8_t kind,
                         const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeTransactionPayload(std::uint8_t type, std::uint64_t amount,
                           const TransactionPayloadVariant &payload);
  static TransactionPayloadVariant
  decodeTransactionPayload(std::uint8_t type, std::uint64_t amount,
                           const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeStateValue(std::uint8_t domain, const StateValueVariant &value);
  static StateValueVariant
  decodeStateValue(std::uint8_t domain, const Digest &key,
                   const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char> encodeStateLeaf(const StateLeaf &leaf);
  static StateLeaf decodeStateLeaf(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeSystemRecord(const SystemRecord &record);
  static SystemRecord
  decodeSystemRecord(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeSignedPeerRecord(const SignedPeerRecord &record);
  static SignedPeerRecord
  decodeSignedPeerRecord(const std::vector<unsigned char> &bytes);
  static HandshakeTranscript
  decodeHandshakeTranscript(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeNetworkPayload(std::uint16_t type,
                       const NetworkMessageVariant &payload);
  static NetworkMessageVariant
  decodeNetworkPayload(std::uint16_t type,
                       const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char>
  encodeNetworkFrame(const NetworkEnvelope &envelope);
  static NetworkEnvelope
  decodeNetworkFrame(const std::vector<unsigned char> &frameBytes);

  static std::vector<unsigned char>
  encodeParameterSetPayload(const ParameterSet &params);
  static ParameterSet
  decodeParameterSetPayload(const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char> encodeParameterSet(const ParameterSet &params);
  static ParameterSet decodeParameterSet(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeValidatorSetPayload(const ValidatorSet &set);
  static ValidatorSet
  decodeValidatorSetPayload(const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char> encodeValidatorSet(const ValidatorSet &set);
  static ValidatorSet decodeValidatorSet(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeGenesis(const Genesis &genesis);
  static Genesis decodeGenesis(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeTransaction(const Transaction &tx);
  static Transaction decodeTransaction(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeHeaderPayload(const Header &header);
  static Header decodeHeaderPayload(const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char> encodeHeader(const Header &header);
  static Header decodeHeader(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeBlockBodyPayload(const BlockBody &body);
  static BlockBody decodeBlockBodyPayload(const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char> encodeBlockBody(const BlockBody &body);
  static BlockBody decodeBlockBody(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeReceipt(const Receipt &receipt);
  static Receipt decodeReceipt(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeVote(const Vote &vote);
  static Vote decodeVote(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeQuorumCertificatePayload(const QuorumCertificate &qc);
  static QuorumCertificate
  decodeQuorumCertificatePayload(const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char>
  encodeQuorumCertificate(const QuorumCertificate &qc);
  static QuorumCertificate
  decodeQuorumCertificate(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeProposal(const Proposal &proposal);
  static Proposal decodeProposal(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char> encodeEvidence(const Evidence &evidence);
  static Evidence decodeEvidence(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeFinalizedArtifact(const FinalizedArtifact &artifact);
  static FinalizedArtifact
  decodeFinalizedArtifact(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeStateSnapshot(const StateSnapshot &snapshot);
  static StateSnapshot
  decodeStateSnapshot(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeNetworkEnvelope(const NetworkEnvelope &envelope);
  static NetworkEnvelope
  decodeNetworkEnvelope(const std::vector<unsigned char> &bytes);

  static std::vector<unsigned char>
  encodeTopLevel(const TopLevelObject &topLevel);
  static TopLevelObject
  decodeTopLevel(const std::vector<unsigned char> &bytes);

  enum class PipelineStage : std::uint8_t {
    PRODUCTION = 1,
    VOTING = 2,
    REPLAY = 3,
    IMPORT = 4,
    STORAGE = 5,
    SYNC = 6,
  };

  static bool verifyCanonicalObjectForStage(
      PipelineStage stage, const std::vector<unsigned char> &canonicalBytes,
      const ValidatorSet &activeValidators);
};

} // namespace nodo::serialization

#endif // NODO_SERIALIZATION_V1_CANONICAL_CODEC_HPP
