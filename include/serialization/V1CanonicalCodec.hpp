#ifndef NODO_SERIALIZATION_V1_CANONICAL_CODEC_HPP
#define NODO_SERIALIZATION_V1_CANONICAL_CODEC_HPP

#include "consensus/V1FixedFunctionPolicy.hpp"
#include "consensus/V1LivenessAccountability.hpp"
#include "consensus/V1WeightedProposerSchedule.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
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
  std::uint64_t epochLengthBlocks = 0;
  std::uint64_t targetBlockSeconds = 0;
  std::uint64_t minValidatorStake = 0;
  std::uint32_t maxTxBytes = 0;
  std::uint32_t maxBlockBytes = 0;
  std::uint64_t maxBlockUnits = 0;
  std::uint64_t maxTxUnits = 0;
  std::uint64_t feeBase = 0;
  std::uint64_t feePerUnit = 0;
  std::uint64_t minProposalDeposit = 0;
  std::uint64_t maxTreasurySpendPerEpoch = 0;
  std::uint64_t treasuryTimelockEpochs = 0;
  std::uint16_t maxWeightChurnBps = 0;
  std::uint64_t activationDelayEpochs = 0;
  std::uint64_t unbondingSeconds = 0;
  std::uint64_t evidenceMaxAgeSeconds = 0;
  std::uint64_t weakSubjectivitySeconds = 0;
  std::uint64_t maxFutureSkewSeconds = 0;
  std::uint16_t doubleVoteSlashBps = 0;
  std::uint16_t doubleProposalSlashBps = 0;
  std::uint64_t jailSeconds = 0;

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
struct SystemRecord {
  std::uint8_t tag = 0;
  Digest affectedId{};
  Digest previousValueHash{};
  std::vector<unsigned char> newValue;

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
// What a signer adds to the certificate's own network and tuple.
struct QcVote {
  Digest validatorId{};
  std::int64_t voteTime = 0;
  SignatureBytes signature{};

  bool operator==(const QcVote &) const = default;
};

struct QuorumCertificate {
  std::string chainId;
  Digest genesisHash{};
  std::uint64_t height = 0;
  std::uint64_t round = 0;
  std::uint8_t step = 0;
  std::optional<Digest> blockId;
  Digest setRoot{};
  std::vector<QcVote> votes;
  std::uint64_t totalWeight = 0;
  std::uint64_t signedWeight = 0;
  std::uint64_t requiredWeight = 0;

  bool operator==(const QuorumCertificate &) const = default;
};

// --- Kind 7: PROPOSAL ---
// The header keeps the round and proposer that created the value. `round` and
// `proposer` authorize it now and differ after a reproposal.
struct Proposal {
  Header header;
  BlockBody body;
  std::uint64_t round = 0;
  Digest proposer{};
  std::optional<QuorumCertificate> parentQc;
  std::optional<std::uint64_t> validRound;
  std::optional<QuorumCertificate> validPrevoteQc;
  SignatureBytes signature{};

  bool operator==(const Proposal &) const = default;
};

// --- Kind 15: SIGNED_PROPOSAL_HEADER ---
struct SignedProposalHeader {
  Header header;
  std::uint64_t round = 0;
  Digest proposer{};
  std::optional<std::uint64_t> validRound;
  Digest prevoteQcHash{};
  SignatureBytes signature{};

  bool operator==(const SignedProposalHeader &) const = default;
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
  std::uint64_t nonce = 0;
  std::uint64_t available = 0;
  PublicKeyBytes key{};
  bool operator==(const AccountStateValue &) const = default;
};

struct CoinLotStateValue {
  Digest originId{};
  Digest owner{};
  std::uint64_t amount = 0;
  std::uint64_t createdHeight = 0;
  std::uint8_t status = 0;
  std::int64_t unlockTime = 0;
  bool operator==(const CoinLotStateValue &) const = default;
};

struct StakeStateValue {
  Digest owner{};
  Digest validatorId{};
  std::vector<Digest> lockedLots;
  std::vector<Digest> unbondingLots;
  std::uint64_t eligibleEpoch = 0;
  std::uint64_t unlockAmount = 0;
  std::uint64_t unlockEpoch = 0;
  bool operator==(const StakeStateValue &) const = default;
};

struct ValidatorStateValue {
  Digest owner{};
  PublicKeyBytes consensusKey{};
  std::uint8_t status = 0;
  std::uint64_t activationEpoch = 0;
  std::uint64_t exitEpoch = 0;
  std::int64_t jailedUntil = 0;
  Digest positionId{};
  PublicKeyBytes pendingKey{};
  std::uint64_t rotationEpoch = 0;
  bool operator==(const ValidatorStateValue &) const = default;
};

struct ProposalStateValue {
  std::uint8_t kind = 0;
  std::vector<unsigned char> actionBytes;
  GovernanceAction decodedAction;
  Digest depositLotId{};
  std::uint64_t openEpoch = 0;
  std::uint64_t closeEpoch = 0;
  std::uint64_t expiryEpoch = 0;
  std::uint8_t decision = 0;
  bool operator==(const ProposalStateValue &) const = default;
};

struct GovernanceVoteStateValue {
  std::uint8_t choice = 0;
  std::uint64_t snapshotWeight = 0;
  bool operator==(const GovernanceVoteStateValue &) const = default;
};

struct TreasuryExecutionStateValue {
  Digest recipient{};
  std::uint64_t amount = 0;
  std::uint64_t executionEpoch = 0;
  bool operator==(const TreasuryExecutionStateValue &) const = default;
};

struct SupplyStateValue {
  std::uint64_t genesis = 0;
  std::uint64_t minted = 0;
  std::uint64_t burned = 0;
  std::uint64_t slashedBurned = 0;
  bool operator==(const SupplyStateValue &) const = default;
};

struct ParameterScheduleStateValue {
  ParameterSet parameters;
  bool operator==(const ParameterScheduleStateValue &) const = default;
};

struct EvidenceStateValue {
  std::uint64_t inclusionHeight = 0;
  Digest offender{};
  std::uint64_t slash = 0;
  bool operator==(const EvidenceStateValue &) const = default;
};

struct UpgradeScheduleStateValue {
  std::uint16_t fromVersion = 0;
  std::uint16_t toVersion = 0;
  Digest previousRulesHash{};
  Digest nextRulesHash{};
  Digest ruleBundleHash{};
  Digest vectorsHash{};
  Digest migrationHash{};
  std::uint8_t status = 0;
  bool operator==(const UpgradeScheduleStateValue &) const = default;
};

struct ProposerPriorityEntry {
  Digest validatorId{};
  Int128 priority = 0;
  bool operator==(const ProposerPriorityEntry &) const = default;
};

struct ProposerScheduleStateValue {
  Digest setRoot{};
  std::uint64_t lastFinalizedHeight = 0;
  std::uint64_t totalWeight = 0;
  std::vector<ProposerPriorityEntry> entries;
  bool operator==(const ProposerScheduleStateValue &) const = default;
};

struct LivenessCounterEntry {
  Digest validatorId{};
  std::uint64_t weight = 0;
  std::uint64_t signedHeights = 0;
  bool operator==(const LivenessCounterEntry &) const = default;
};

struct LivenessWindowStateValue {
  Digest setRoot{};
  std::uint64_t lastFinalizedHeight = 0;
  std::uint64_t epoch = 0;
  std::uint64_t observedHeights = 0;
  std::uint64_t totalWeight = 0;
  std::vector<LivenessCounterEntry> entries;
  bool operator==(const LivenessWindowStateValue &) const = default;
};

using StateValueVariant =
    std::variant<AccountStateValue, CoinLotStateValue, StakeStateValue,
                 ValidatorStateValue, ProposalStateValue,
                 GovernanceVoteStateValue, TreasuryExecutionStateValue,
                 SupplyStateValue, ParameterScheduleStateValue,
                 EvidenceStateValue, UpgradeScheduleStateValue,
                 ProposerScheduleStateValue, LivenessWindowStateValue>;

struct StateLeaf {
  std::uint8_t domain = 0;
  std::vector<unsigned char> key;
  std::vector<unsigned char> valueBytes;
  StateValueVariant decodedValue;

  bool operator==(const StateLeaf &) const = default;
};

// --- Kind 13: STATE_SNAPSHOT ---
// One page of the state that `header` commits to. V1SnapshotReader checks that
// a sequence of pages is complete.
struct StateSnapshot {
  Header header;
  std::uint32_t leafCount = 0;
  std::uint32_t firstIndex = 0;
  std::vector<StateLeaf> leaves;
  std::vector<Digest> rangeProof;

  bool operator==(const StateSnapshot &) const = default;
};

// --- SignedPeerRecord and HandshakeTranscript ---
struct SignedPeerRecord {
  std::string chainId;
  Digest genesisHash{};
  Digest peerId{};
  std::string endpoint;
  PublicKeyBytes publicKey{};
  std::int64_t expiresAt = 0;
  SignatureBytes signature{};

  bool operator==(const SignedPeerRecord &) const = default;
};

struct HandshakeTranscript {
  std::string chainId;
  Digest genesisHash{};
  std::vector<unsigned char> initiatorHello;
  std::vector<unsigned char> responderChallenge;
  Digest sessionKeysHash{};
  std::uint8_t role = 0;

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
  Header header;
  ValidatorSet validators; // Frozen set of the header's own height.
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
  Header header;
  std::uint32_t leafCount = 0;
  std::uint32_t pageCount = 0;
  bool operator==(const SnapshotManifestMessage &) const = default;
};

struct SnapshotChunkMessage {
  std::uint64_t requestId = 0;
  std::uint32_t index = 0;
  StateSnapshot page;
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
                 NetworkEnvelope, SignedProposalHeader>;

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
  using SignedProposalHeader = v1::SignedProposalHeader;

  static constexpr std::size_t MAX_NETWORK_FRAME_BYTES = 5U * 1024U * 1024U;
  static constexpr std::size_t MAX_HANDSHAKE_ENVELOPE_BYTES = 4096U;
  // Framed leaves of a page that holds more than one leaf.
  static constexpr std::size_t MAX_SNAPSHOT_PAGE_LEAF_BYTES = 262144U;
  // Largest set that fits kind 10. A QC signed by all of it fits kind 8.
  static constexpr std::size_t MAX_VALIDATORS = 9619U;
  static_assert(MAX_VALIDATORS ==
                    consensus::V1WeightedProposerSchedule::kMaxValidators &&
                MAX_VALIDATORS ==
                    consensus::V1LivenessAccountability::kMaxValidators);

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
  using SystemRecord = v1::SystemRecord;

  using Evidence = v1::Evidence;
  using BlockBody = v1::BlockBody;
  using Receipt = v1::Receipt;
  using Vote = v1::Vote;
  using QcVote = v1::QcVote;
  using QuorumCertificate = v1::QuorumCertificate;
  using Proposal = v1::Proposal;
  using FinalizedArtifact = v1::FinalizedArtifact;

  using AccountStateValue = v1::AccountStateValue;
  using CoinLotStateValue = v1::CoinLotStateValue;
  using StakeStateValue = v1::StakeStateValue;
  using ValidatorStateValue = v1::ValidatorStateValue;
  using ProposalStateValue = v1::ProposalStateValue;
  using GovernanceVoteStateValue = v1::GovernanceVoteStateValue;
  using TreasuryExecutionStateValue = v1::TreasuryExecutionStateValue;
  using SupplyStateValue = v1::SupplyStateValue;
  using ParameterScheduleStateValue = v1::ParameterScheduleStateValue;
  using EvidenceStateValue = v1::EvidenceStateValue;
  using UpgradeScheduleStateValue = v1::UpgradeScheduleStateValue;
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
  // The validator ID is derived once and survives consensus-key rotations.
  static Digest deriveValidatorId(const PublicKeyBytes &registrationKey);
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
  // Key-only overloads bind an unrotated registration key. For historical
  // verification use the entry from the authenticated set at that height.
  static bool verifyVoteSignature(const Vote &vote,
                                  const PublicKeyBytes &registrationKey);
  static bool verifyVoteSignature(const Vote &vote, const ValidatorEntry &signer);
  // A single proposer key authenticates only a detached commitment.
  // Admission first anchors the header and parent in finalized history,
  // then verifies the optional PREVOTE against the set of this height.
  static bool verifyProposalPrevote(const Proposal &proposal,
                                    const ValidatorSet &validators);
  static bool verifySignedProposalHeader(const SignedProposalHeader &header,
                                         const PublicKeyBytes &registrationKey);
  static bool verifySignedProposalHeader(const SignedProposalHeader &header,
                                         const ValidatorEntry &signer);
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
  decodeStateValue(std::uint8_t domain,
                   const std::vector<unsigned char> &key,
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
  // Preview one replacement against the last scheduled row, including
  // earlier reservations in this block. Timing and authorization are external.
  static ParameterSet applyParameterChange(const ParameterSet &lastScheduled,
                                           const ParameterChangeAction &change);

  // Return the complete canonical byte count under the active parameter row.
  // A producer can reject oversized inputs before execution. It must still
  // check the executed body, including all mandatory records and receipts.
  static std::uint32_t validateBlockInputCapacity(const ParameterSet &parameters,
                                                   const BlockBody &body);

  // For a locally executed candidate, before a final QC exists. Execution
  // supplies created lot counts per user and the larger active-set size.
  // Throws if the canonical bytes, receipt meter or aggregate limits disagree.
  static std::uint64_t validateBlockCapacity(
      const ParameterSet &parameters, const BlockBody &body,
      const std::vector<Receipt> &receipts, std::uint32_t accountedValidators,
      std::span<const std::uint32_t> newLots);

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

  // The complete kind 6 object that a certificate entry stands for.
  static Vote certificateVote(const QuorumCertificate &qc, const QcVote &entry);
  // Set root, weights and every signature against one authenticated set.
  static bool verifyQuorumCertificate(const QuorumCertificate &qc,
                                      const ValidatorSet &validators);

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
  // Canonical fields only. The body and certificates are not yet bound to the
  // header, so admission can report those failures in protocol order.
  static Proposal decodeProposalFields(const std::vector<unsigned char> &bytes);
  static SignedProposalHeader signedProposalHeader(const Proposal &proposal);
  static std::vector<unsigned char>
  encodeSignedProposalHeader(const SignedProposalHeader &header);
  static SignedProposalHeader
  decodeSignedProposalHeader(const std::vector<unsigned char> &bytes);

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

  // Returns the authenticated frozen set of a height, or null if it is
  // unknown. Parent certificates and evidence are older than their container,
  // so no single set can stand in for this history: across an epoch boundary
  // it would let new members certify the parent.
  using ValidatorSetAt = std::function<const ValidatorSet *(std::uint64_t)>;

  // Checks only syntax and signatures. Even a successful result conveys
  // no chain authority. Node admission requires V1ValidationContext.
  static bool verifyObjectSignatures(
      const std::vector<unsigned char> &canonicalBytes,
      const ValidatorSetAt &validatorsAt,
      const PublicKeyBytes *authenticatedPeerKey = nullptr);
};

} // namespace nodo::serialization

#endif // NODO_SERIALIZATION_V1_CANONICAL_CODEC_HPP
