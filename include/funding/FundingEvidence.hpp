#ifndef NODO_FUNDING_FUNDING_EVIDENCE_HPP
#define NODO_FUNDING_FUNDING_EVIDENCE_HPP

#include "crypto/Hash256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

/*
 * Genesis and funding evidence codecs (roadmap 2.15,
 * docs/spec/funding-evidence.md).
 *
 * These records belong to the isolated successor profile only. Their prefix
 * version 0x5101 is rejected by the V1, development and protection decoders,
 * and their FUND/ domains are absent from every other signing registry. No
 * node service, peer message or block producer reads them. A decoded record
 * is evidence for the books in FundingVerifier.hpp, never an allocation.
 */
namespace nodo::funding {

using Bytes = std::vector<std::uint8_t>;
using Bytes32 = crypto::Hash256;
using Signature = std::array<std::uint8_t, 64>;

inline constexpr std::uint16_t kFundingVersion = 0x5101;

enum class Kind : std::uint16_t {
  TERMS = 1,
  OPERATOR = 2,
  MANIFEST = 3,
  GENESIS = 4,
  CLOCK = 5,
  COVERAGE = 6,
  RELEASE = 7,
  RESERVATION = 8,
  DEBIT = 9,
  SLASH = 10
};

// The 1.19 reference profile in raw units and seconds.
struct Reference {
  static constexpr std::uint64_t kSupply = 2'400'000'000'000'000;
  static constexpr std::uint32_t kCadence = 5;
  static constexpr std::uint64_t kEpochLength = 17'280;
  static constexpr std::uint64_t kMinimumStake = 1'000'000'000'000;
  static constexpr std::uint16_t kOperators = 24;
  static constexpr std::uint64_t kStakePerOperator = 4'990'000'000'000;
  static constexpr std::uint64_t kLiquidPerOperator = 10'000'000'000;
  static constexpr std::uint64_t kProtectionReserve = 1'200'000'000'000'000;
  static constexpr std::uint64_t kValidatorReserve = 960'000'000'000'000;
  static constexpr std::uint64_t kCreatorGrant = 120'000'000'000'000;
  static constexpr std::uint64_t kLockSeconds = 126'144'000;
  static constexpr std::uint16_t kInstallments = 7'300;
  static constexpr std::uint32_t kDaySeconds = 86'400;
  static constexpr std::uint32_t kYearSeconds = 31'536'000;
  static constexpr std::uint64_t kTreasuryCap = 7'200'000'000'000;
  static constexpr std::size_t kLots = 3 + 2 * kOperators;
};

// Every malformed, oversized, noncanonical or unknown input.
class CodecError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

// Context of the records signed before genesis.
struct PreGenesis {
  std::string chainId;
  std::int64_t genesisTime = 0;
  Bytes32 ruleHash;
  bool operator==(const PreGenesis &) const = default;
};

// Context of every record after genesis.
struct PostGenesis {
  std::string chainId;
  Bytes32 genesisHash;
  Bytes32 ruleHash;
  bool operator==(const PostGenesis &) const = default;
};

struct Terms {
  PreGenesis pre;
  std::uint16_t protocolVersion = 1;
  std::uint32_t cadence = Reference::kCadence;
  std::uint64_t epochLength = Reference::kEpochLength;
  std::uint64_t minimumStake = Reference::kMinimumStake;
  std::uint16_t operators = Reference::kOperators;
  std::uint64_t stakePerOperator = Reference::kStakePerOperator;
  std::uint64_t liquidPerOperator = Reference::kLiquidPerOperator;
  std::uint64_t protectionReserve = Reference::kProtectionReserve;
  std::uint64_t validatorReserve = Reference::kValidatorReserve;
  std::uint64_t creatorGrant = Reference::kCreatorGrant;
  std::uint64_t lockSeconds = Reference::kLockSeconds;
  std::uint16_t installments = Reference::kInstallments;
  std::uint32_t daySeconds = Reference::kDaySeconds;
  std::uint32_t yearSeconds = Reference::kYearSeconds;
  std::uint64_t treasuryCap = Reference::kTreasuryCap;
  Bytes32 creatorKey;
  Bytes32 creatorBeneficiary;
  Bytes32 reviewRoot;
  bool operator==(const Terms &) const = default;
};

struct Operator {
  PreGenesis pre;
  Bytes32 termsDigest;
  Bytes32 ownerKey;
  Bytes32 consensusKey;
  Bytes32 operatingAccount;
  Bytes32 payoutAccount;
  Bytes32 control;
  Signature ownerSignature{};
  Signature possessionSignature{};
  bool operator==(const Operator &) const = default;
};

// Restriction 1 service reserve, 2 creator schedule, 3 bootstrap schedule,
// 4 none. Origins 1 protection, 2 validator, 3 creator, 4 stake, 5 operating.
struct Lot {
  Bytes32 lotId;
  std::uint8_t origin = 0;
  std::uint64_t amount = 0;
  Bytes32 owner;
  Bytes32 validatorId;
  std::uint8_t restriction = 0;
  bool operator==(const Lot &) const = default;
};

struct Manifest {
  PreGenesis pre;
  Terms terms;
  std::vector<Operator> operators;
  std::vector<Lot> lots;
  bool operator==(const Manifest &) const = default;
};

struct Genesis {
  Manifest manifest;
  Signature creatorSignature{};
  bool operator==(const Genesis &) const = default;
};

struct Clock {
  PostGenesis post;
  std::uint64_t height = 0;
  std::int64_t time = 0;
  std::uint64_t progress = 0;
  std::uint64_t lastDay = 0;
  std::uint16_t paid = 0;
  std::uint64_t released = 0;
  bool operator==(const Clock &) const = default;
};

struct Coverage {
  PostGenesis post;
  std::uint64_t height = 0;
  std::uint64_t day = 0;
  std::uint16_t installment = 0;
  std::uint64_t nextTotal = 0;
  std::uint64_t previousEpoch = 0;
  std::uint64_t previousWeight = 0;
  std::uint64_t currentEpoch = 0;
  std::uint64_t currentWeight = 0;
  Bytes32 previousRoot;
  Bytes32 currentRoot;
  std::uint8_t covered = 0;
  bool operator==(const Coverage &) const = default;
};

// Kind 1 creator installment, 2 bootstrap withdrawal.
struct Release {
  PostGenesis post;
  std::uint8_t releaseKind = 0;
  std::uint64_t height = 0;
  Bytes32 sourceLot;
  std::uint64_t index = 0;
  std::uint64_t amount = 0;
  Bytes32 beneficiary;
  Bytes32 newLot;
  Bytes32 evidence;
  bool operator==(const Release &) const = default;
};

// Category 1 protection, 2 validator service, 3 treasury. The height is the
// transition that reserves; for a validator duty it fixes the epoch.
struct Reservation {
  PostGenesis post;
  std::uint8_t category = 0;
  std::uint64_t height = 0;
  std::uint32_t year = 0;
  std::uint32_t first = 0;
  std::uint32_t last = 0;
  std::uint64_t amount = 0;
  Bytes32 authorization;
  bool operator==(const Reservation &) const = default;
};

struct Source {
  Bytes32 authorization;
  std::uint64_t amount = 0;
  bool operator==(const Source &) const = default;
};

struct Debit {
  PostGenesis post;
  std::uint8_t category = 0;
  Bytes32 credit;
  std::uint64_t height = 0;
  std::uint64_t payment = 0;
  std::uint64_t remaining = 0;
  std::uint64_t reserveDebit = 0;
  std::uint64_t mint = 0;
  std::vector<Source> sources;
  Bytes32 lot;
  bool operator==(const Debit &) const = default;
};

// A verified penalty against a founding stake lot (roadmap 3.22). It burns
// restricted principal once; the evidence ID is consumed.
struct Slash {
  PostGenesis post;
  std::uint64_t height = 0;
  Bytes32 lot;
  std::uint64_t amount = 0;
  Bytes32 evidence;
  bool operator==(const Slash &) const = default;
};

using Record = std::variant<Terms, Operator, Manifest, Genesis, Clock, Coverage, Release,
                            Reservation, Debit, Slash>;

Kind kindOf(const Record &record);

struct Decoded {
  Record record;
  Bytes bytes;
  Bytes32 id;
  Kind kind() const { return kindOf(record); }
};

class FundingEvidenceCodec {
public:
  static std::size_t maxBytes(Kind kind);
  static std::string_view name(Kind kind);

  // Strict decoding and intrinsic checks. Throws CodecError.
  static Decoded decode(std::span<const std::uint8_t> bytes);
  // Canonical bytes. Throws CodecError for a record its decoder would refuse.
  static Bytes encode(const Record &record);
  static Bytes32 recordId(std::span<const std::uint8_t> bytes);

  // Signed bytes of an operator record: everything before its signatures.
  static Bytes operatorPreimage(const Operator &record);
  static Bytes32 termsDigest(std::span<const std::uint8_t> termsBytes);
  static Bytes32 manifestDigest(std::span<const std::uint8_t> manifestBytes);
  static Bytes32 account(const Bytes32 &publicKey);
  static Bytes32 validatorId(const Bytes32 &ownerKey);
  static Bytes32 lotId(const PreGenesis &pre, std::uint8_t origin, const Bytes32 &owner,
                       const Bytes32 &validatorId);
  // The 51 lots fixed by the terms and the operators in their listed order.
  static std::vector<Lot> deriveLots(const PreGenesis &pre, const Terms &terms,
                                     const std::vector<Operator> &operators);
  static Bytes32 reviewRoot(std::vector<std::pair<Bytes32, Bytes32>> review,
                            const Bytes32 &creatorControl);
  static Bytes32 releaseLot(const Bytes32 &genesis, const Bytes32 &source, std::uint8_t kind,
                            std::uint64_t index);
  static Bytes32 authorization(const PostGenesis &post, std::uint8_t category,
                               std::uint32_t year, std::uint32_t first, std::uint32_t last);
  static Bytes32 paymentLot(const Bytes32 &genesis, const Bytes32 &credit,
                            std::uint8_t category, std::uint64_t height);
  // Source of validator debits per epoch and year, and of treasury debits
  // per year (epoch zero).
  static Bytes32 aggregate(const PostGenesis &post, std::uint8_t category, std::uint64_t epoch,
                           std::uint32_t year);

  static std::uint64_t day(std::uint64_t progress);
  static std::uint64_t limit(std::uint64_t principal, std::uint64_t installments);
  static std::uint64_t annualCeiling(std::uint8_t category, std::uint32_t year);
  static std::uint64_t window(std::uint8_t category, std::uint32_t year, std::uint32_t first,
                              std::uint32_t last);

  // Ed25519 over H(domain, preimage) under the three FUND/SIGN/ domains only.
  static Signature sign(std::string_view domain, std::span<const std::uint8_t> preimage,
                        const std::array<std::uint8_t, 32> &seed);
  static bool verify(std::string_view domain, std::span<const std::uint8_t> preimage,
                     const Bytes32 &publicKey, const Signature &signature);
  static Bytes32 publicKey(const std::array<std::uint8_t, 32> &seed);
  static bool isSigningDomain(std::string_view domain);
};

} // namespace nodo::funding

#endif
