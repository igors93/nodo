#ifndef NODO_PROTECTION_PROTECTION_EVIDENCE_HPP
#define NODO_PROTECTION_PROTECTION_EVIDENCE_HPP

#include "crypto/Hash256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

/*
 * Successor protection evidence codecs (roadmap 2.14,
 * docs/spec/protection-evidence.md).
 *
 * These records belong to the isolated successor profile only. Their prefix
 * versions 0x5001 and 0x5002 are rejected by the V1 and development decoders,
 * and their PROT/ domains are absent from both signing registries. No node
 * service, peer message or block producer reads them. A decoded credit is
 * evidence of an entitlement, never a payment.
 */
namespace nodo::protection {

using Bytes = std::vector<std::uint8_t>;
using Bytes32 = crypto::Hash256;
using Signature = std::array<std::uint8_t, 64>;

inline constexpr std::uint16_t kProfile1 = 0x5001;
inline constexpr std::uint16_t kProfile2 = 0x5002;

enum class Kind : std::uint16_t {
  ENROLLMENT = 1,
  SESSION_REQUEST = 2,
  SESSION_START = 3,
  SESSION_STOP = 4,
  ASSIGNMENT = 5,
  CHALLENGE = 6,
  SEAL = 7,
  DELIVERY = 8,
  COVERAGE = 9,
  DISPUTE = 10,
  OUTCOME = 11,
  SUMMARY = 12,
  CREDIT = 13,
  PAUSE = 14,
  PACKAGE = 15,
  BINDING = 16,
  HANDOVER = 17,
  RECOVERY = 18
};

enum class Service : std::uint8_t {
  CUSTODY = 1,
  REPAIR = 2,
  AUDIT = 3,
  EXECUTION = 4,
  SAMPLE = 5
};

// Every malformed, oversized, noncanonical or unknown input.
class CodecError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

struct Anchor {
  std::uint64_t height = 0;
  Bytes32 id;
  bool operator==(const Anchor &) const = default;
};

struct Need {
  std::uint8_t klass = 0; // 1 custody, 2 repair, 3 transition, 4 publication
  Bytes32 object;
  std::uint32_t position = 0;
  std::uint64_t height = 0; // repair deficit or transition height
  std::uint64_t generation = 0;
  bool operator==(const Need &) const = default;
};

struct Encoding {
  std::uint16_t dataShards = 0;
  std::uint16_t totalShards = 0;
  std::uint32_t shardBytes = 0;
  std::uint64_t originalLength = 0;
  Bytes32 object;
  Bytes32 shardRoot;
  bool operator==(const Encoding &) const = default;
};

struct Component {
  std::uint64_t first = 0;
  std::uint64_t last = 0;
  Bytes32 opening;
  Bytes32 closing;
  Bytes32 work;
  bool operator==(const Component &) const = default;
};

// Version 1 public inputs. Fields outside the kind stay at their defaults.
struct PublicInputs {
  std::uint8_t kind = 0; // 1 replay, 2 execution, 3 fragment, 4 sampling, 5 custody
  std::uint64_t first = 0;
  std::uint64_t last = 0;
  Bytes32 header;
  Bytes32 opening;
  Bytes32 closing;
  Bytes32 rules;
  Bytes32 inputs;
  Bytes32 program;
  std::vector<Component> components;
  Encoding encoding;
  Bytes32 destination;
  std::uint32_t position = 0;
  std::vector<std::uint16_t> indices;
  std::uint8_t sampleCount = 0;
  std::uint64_t objectBytes = 0;
  std::uint32_t pieceBytes = 0;
  std::uint8_t pieceCount = 0;
  Bytes32 bond;
  std::uint64_t lastRecoverySlot = 0;
  bool operator==(const PublicInputs &) const = default;
};

struct Binding {
  Bytes32 program;
  std::uint32_t version = 0;
  Bytes32 dependencies;
  bool operator==(const Binding &) const = default;
};

struct Evidence {
  Bytes32 inputsDigest;
  Bytes32 program;
  Bytes32 output;
  std::vector<std::uint32_t> selection;
  Bytes proof;
  bool operator==(const Evidence &) const = default;
};

struct Enrollment {
  Anchor anchor;
  Bytes32 beneficiaryKey;
  Bytes32 workKey;
  std::uint64_t sequence = 0;
  std::int64_t expiry = 0;
  Signature beneficiarySignature{};
  Signature workSignature{};
  bool operator==(const Enrollment &) const = default;
};

struct SessionRequest {
  Anchor anchor;
  Bytes32 enrollment;
  Bytes32 beneficiary;
  Bytes32 workKey;
  std::uint64_t sequence = 0;
  std::uint8_t requestKind = 0; // 1 NEW, 2 RENEWAL
  Bytes32 session;
  std::uint64_t cycle = 0;
  std::uint8_t serviceMask = 0;
  std::uint8_t sizeClass = 0;
  std::uint8_t maxJobs = 0;
  Signature signature{};
  bool operator==(const SessionRequest &) const = default;
};

struct SessionStart {
  Bytes32 request;
  Bytes32 session;
  Bytes32 beneficiary;
  Bytes32 workKey;
  std::uint64_t cycle = 0;
  std::int64_t cycleStart = 0;
  std::uint64_t firstSlot = 0;
  bool operator==(const SessionStart &) const = default;
};

struct SessionStop {
  Anchor anchor;
  Bytes32 session;
  Bytes32 beneficiary;
  std::uint8_t role = 0; // 1 BENEFICIARY, 2 WORKER
  Bytes32 signer;
  Signature signature{};
  bool operator==(const SessionStop &) const = default;
};

struct Assignment {
  Need need;
  std::uint8_t service = 0;
  Bytes32 program;
  PublicInputs inputs;
  std::uint32_t round = 0; // profile 2
  std::uint8_t attempt = 0;
  Bytes32 beneficiary;
  Bytes32 workKey;
  Bytes32 session;
  std::uint64_t cycle = 0;
  std::uint64_t slot = 0;
  std::uint64_t trigger = 0;
  std::uint64_t originalTrigger = 0; // profile 2, equal to trigger in profile 1
  std::uint32_t weight = 0;
  std::uint8_t lane = 0;
  std::uint32_t maxInputBytes = 0;
  std::uint32_t maxVerifyUnits = 0;
  Binding verifier;                // profile 2
  std::optional<Binding> fallback; // profile 2
  Bytes32 checker;                 // profile 2
  bool operator==(const Assignment &) const = default;
};

struct Challenge {
  Bytes32 assignment;
  std::uint64_t openingHeight = 0;
  Bytes32 openingId;
  std::int64_t openingTime = 0;
  Bytes32 generator;
  bool operator==(const Challenge &) const = default;
};

struct Seal {
  Bytes32 assignment;
  Bytes32 challenge;
  Bytes32 beneficiary;
  Bytes32 workKey;
  Bytes32 session;
  std::uint64_t cycle = 0;
  std::uint64_t slot = 0;
  Bytes32 answer;
  Bytes32 output;
  Signature signature{};
  bool operator==(const Seal &) const = default;
};

struct Delivery {
  Bytes32 assignment;
  Bytes32 seal;
  Bytes32 beneficiary;
  Bytes32 workKey;
  Bytes32 session;
  std::uint64_t cycle = 0;
  std::uint64_t slot = 0;
  Evidence evidence;
  Signature signature{};
  bool operator==(const Delivery &) const = default;
};

struct Coverage {
  Bytes32 assignment;
  Bytes32 delivery;
  std::uint64_t slot = 0;
  Bytes32 checker;
  std::uint8_t path = 1;  // profile 2: 1 PRIMARY, 2 FALLBACK
  Bytes32 verifierHash;   // profile 1
  Binding verifier;       // profile 2
  std::uint8_t result = 0; // 1 CONFIRMED, 2 UNVERIFIABLE
  Bytes32 checkedOutput;
  Signature signature{};
  bool operator==(const Coverage &) const = default;
};

struct Dispute {
  Bytes32 assignment;
  Bytes32 delivery;
  Bytes32 disputant;
  std::uint8_t contradiction = 0;
  Bytes counterevidence;
  Signature signature{};
  bool operator==(const Dispute &) const = default;
};

struct Outcome {
  Bytes32 assignment;
  std::uint64_t slot = 0;
  std::uint8_t disposition = 0;
  std::uint8_t cause = 0;
  std::uint32_t weight = 0;
  std::optional<Bytes32> refutation;
  bool operator==(const Outcome &) const = default;
};

struct Summary {
  std::uint64_t slot = 0;
  std::uint64_t budget = 0;
  std::uint64_t target = 0;
  std::uint64_t accepted = 0;
  std::uint64_t released = 0;
  std::optional<std::uint64_t> qualified;
  Bytes32 outcomeRoot;
  bool operator==(const Summary &) const = default;
};

struct Credit {
  std::uint64_t slot = 0;
  Bytes32 beneficiary;
  Bytes32 session;
  std::uint64_t cycle = 0;
  std::uint8_t phase = 0; // 1 BASE, 2 SUPPLEMENT, 3 COMBINED
  std::uint64_t readiness = 0;
  std::uint64_t base = 0;
  std::uint64_t extra = 0;
  bool operator==(const Credit &) const = default;
};

struct Approval {
  Bytes32 validator;
  Signature signature{};
  bool operator==(const Approval &) const = default;
};

struct Pause {
  std::uint8_t service = 0;
  Binding verifier;
  Bytes32 evidence;
  std::uint8_t reason = 0;
  std::uint64_t parentHeight = 0;
  Bytes32 parentId;
  std::uint64_t registrySequence = 0;
  std::uint64_t effectiveHeight = 0;
  std::vector<Approval> approvals;
  bool operator==(const Pause &) const = default;
};

struct PackageFile {
  std::string path;
  std::uint64_t length = 0;
  Bytes32 digest;
  bool operator==(const PackageFile &) const = default;
};

struct Package {
  std::uint16_t format = 0;
  std::uint8_t packageKind = 0;
  std::uint64_t totalBytes = 0;
  std::uint32_t chunkCount = 0;
  Bytes32 chunkRoot;
  std::vector<PackageFile> files;
  std::vector<Bytes32> dependencies;
  bool operator==(const Package &) const = default;
};

struct PackageBinding {
  std::uint16_t protocolVersion = 0;
  std::uint8_t event = 0;
  std::uint64_t eventHeight = 0;
  Bytes32 eventId;
  Bytes32 package;
  Bytes32 decisionEvidence;
  bool operator==(const PackageBinding &) const = default;
};

struct Handover {
  Anchor anchor;
  std::uint8_t objectClass = 0;
  Bytes32 object;
  std::uint32_t position = 0;
  Bytes32 fromOperator;
  Bytes32 fromKey;
  Bytes32 toOperator;
  Bytes32 toKey;
  Bytes32 toBond;
  Bytes32 recovery;
  Signature fromSignature{};
  Signature toSignature{};
  bool operator==(const Handover &) const = default;
};

struct Recovery {
  Anchor anchor;
  std::uint8_t objectClass = 0;
  Bytes32 object;
  std::uint32_t position = 0;
  Bytes32 provider;
  Bytes32 checkerOperator;
  Bytes32 checker;
  Bytes32 challenge;
  std::uint64_t fetchedBytes = 0;
  Bytes32 fetchedRoot;
  std::uint8_t result = 0;
  std::optional<Bytes32> buildIdentity;
  Signature signature{};
  bool operator==(const Recovery &) const = default;
};

// Alternative index + 1 is the kind number.
using Body = std::variant<Enrollment, SessionRequest, SessionStart, SessionStop,
                          Assignment, Challenge, Seal, Delivery, Coverage, Dispute,
                          Outcome, Summary, Credit, Pause, Package, PackageBinding,
                          Handover, Recovery>;

struct Record {
  std::uint8_t profile = 1; // 1 or 2
  std::string chainId;      // empty for a package
  Bytes32 genesis;
  Bytes32 rule;
  Body body;

  Kind kind() const { return static_cast<Kind>(body.index() + 1); }
  template <typename T> const T &as() const { return std::get<T>(body); }
  bool operator==(const Record &) const = default;
};

struct Decoded {
  Record record;
  Bytes bytes;
  Bytes32 id;
  // Signed records: the preimage is bytes[0, preimageEnd).
  std::size_t preimageEnd = 0;
};

class ProtectionEvidenceCodec {
public:
  static std::size_t maxBytes(Kind kind);
  static std::string_view name(Kind kind);

  // Strict decoding and intrinsic checks. Throws CodecError.
  static Decoded decode(std::span<const std::uint8_t> bytes);
  // Canonical bytes. Throws CodecError for a record its decoder would refuse.
  static Bytes encode(const Record &record);

  static PublicInputs decodePublicInputs(std::span<const std::uint8_t> bytes);
  static Bytes encodePublicInputs(const PublicInputs &inputs);
  static Bytes encodeNeed(const Need &need);
  static Bytes encodeEvidence(const Evidence &evidence);
  static Bytes encodeBinding(const Binding &binding);

  static Bytes32 recordId(std::span<const std::uint8_t> bytes);
  // Typed leaf of a system record under the records root.
  static Bytes32 recordLeaf(std::span<const std::uint8_t> bytes);
  static Bytes32 merkleRoot(const std::vector<Bytes32> &elements);

  static Bytes32 needId(std::string_view chainId, const Bytes32 &genesis,
                        const Need &need);
  static Bytes32 inputsDigest(const PublicInputs &inputs);
  static Bytes32 answerCommitment(const Evidence &evidence);
  static Bytes32 challengeSeed(const Bytes32 &generator, const Bytes32 &openingId,
                               const Bytes32 &assignment);
  static Bytes32 recoveryChallenge(const Bytes32 &anchorId, const Bytes32 &object,
                                   std::uint32_t position, const Bytes32 &provider);
  static Bytes32 account(const Bytes32 &publicKey);
  // Sorted distinct positions. Throws CodecError after 65536 draws.
  static std::vector<std::uint32_t> select(const Bytes32 &seed,
                                           std::uint64_t population,
                                           std::uint32_t count);
  // Raw-unit protection ceiling of one slot under the annual schedule.
  static std::uint64_t slotBudget(std::uint64_t slot);

  // Self-contained signatures. A pause needs the validator set and returns
  // true here; the admission gate verifies its approvals.
  static bool signaturesValid(const Decoded &decoded);
  // Ed25519 over H(domain, preimage). Only PROT/SIGN/ domains of signed
  // records are accepted; reserved system-record domains throw.
  static Signature sign(std::string_view domain,
                        std::span<const std::uint8_t> preimage,
                        const std::array<std::uint8_t, 32> &seed);
  static bool verify(std::string_view domain, std::span<const std::uint8_t> preimage,
                     const Bytes32 &publicKey, const Signature &signature);
  static Bytes32 publicKey(const std::array<std::uint8_t, 32> &seed);
  static bool isSigningDomain(std::string_view domain);
  static bool isReservedDomain(std::string_view domain);
};

} // namespace nodo::protection

#endif
