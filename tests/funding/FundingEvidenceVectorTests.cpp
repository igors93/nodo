#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"

#include "crypto/Hex.hpp"
#include "crypto/SigningDomain.hpp"
#include "funding/FundingVerifier.hpp"
#include "protection/ProtectionEvidence.hpp"
#include "serialization/ObjectCodec.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <iostream>
#include <map>
#include <random>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using nodo::funding::Bytes;
using nodo::funding::Bytes32;
using nodo::funding::CodecError;
using nodo::funding::Decision;
using nodo::funding::FundingBooks;
using nodo::funding::FundingEvidenceCodec;
using nodo::funding::Kind;
using nodo::test::require;
using Json = nlohmann::json;
using Codec = FundingEvidenceCodec;

Json vectors() { return Json::parse(test::readSpecFile("funding-evidence-vectors.json")); }

Bytes hexBytes(const Json &value) {
  const auto raw = crypto::hexDecode(value.get<std::string>());
  return Bytes(raw.begin(), raw.end());
}

Bytes32 hash(const Json &value) { return Bytes32::parseHex(value.get<std::string>()); }

template <typename Function> bool refused(Function &&function) {
  try {
    function();
  } catch (const CodecError &) {
    return true;
  }
  return false;
}

funding::GenesisPins pins(const Json &raw) {
  funding::GenesisPins pins;
  pins.chainId = raw.at("chain_id").get<std::string>();
  pins.genesisTime = raw.at("genesis_time").get<std::int64_t>();
  pins.ruleHash = hash(raw.at("rule_hash"));
  pins.manifestDigest = hash(raw.at("manifest_digest"));
  pins.creatorKey = hash(raw.at("creator_key"));
  for (const auto &entry : raw.at("review")) {
    pins.review.emplace_back(hash(entry.at(0)), hash(entry.at(1)));
  }
  pins.creatorControl = hash(raw.at("creator_control"));
  for (const auto &key : raw.at("test_keys")) {
    pins.testKeys.push_back(hash(key));
  }
  return pins;
}

Decision decision(const std::string &name) {
  for (int code = 0; code <= 15; ++code) {
    if (funding::decisionName(static_cast<Decision>(code)) == name) {
      return static_cast<Decision>(code);
    }
  }
  throw std::runtime_error("unknown decision " + name);
}

class Headers final : public funding::HeaderView {
public:
  explicit Headers(const Json &context)
      : m_origin(context.at("origin").get<std::int64_t>()),
        m_spacing(context.at("spacing").get<std::int64_t>()) {
    for (const auto &[epoch, entry] : context.at("epochs").items()) {
      m_epochs[std::stoull(epoch)] = {entry.at(0).get<std::uint64_t>(), hash(entry.at(1))};
    }
  }
  std::optional<std::int64_t> time(std::uint64_t height) const override {
    return m_origin + m_spacing * static_cast<std::int64_t>(height);
  }
  std::optional<funding::EpochWeight> epoch(std::uint64_t epoch) const override {
    const auto found = m_epochs.find(epoch);
    return found == m_epochs.end() ? std::nullopt : std::optional(found->second);
  }

private:
  std::int64_t m_origin;
  std::int64_t m_spacing;
  std::map<std::uint64_t, funding::EpochWeight> m_epochs;
};

std::optional<funding::Checkpoint> checkpoint(const Json &raw) {
  if (raw.is_null()) {
    return std::nullopt;
  }
  funding::Checkpoint point;
  point.clock = hexBytes(raw.at("clock"));
  point.protectionReserve = raw.at("reserves").at(0).get<std::uint64_t>();
  point.validatorReserve = raw.at("reserves").at(1).get<std::uint64_t>();
  for (const auto &[lot, state] : raw.at("lots").items()) {
    point.lots[Bytes32::parseHex(lot)] = {state.at(0).get<std::uint64_t>(),
                                          state.at(1).get<std::uint64_t>(),
                                          state.at(2).get<std::uint64_t>()};
  }
  return point;
}

// Each published record decodes, re-encodes byte for byte and matches its
// ID. Every negative case is refused.
void testCodecVectors(const Json &all) {
  std::size_t valid = 0;
  for (const auto &vector : all.at("codec")) {
    const std::string name = vector.at("name").get<std::string>();
    const Bytes bytes = hexBytes(vector.at("hex"));
    if (vector.at("valid").get<bool>()) {
      const auto decoded = Codec::decode(bytes);
      require(Codec::encode(decoded.record) == bytes, name + " does not re-encode");
      require(decoded.id == hash(vector.at("id")), name + " record ID");
      require(bytes.size() <= Codec::maxBytes(decoded.kind()), name + " cap");
      ++valid;
    } else {
      require(refused([&] { (void)Codec::decode(bytes); }), name + " must be refused");
    }
  }
  require(valid == 10, "one valid vector per kind");
}

// The C++ encoder rebuilds the published terms, operator records and
// manifest from their fields, and the operator signatures verify over the
// rebuilt preimages.
void testIndependentEncoders(const Json &all) {
  const Json &e = all.at("encoders");
  const Json &f = e.at("terms");
  funding::Terms terms;
  terms.pre = {f.at("chain_id").get<std::string>(), f.at("genesis_time").get<std::int64_t>(),
               hash(f.at("rule_hash"))};
  terms.creatorKey = hash(f.at("creator_key"));
  terms.creatorBeneficiary = Codec::account(terms.creatorKey);
  terms.reviewRoot = hash(f.at("review_root"));
  require(terms.protocolVersion == f.at("protocol_version").get<std::uint16_t>() &&
              terms.creatorGrant == f.at("creator_grant").get<std::uint64_t>() &&
              terms.treasuryCap == f.at("treasury_cap").get<std::uint64_t>(),
          "reference defaults");
  const Bytes termsBytes = Codec::encode(terms);
  require(termsBytes == hexBytes(e.at("terms_hex")), "terms bytes");
  funding::Manifest manifest;
  manifest.pre = terms.pre;
  manifest.terms = terms;
  for (const auto &op : e.at("operators")) {
    funding::Operator record;
    record.pre = terms.pre;
    record.termsDigest = Codec::termsDigest(termsBytes);
    record.ownerKey = hash(op.at("owner_key"));
    record.consensusKey = hash(op.at("consensus_key"));
    record.operatingAccount = hash(op.at("operating_account"));
    record.payoutAccount = hash(op.at("payout_account"));
    record.control = hash(op.at("control"));
    const auto ownerSignature = hexBytes(op.at("owner_signature"));
    const auto possession = hexBytes(op.at("possession_signature"));
    std::copy(ownerSignature.begin(), ownerSignature.end(), record.ownerSignature.begin());
    std::copy(possession.begin(), possession.end(), record.possessionSignature.begin());
    const Bytes preimage = Codec::operatorPreimage(record);
    require(Codec::verify("FUND/SIGN/OPERATOR/OWNER", preimage, record.ownerKey,
                          record.ownerSignature) &&
                Codec::verify("FUND/SIGN/OPERATOR/POSSESSION", preimage, record.consensusKey,
                              record.possessionSignature),
            "operator signatures over the rebuilt preimage");
    manifest.operators.push_back(record);
  }
  manifest.lots = Codec::deriveLots(manifest.pre, terms, manifest.operators);
  require(manifest.lots.size() == funding::Reference::kLots, "51 lots");
  require(Codec::encode(manifest) == hexBytes(e.at("manifest_hex")), "manifest bytes");
}

void testGenesisCases(const Json &all) {
  for (const auto &entry : all.at("genesis")) {
    Json raw = all.at("pins");
    if (entry.contains("pins")) {
      for (const auto &[key, value] : entry.at("pins").items()) {
        raw[key] = value;
      }
    }
    const auto check = funding::verifyGenesis(hexBytes(entry.at("hex")), pins(raw));
    const std::string expected = entry.at("expected").get<std::string>();
    require(check.decision == decision(expected),
            entry.at("name").get<std::string>() + ": got " +
                std::string(funding::decisionName(check.decision)) + ", expected " + expected);
  }
}

void runBooks(const Json &scenario, bool compare, Bytes32 &transcript) {
  const Json &context = scenario.at("context");
  const Headers headers(context);
  FundingBooks books(hexBytes(context.at("genesis")), pins(context.at("pins")), headers,
                     checkpoint(context.at("checkpoint")));
  std::size_t index = 0;
  for (const auto &step : scenario.at("steps")) {
    const Decision code = books.apply(hexBytes(step.at("hex")));
    const std::string expected = step.at("expect").get<std::string>();
    if (compare) {
      require(code == decision(expected),
              scenario.at("name").get<std::string>() + " step " + std::to_string(index) +
                  ": got " + std::string(funding::decisionName(code)) + ", expected " +
                  expected);
    }
    ++index;
  }
  transcript = books.transcript();
}

// Every decision and the transcript match the independent checker, and a
// second run reproduces them exactly.
void testBooks(const Json &all) {
  for (const auto &scenario : all.at("books")) {
    Bytes32 first;
    Bytes32 second;
    runBooks(scenario, true, first);
    runBooks(scenario, false, second);
    require(first == hash(scenario.at("transcript")),
            scenario.at("name").get<std::string>() + " transcript");
    require(first == second, "books are not reproducible");
  }
}

// V1, the development runtime and the protection profiles keep their
// registries; this decoder refuses their prefixes.
void testRegistriesStayClosed(const Json &all) {
  using V1 = serialization::V1CanonicalCodec;
  for (const auto &vector : all.at("codec")) {
    if (!vector.at("valid").get<bool>()) {
      continue;
    }
    const Bytes bytes = hexBytes(vector.at("hex"));
    const std::vector<unsigned char> raw(bytes.begin(), bytes.end());
    bool v1Refused = false;
    try {
      (void)V1::decodeTopLevel(raw);
    } catch (const std::exception &) {
      v1Refused = true;
    }
    require(v1Refused, "the V1 decoder accepted a funding record");
    const std::string_view text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    require(!serialization::objectKindOf(text).has_value(),
            "the runtime codec recognized a funding prefix");
    bool protectionRefused = false;
    try {
      (void)protection::ProtectionEvidenceCodec::decode(bytes);
    } catch (const protection::CodecError &) {
      protectionRefused = true;
    }
    require(protectionRefused, "the protection decoder accepted a funding record");
    for (const std::uint16_t version : {0x0000, 0x0001, 0x5001, 0x5002, 0x5102}) {
      Bytes other = bytes;
      other[4] = static_cast<std::uint8_t>(version >> 8);
      other[5] = static_cast<std::uint8_t>(version);
      require(refused([&] { (void)Codec::decode(other); }),
              "the funding decoder accepted another version");
    }
  }
  const std::vector<unsigned char> preimage = {1, 2, 3};
  for (const char *domain : {"FUND/SIGN/OPERATOR/OWNER", "FUND/SIGN/OPERATOR/POSSESSION",
                             "FUND/SIGN/GENESIS/CREATOR"}) {
    bool v1Refused = false;
    try {
      (void)V1::signDomainPreimage(domain, preimage, {});
    } catch (const std::invalid_argument &) {
      v1Refused = true;
    }
    require(v1Refused, "the V1 signer accepted a funding domain");
    require(!V1::verifyDomainPreimage(domain, preimage, {}, {}),
            "the V1 verifier accepted a funding domain");
    require(crypto::signingDomainFromString(domain) == crypto::SigningDomain::UNKNOWN,
            "the development registry knows a funding domain");
    require(!protection::ProtectionEvidenceCodec::isSigningDomain(domain) &&
                !protection::ProtectionEvidenceCodec::isReservedDomain(domain),
            "the protection registry knows a funding domain");
  }
}

// The creator signs the manifest once. No post-genesis record is signed, no
// domain authorizes the creator later and no record can enable payment.
void testNoCreatorAuthority(const Json &all) {
  static_assert(!funding::kFundingPaymentsEnabled);
  std::array<std::uint8_t, 32> seed{};
  seed[0] = 9;
  const Bytes preimage = {'N', 'O', 'D', 'O', 0x51, 0x01, 0, 7, 1};
  for (const char *domain : {"FUND/SIGN/CLOCK", "FUND/SIGN/RELEASE", "FUND/SIGN/DEBIT",
                             "FUND/SIGN/CREATOR", "FUND/SIGN/ADMIN", "SIGN/TX"}) {
    bool signingRefused = false;
    try {
      (void)Codec::sign(domain, preimage, seed);
    } catch (const std::invalid_argument &) {
      signingRefused = true;
    }
    require(signingRefused, std::string("signing accepted ") + domain);
  }
  const auto signature = Codec::sign("FUND/SIGN/GENESIS/CREATOR", preimage, seed);
  const Bytes32 key = Codec::publicKey(seed);
  require(Codec::verify("FUND/SIGN/GENESIS/CREATOR", preimage, key, signature) &&
              !Codec::verify("FUND/SIGN/OPERATOR/OWNER", preimage, key, signature),
          "domain separation");
  // The creator key and control appear in no post-genesis record.
  const Bytes32 creator = hash(all.at("pins").at("creator_key"));
  const Bytes32 control = hash(all.at("pins").at("creator_control"));
  for (const auto &scenario : all.at("books")) {
    for (const auto &step : scenario.at("steps")) {
      const Bytes bytes = hexBytes(step.at("hex"));
      if (bytes.size() < 8 || bytes[7] < 5) {
        continue;
      }
      const auto has = [&](const Bytes32 &value) {
        return std::search(bytes.begin(), bytes.end(), value.bytes().begin(),
                           value.bytes().end()) != bytes.end();
      };
      require(!has(creator) && !has(control), "a post-genesis record names the creator");
    }
  }
}

// The genesis ID exists only after the creator signs: a different signature
// changes it and nothing any signer signed.
void testNoCircularHashes(const Json &all) {
  const Json *accepted = nullptr;
  for (const auto &entry : all.at("genesis")) {
    if (entry.at("expected") == "ACCEPTED") {
      accepted = &entry;
    }
  }
  require(accepted != nullptr, "accepted genesis");
  const Bytes bytes = hexBytes(accepted->at("hex"));
  const auto decoded = Codec::decode(bytes);
  require(decoded.id == hash(all.at("genesis_id")), "genesis ID");
  Bytes altered = bytes;
  altered.back() ^= 1;
  const auto other = Codec::decode(altered);
  require(other.id != decoded.id, "the genesis ID ignores the signature");
  const auto &g1 = std::get<funding::Genesis>(decoded.record);
  const auto &g2 = std::get<funding::Genesis>(other.record);
  require(g1.manifest == g2.manifest, "the signature changed the manifest");
  const Bytes manifest(bytes.begin() + 12, bytes.end() - 64);
  require(Codec::manifestDigest(manifest) == hash(all.at("pins").at("manifest_digest")),
          "manifest digest");
  require(std::search(manifest.begin(), manifest.end(), decoded.id.bytes().begin(),
                      decoded.id.bytes().end()) == manifest.end(),
          "the manifest names the genesis");
  const auto check = funding::verifyGenesis(altered, pins(all.at("pins")));
  require(check.decision == Decision::BAD_SIGNATURE, "altered creator signature");
}

// The largest encodings, with a 64-byte chain ID and 100 sources, decode,
// stay within their caps and give the mandatory per-block load that still
// fits the receipt limit beside the 1.18 and 1.21 reservations.
void testCapacity(const Json &all) {
  const Json &c = all.at("capacity");
  for (const auto &[name, raw] : c.at("samples").items()) {
    const Bytes bytes = hexBytes(raw);
    const auto decoded = Codec::decode(bytes);
    require(Codec::name(decoded.kind()) == name, name + " kind");
    require(bytes.size() == c.at("sizes").at(name).get<std::size_t>(), name + " size");
    require(bytes.size() <= Codec::maxBytes(decoded.kind()), name + " cap");
    require(Codec::encode(decoded.record) == bytes, name + " re-encoding");
    if (decoded.kind() == Kind::DEBIT) {
      require(std::get<funding::Debit>(decoded.record).sources.size() == 100, "100 sources");
    }
    if (decoded.kind() == Kind::CLOCK) {
      require(std::get<funding::Clock>(decoded.record).post.chainId.size() == 64,
              "longest chain ID");
    }
  }
  std::size_t records = 0;
  std::size_t framed = 0;
  for (const auto &row : c.at("per_block")) {
    const auto count = row.at(2).get<std::size_t>();
    records += count;
    framed += count * (c.at("sizes").at(row.at(1).get<std::string>()).get<std::size_t>() + 4);
  }
  require(records == c.at("records").get<std::size_t>() &&
              framed == c.at("framed_bytes").get<std::size_t>(),
          "capacity totals");
  require(c.at("receipt_bytes_1_21").get<std::size_t>() + framed <=
              c.at("receipt_limit").get<std::size_t>(),
          "funding receipts must fit");
  require(c.at("body_bytes_1_21").get<std::size_t>() + framed >
              c.at("body_limit").get<std::size_t>(),
          "funding records cannot ride in the body");
  require(c.at("units_1_21").get<std::size_t>() +
                  records * c.at("units_per_record").get<std::size_t>() <=
              c.at("units_limit").get<std::size_t>(),
          "funding units must fit");
}

// Deterministic mutations of every vector either fail to decode or decode
// to a record that re-encodes to the same bytes.
void testMutations(const Json &all) {
  std::mt19937_64 random(215);
  std::size_t decoded = 0;
  std::size_t total = 0;
  for (const auto &vector : all.at("codec")) {
    const Bytes base = hexBytes(vector.at("hex"));
    for (int round = 0; round < 200; ++round) {
      Bytes bytes = base;
      const auto choice = random() % 4;
      if (bytes.empty()) {
        break;
      }
      if (choice == 0) {
        bytes[random() % bytes.size()] ^= static_cast<std::uint8_t>(1U << (random() % 8));
      } else if (choice == 1) {
        bytes.resize(random() % bytes.size());
      } else if (choice == 2) {
        bytes.insert(bytes.begin() + static_cast<std::ptrdiff_t>(random() % (bytes.size() + 1)),
                     static_cast<std::uint8_t>(random()));
      } else if (bytes.size() > 12) {
        const std::size_t at = 8 + random() % (bytes.size() - 12);
        for (std::size_t i = 0; i < 4; ++i) {
          bytes[at + i] = (random() & 1) ? 0xff : 0x00;
        }
      }
      ++total;
      try {
        const auto record = Codec::decode(bytes);
        require(Codec::encode(record.record) == bytes, "a mutation re-encoded differently");
        ++decoded;
      } catch (const CodecError &) {
      }
    }
  }
  require(total > 10000 && decoded > 0, "mutations reach the decoder");
}

} // namespace

int main() {
  try {
    const Json all = vectors();
    testCodecVectors(all);
    testIndependentEncoders(all);
    testGenesisCases(all);
    testBooks(all);
    testRegistriesStayClosed(all);
    testNoCreatorAuthority(all);
    testNoCircularHashes(all);
    testCapacity(all);
    testMutations(all);
    std::cout << "Funding evidence vector tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Funding evidence vector tests failed: " << error.what() << "\n";
    return 1;
  }
}
