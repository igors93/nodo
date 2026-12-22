#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"

#include "crypto/Hex.hpp"
#include "crypto/SigningDomain.hpp"
#include "funding/FundingEvidence.hpp"
#include "payment/PaymentVerifier.hpp"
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
using nodo::payment::Bytes;
using nodo::payment::Bytes32;
using nodo::payment::Carrier;
using nodo::payment::CarrierStatus;
using nodo::payment::CodecError;
using nodo::payment::Kind;
using nodo::test::require;
using Json = nlohmann::json;
using Codec = nodo::payment::PaymentDocumentCodec;

Json vectors() { return Json::parse(test::readSpecFile("payment-request-vectors.json")); }

Bytes hexBytes(const std::string &value) {
  if (value.empty()) {
    return {};
  }
  const auto raw = crypto::hexDecode(value);
  return Bytes(raw.begin(), raw.end());
}

Bytes hexBytes(const Json &value) { return hexBytes(value.get<std::string>()); }

Bytes32 hash(const Json &value) { return Bytes32::parseHex(value.get<std::string>()); }

Carrier carrier(const std::string &name) {
  return name == "LINK" ? Carrier::LINK : name == "QR" ? Carrier::QR : Carrier::FILE;
}

std::string status(CarrierStatus value) {
  return value == CarrierStatus::OK ? "OK" : value == CarrierStatus::CARRIER ? "CARRIER"
                                                                              : "MALFORMED";
}

template <typename Function> bool refused(Function &&function) {
  try {
    function();
  } catch (const CodecError &) {
    return true;
  }
  return false;
}

// Every published document decodes and re-encodes byte for byte with its ID;
// every negative case is refused.
void testDocuments(const Json &all) {
  std::size_t valid = 0;
  for (const auto &entry : all.at("documents")) {
    const std::string name = entry.at("name").get<std::string>();
    const Bytes bytes = hexBytes(entry.at("hex"));
    if (entry.at("valid").get<bool>()) {
      const auto decoded = Codec::decode(bytes);
      require(Codec::encode(decoded.document) == bytes, name + " does not re-encode");
      require(decoded.id == hash(entry.at("id")), name + " document ID");
      ++valid;
    } else {
      require(refused([&] { (void)Codec::decode(bytes); }), name + " must be refused");
    }
  }
  require(valid >= 8, "valid documents");
}

// Link, QR and file carriers of one request yield identical document bytes,
// and the C++ text encoder reproduces the published link.
void testCarriers(const Json &all) {
  for (const auto &entry : all.at("carriers")) {
    const std::string name = entry.at("name").get<std::string>();
    const auto result =
        Codec::openCarrier(carrier(entry.at("carrier").get<std::string>()), hexBytes(entry.at("hex")));
    require(status(result.status) == entry.at("expect").get<std::string>(),
            name + ": got " + status(result.status));
    if (result.status == CarrierStatus::OK) {
      require(result.document == hexBytes(entry.at("document")), name + " document bytes");
      if (entry.at("carrier") == "LINK") {
        const Bytes text = hexBytes(entry.at("hex"));
        require(Codec::toText(result.document) == std::string(text.begin(), text.end()),
                name + " text encoding");
      }
    }
  }
}

nodo::payment::WalletContext wallet(const Json &raw) {
  nodo::payment::WalletContext context;
  context.profile = raw.at("profile").get<std::uint8_t>();
  context.chainId = raw.at("chain_id").get<std::string>();
  context.genesisHash = hash(raw.at("genesis_hash"));
  for (const auto &[key, state] : raw.at("issuers").items()) {
    context.issuers[Bytes32::parseHex(key)] = state == "revoked";
  }
  context.tip = raw.at("tip").get<std::uint64_t>();
  for (const auto &[height, id] : raw.at("history").items()) {
    context.history[std::stoull(height)] = hash(id);
  }
  return context;
}

void testOpenings(const Json &all) {
  for (const auto &scenario : all.at("openings")) {
    nodo::payment::RequestRegister registry(wallet(scenario.at("context")));
    std::size_t index = 0;
    for (const auto &step : scenario.at("steps")) {
      const auto code = registry.open(carrier(step.at("carrier").get<std::string>()),
                                      hexBytes(step.at("hex")));
      require(nodo::payment::decisionName(code) == step.at("expect").get<std::string>(),
              scenario.at("name").get<std::string>() + " step " + std::to_string(index) +
                  ": got " + std::string(nodo::payment::decisionName(code)));
      ++index;
    }
  }
}

void testEvidence(const Json &all) {
  for (const auto &entry : all.at("evidence")) {
    const Json &c = entry.at("context");
    const auto check = nodo::payment::verifyEvidence(
        hexBytes(entry.at("hex")),
        {c.at("profile").get<std::uint8_t>(), c.at("chain_id").get<std::string>(),
         hash(c.at("genesis_hash")), hash(c.at("trusted_set_root"))});
    require(nodo::payment::decisionName(check.decision) == entry.at("expect").get<std::string>(),
            entry.at("name").get<std::string>() + ": got " +
                std::string(nodo::payment::decisionName(check.decision)));
  }
}

void testMatchesAndAcknowledgements(const Json &all) {
  std::map<std::string, Bytes> library;
  for (const auto &[name, raw] : all.at("library").items()) {
    library[name] = hexBytes(raw);
  }
  for (const auto &entry : all.at("matches")) {
    const auto request = Codec::decode(library.at(entry.at("request").get<std::string>()));
    const auto result = nodo::payment::matchPayment(
        std::get<nodo::payment::Request>(request.document),
        library.at(entry.at("evidence").get<std::string>()), hash(entry.at("trusted_set_root")));
    require(nodo::payment::decisionName(result) == entry.at("expect").get<std::string>(),
            "match " + entry.at("name").get<std::string>() + ": got " +
                std::string(nodo::payment::decisionName(result)));
  }
  for (const auto &entry : all.at("acknowledgements")) {
    std::optional<std::span<const std::uint8_t>> previous;
    if (!entry.at("previous").is_null()) {
      previous = std::span<const std::uint8_t>(library.at(entry.at("previous").get<std::string>()));
    }
    const auto code = nodo::payment::verifyAcknowledgement(
        hexBytes(entry.at("hex")), library.at(entry.at("request").get<std::string>()),
        library.at(entry.at("evidence").get<std::string>()), hash(entry.at("trusted_set_root")),
        previous);
    require(nodo::payment::decisionName(code) == entry.at("expect").get<std::string>(),
            "acknowledgement " + entry.at("name").get<std::string>() + ": got " +
                std::string(nodo::payment::decisionName(code)));
  }
}

void testDecimals(const Json &all) {
  for (const auto &entry : all.at("decimals")) {
    const auto text = entry.at(0).get<std::string>();
    const auto parsed = Codec::parseDecimal(text);
    if (entry.at(1).is_null()) {
      require(!parsed.has_value(), "decimal must be refused: " + text);
    } else {
      require(parsed == entry.at(1).get<std::uint64_t>(), "decimal value: " + text);
    }
  }
}

// V1, the runtime, protection and funding keep their registries and refuse
// every payment document; no request or acknowledgement signature verifies
// as a transaction or under the other payment domain.
void testRegistriesAndAuthority(const Json &all) {
  using V1 = serialization::V1CanonicalCodec;
  for (const auto &[name, raw] : all.at("library").items()) {
    const Bytes bytes = hexBytes(raw);
    const std::vector<unsigned char> v1Bytes(bytes.begin(), bytes.end());
    bool v1Refused = false;
    try {
      (void)V1::decodeTopLevel(v1Bytes);
    } catch (const std::exception &) {
      v1Refused = true;
    }
    require(v1Refused, name + ": the V1 decoder accepted a payment document");
    const std::string_view text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    require(!serialization::objectKindOf(text).has_value(), name + ": runtime prefix");
    bool protectionRefused = false;
    try {
      (void)protection::ProtectionEvidenceCodec::decode(bytes);
    } catch (const protection::CodecError &) {
      protectionRefused = true;
    }
    bool fundingRefused = false;
    try {
      (void)funding::FundingEvidenceCodec::decode(bytes);
    } catch (const funding::CodecError &) {
      fundingRefused = true;
    }
    require(protectionRefused && fundingRefused, name + ": another successor decoder accepted it");
    const auto decoded = Codec::decode(bytes);
    if (decoded.kind() == Kind::EVIDENCE) {
      continue;
    }
    Bytes32 key;
    nodo::payment::Signature signature{};
    if (decoded.kind() == Kind::REQUEST) {
      const auto &r = std::get<nodo::payment::Request>(decoded.document);
      key = r.issuerKey;
      signature = r.signature;
      require(r.destination != Codec::account(r.issuerKey), "request key controls destination");
    } else {
      const auto &a = std::get<nodo::payment::Acknowledgement>(decoded.document);
      key = a.issuerKey;
      signature = a.signature;
    }
    const Bytes preimage = Codec::preimage(bytes);
    const std::vector<unsigned char> v1Preimage(preimage.begin(), preimage.end());
    V1::PublicKeyBytes v1Key{};
    std::copy(key.bytes().begin(), key.bytes().end(), v1Key.begin());
    V1::SignatureBytes v1Signature{};
    std::copy(signature.begin(), signature.end(), v1Signature.begin());
    for (const char *domain : {"SIGN/TX", "SIGN/VOTE", "SIGN/PROPOSAL", "SIGN/ENVELOPE",
                               "SIGN/HANDSHAKE", "SIGN/PEER"}) {
      require(!V1::verifyDomainPreimage(domain, v1Preimage, v1Key, v1Signature),
              name + ": a payment signature verified under " + domain);
    }
    const char *other = decoded.kind() == Kind::REQUEST ? "PAY/SIGN/ACKNOWLEDGEMENT"
                                                        : "PAY/SIGN/REQUEST";
    require(!Codec::verify(other, preimage, key, signature), name + ": cross-domain signature");
  }
  const std::vector<unsigned char> preimage = {1, 2, 3};
  for (const char *domain : {"PAY/SIGN/REQUEST", "PAY/SIGN/ACKNOWLEDGEMENT"}) {
    bool v1Refused = false;
    try {
      (void)V1::signDomainPreimage(domain, preimage, {});
    } catch (const std::invalid_argument &) {
      v1Refused = true;
    }
    require(v1Refused, "the V1 signer accepted a payment domain");
    require(crypto::signingDomainFromString(domain) == crypto::SigningDomain::UNKNOWN,
            "the development registry knows a payment domain");
    require(!protection::ProtectionEvidenceCodec::isSigningDomain(domain) &&
                !funding::FundingEvidenceCodec::isSigningDomain(domain),
            "another successor registry knows a payment domain");
  }
  std::array<std::uint8_t, 32> seed{};
  seed[0] = 5;
  for (const char *domain : {"SIGN/TX", "PAY/SIGN/TRANSFER", "PAY/SIGN/REFUND", "FUND/SIGN/GENESIS/CREATOR"}) {
    bool signingRefused = false;
    try {
      (void)Codec::sign(domain, preimage, seed);
    } catch (const std::invalid_argument &) {
      signingRefused = true;
    }
    require(signingRefused, std::string("payment signing accepted ") + domain);
  }
  static_assert(!nodo::payment::kDocumentsAuthorizeSpending);
}

// Deterministic mutations of every document and carrier either fail or
// yield canonical bytes that re-encode to themselves.
void testMutations(const Json &all) {
  std::mt19937_64 random(216);
  std::size_t total = 0;
  for (const auto &entry : all.at("documents")) {
    const Bytes base = hexBytes(entry.at("hex"));
    for (int round = 0; round < 64 && !base.empty(); ++round) {
      Bytes bytes = base;
      const auto choice = random() % 3;
      if (choice == 0) {
        bytes[random() % bytes.size()] ^= static_cast<std::uint8_t>(1U << (random() % 8));
      } else if (choice == 1) {
        bytes.resize(random() % bytes.size());
      } else {
        bytes.insert(bytes.begin() + static_cast<std::ptrdiff_t>(random() % (bytes.size() + 1)),
                     static_cast<std::uint8_t>(random()));
      }
      ++total;
      try {
        const auto decoded = Codec::decode(bytes);
        require(Codec::encode(decoded.document) == bytes, "mutation re-encoded differently");
      } catch (const CodecError &) {
      }
    }
  }
  for (const auto &entry : all.at("carriers")) {
    const Bytes base = hexBytes(entry.at("hex"));
    for (int round = 0; round < 32 && !base.empty(); ++round) {
      Bytes bytes = base;
      bytes[random() % bytes.size()] ^= static_cast<std::uint8_t>(1U << (random() % 8));
      ++total;
      const auto result = Codec::openCarrier(carrier(entry.at("carrier").get<std::string>()), bytes);
      if (result.status == CarrierStatus::OK) {
        require(Codec::decode(result.document).kind() == Kind::REQUEST, "carrier kind");
        if (entry.at("carrier") != "FILE") {
          const std::string text = Codec::toText(result.document);
          require(Bytes(text.begin(), text.end()) == bytes, "a second text for one request");
        }
      }
    }
  }
  require(total > 5000, "mutation count");
}

} // namespace

int main() {
  try {
    const Json all = vectors();
    testDocuments(all);
    testCarriers(all);
    testOpenings(all);
    testEvidence(all);
    testMatchesAndAcknowledgements(all);
    testDecimals(all);
    testRegistriesAndAuthority(all);
    testMutations(all);
    std::cout << "Payment request vector tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Payment request vector tests failed: " << error.what() << "\n";
    return 1;
  }
}
