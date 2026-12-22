#include "payment/PaymentDocuments.hpp"

#include "serialization/V1CanonicalCodec.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <limits>

namespace nodo::payment {
namespace {

using U128 = unsigned __int128;
using V1 = serialization::V1CanonicalCodec;

constexpr std::array<std::size_t, 4> kCaps = {0, 2048, 2048, 4194304};
constexpr std::array<std::string_view, 4> kNames = {"", "REQUEST", "ACKNOWLEDGEMENT",
                                                    "EVIDENCE"};
constexpr std::array<std::string_view, 2> kSigningDomains = {"PAY/SIGN/REQUEST",
                                                             "PAY/SIGN/ACKNOWLEDGEMENT"};
constexpr std::string_view kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
constexpr std::uint32_t kMaxHeaders = 120;
constexpr std::uint32_t kMaxSiblings = 64;

[[noreturn]] void fail(const char *rule) {
  throw CodecError(std::string("payment document: ") + rule);
}

void require(bool condition, const char *rule) {
  if (!condition) {
    fail(rule);
  }
}

void append(Bytes &out, std::span<const std::uint8_t> data) {
  out.insert(out.end(), data.begin(), data.end());
}

void appendUint(Bytes &out, std::uint64_t value, std::size_t width) {
  for (std::size_t index = width; index-- > 0;) {
    out.push_back(static_cast<std::uint8_t>(value >> (8 * index)));
  }
}

bool chainAlphabet(std::string_view chain) {
  return !chain.empty() && chain.size() <= 64 &&
         std::all_of(chain.begin(), chain.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
         });
}

// --- byte-level reader and writer sharing one schema per kind -----------------

class Reader {
public:
  static constexpr bool reading = true;
  explicit Reader(std::span<const std::uint8_t> data) : m_data(data) {}

  std::span<const std::uint8_t> take(std::size_t size) {
    require(size <= m_data.size() - m_at, "truncated");
    const auto part = m_data.subspan(m_at, size);
    m_at += size;
    return part;
  }
  std::uint64_t number(std::size_t width) {
    std::uint64_t value = 0;
    for (const std::uint8_t byte : take(width)) {
      value = (value << 8) | byte;
    }
    return value;
  }
  void u8(std::uint8_t &value) { value = static_cast<std::uint8_t>(number(1)); }
  void u16(std::uint16_t &value) { value = static_cast<std::uint16_t>(number(2)); }
  void u32(std::uint32_t &value) { value = static_cast<std::uint32_t>(number(4)); }
  void u64(std::uint64_t &value) { value = number(8); }
  void hash(Bytes32 &value) {
    value = *Bytes32::fromBytes(take(32));
    require(!value.isZero(), "zero identifier");
  }
  void id16(RequestId &value) {
    const auto part = take(16);
    std::copy(part.begin(), part.end(), value.begin());
    require(std::any_of(value.begin(), value.end(), [](std::uint8_t b) { return b != 0; }),
            "zero identifier");
  }
  void sig(Signature &value) {
    const auto part = take(64);
    std::copy(part.begin(), part.end(), value.begin());
  }
  void bytes(Bytes &value) {
    const auto size = static_cast<std::size_t>(number(4));
    const auto part = take(size);
    value.assign(part.begin(), part.end());
  }
  void text(std::string &value) {
    const auto size = static_cast<std::size_t>(number(4));
    const auto part = take(size);
    value.assign(part.begin(), part.end());
  }
  void count(std::uint32_t &value, std::size_t minimum) {
    u32(value);
    require(static_cast<U128>(value) * minimum <= m_data.size() - m_at, "count");
  }
  void flag(bool &present) {
    std::uint8_t value = 0;
    u8(value);
    require(value <= 1, "optional flag");
    present = value == 1;
  }
  void end() const { require(m_at == m_data.size(), "trailing bytes"); }

private:
  std::span<const std::uint8_t> m_data;
  std::size_t m_at = 0;
};

class Writer {
public:
  static constexpr bool reading = false;

  void u8(const std::uint8_t &value) { appendUint(m_out, value, 1); }
  void u16(const std::uint16_t &value) { appendUint(m_out, value, 2); }
  void u32(const std::uint32_t &value) { appendUint(m_out, value, 4); }
  void u64(const std::uint64_t &value) { appendUint(m_out, value, 8); }
  void hash(const Bytes32 &value) {
    require(!value.isZero(), "zero identifier");
    append(m_out, value.span());
  }
  void id16(const RequestId &value) {
    require(std::any_of(value.begin(), value.end(), [](std::uint8_t b) { return b != 0; }),
            "zero identifier");
    append(m_out, value);
  }
  void sig(const Signature &value) { append(m_out, value); }
  void bytes(const Bytes &value) {
    require(value.size() <= std::numeric_limits<std::uint32_t>::max(), "length");
    appendUint(m_out, value.size(), 4);
    append(m_out, value);
  }
  void text(const std::string &value) {
    require(value.size() <= std::numeric_limits<std::uint32_t>::max(), "length");
    appendUint(m_out, value.size(), 4);
    append(m_out, std::span<const std::uint8_t>(
                      reinterpret_cast<const std::uint8_t *>(value.data()), value.size()));
  }
  void count(const std::uint32_t &value, std::size_t) { appendUint(m_out, value, 4); }
  void flag(const bool &present) { appendUint(m_out, present ? 1 : 0, 1); }
  static void end() {}
  Bytes &out() { return m_out; }

private:
  Bytes m_out;
};

template <typename IO> void chain(IO &io, std::string &value) {
  if constexpr (!IO::reading) {
    require(chainAlphabet(value), "chain ID");
  }
  io.text(value);
  require(chainAlphabet(value), "chain ID");
}

template <typename IO> void proof(IO &io, InclusionProof &p) {
  io.u32(p.index);
  io.u32(p.count);
  require(p.siblings.size() <= kMaxSiblings, "siblings");
  auto count = static_cast<std::uint32_t>(p.siblings.size());
  io.count(count, 32);
  require(count <= kMaxSiblings, "siblings");
  if constexpr (IO::reading) {
    p.siblings.resize(count);
  }
  for (Bytes32 &sibling : p.siblings) {
    io.hash(sibling);
  }
  require(p.index < p.count, "proof index");
}

template <typename IO> void schema(IO &io, Request &r) {
  io.u16(r.version);
  io.u8(r.purpose);
  io.u8(r.profile);
  chain(io, r.chainId);
  io.hash(r.genesisHash);
  io.u8(r.asset);
  io.hash(r.destination);
  io.u64(r.amount);
  io.id16(r.requestId);
  io.u64(r.openingHeight);
  io.hash(r.openingBlockId);
  io.u64(r.lastHeight);
  io.hash(r.issuerKey);
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, Acknowledgement &a) {
  io.u16(a.version);
  io.u8(a.purpose);
  io.u8(a.profile);
  chain(io, a.chainId);
  io.hash(a.genesisHash);
  io.hash(a.issuerKey);
  io.hash(a.request);
  io.hash(a.transactionId);
  io.hash(a.outputId);
  io.u64(a.inclusionHeight);
  io.u64(a.amount);
  io.u8(a.status);
  io.u32(a.revision);
  bool present = a.previous.has_value();
  io.flag(present);
  if (present) {
    if (!a.previous) {
      a.previous.emplace();
    }
    io.hash(*a.previous);
  }
  io.sig(a.signature);
}

template <typename IO> void schema(IO &io, Evidence &e) {
  io.u16(e.version);
  io.u8(e.profile);
  chain(io, e.chainId);
  io.hash(e.genesisHash);
  io.u64(e.anchorHeight);
  io.hash(e.anchorBlockId);
  require(e.headers.size() <= kMaxHeaders, "header count");
  auto count = static_cast<std::uint32_t>(e.headers.size());
  io.count(count, 4);
  require(count <= kMaxHeaders, "header count");
  if constexpr (IO::reading) {
    e.headers.resize(count);
  }
  for (Bytes &header : e.headers) {
    io.bytes(header);
  }
  io.bytes(e.certificate);
  io.bytes(e.validatorSet);
  io.bytes(e.transaction);
  proof(io, e.transactionProof);
  io.bytes(e.receipt);
  proof(io, e.receiptProof);
  io.bytes(e.outputLeaf);
  proof(io, e.outputProof);
}

// --- intrinsic checks ---------------------------------------------------------------

void validate(const Request &r) {
  require(r.version == 1 && r.purpose == 1 && (r.profile == 1 || r.profile == 2) &&
              r.asset == 1,
          "version, purpose, profile or asset");
  require(r.amount >= 1 && r.amount <= kMaxAmount, "amount");
  require(r.openingHeight < r.lastHeight &&
              r.lastHeight - r.openingHeight <= kMaxEligibleHeights,
          "window");
  require(r.destination != PaymentDocumentCodec::treasuryAccount() &&
              r.destination != PaymentDocumentCodec::account(r.issuerKey),
          "destination");
}

void validate(const Acknowledgement &a) {
  require(a.version == 1 && a.purpose == 1 && (a.profile == 1 || a.profile == 2),
          "version or purpose");
  require(a.inclusionHeight >= 1 && a.amount >= 1 && a.amount <= kMaxAmount &&
              (a.status == 1 || a.status == 2),
          "height, amount or status");
  require(a.revision >= 1 && a.previous.has_value() == (a.revision > 1), "revision");
}

// A nested V1 object of one kind within its own V1 cap.
void v1Object(const Bytes &raw, std::uint16_t kind, std::size_t cap) {
  require(raw.size() >= 8 && raw.size() <= cap && ((raw[6] << 8) | raw[7]) == kind,
          "V1 kind");
  try {
    switch (kind) {
    case 2: (void)V1::decodeTransaction(raw); break;
    case 3: (void)V1::decodeHeader(raw); break;
    case 5: (void)V1::decodeReceipt(raw); break;
    case 8: (void)V1::decodeQuorumCertificate(raw); break;
    default: (void)V1::decodeValidatorSet(raw); break;
    }
  } catch (const std::exception &) {
    fail("V1 object");
  }
}

void validate(const Evidence &e) {
  require(e.version == 1 && e.profile == 1, "version or profile");
  require(!e.headers.empty(), "header count");
  for (const Bytes &header : e.headers) {
    v1Object(header, 3, 4096);
  }
  v1Object(e.certificate, 8, 1048576);
  v1Object(e.validatorSet, 10, 1048576);
  v1Object(e.transaction, 2, 262144);
  v1Object(e.receipt, 5, 65536);
  try {
    (void)V1::decodeStateLeaf(e.outputLeaf);
  } catch (const std::exception &) {
    fail("state leaf");
  }
}

template <typename IO> void frame(IO &io, Document &document) {
  std::visit([&](auto &body) { schema(io, body); }, document);
}

Bytes header(Kind kind) {
  Bytes out = {'N', 'O', 'D', 'O'};
  appendUint(out, kPaymentVersion, 2);
  appendUint(out, static_cast<std::uint16_t>(kind), 2);
  return out;
}

EVP_PKEY *privateKey(const std::array<std::uint8_t, 32> &seed) {
  EVP_PKEY *key =
      EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, seed.data(), seed.size());
  if (key == nullptr) {
    throw std::runtime_error("OpenSSL rejected an Ed25519 seed");
  }
  return key;
}

std::optional<Bytes> base32Decode(std::string_view text) {
  if (text.empty() || text.size() % 8 == 1 || text.size() % 8 == 3 || text.size() % 8 == 6) {
    return std::nullopt;
  }
  Bytes out;
  std::uint32_t value = 0;
  int bits = 0;
  for (const char c : text) {
    const auto index = kAlphabet.find(c);
    if (index == std::string_view::npos) {
      return std::nullopt;
    }
    value = ((value << 5) | static_cast<std::uint32_t>(index)) & 0xFFFFU;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<std::uint8_t>(value >> bits));
    }
  }
  if ((value & ((1U << bits) - 1U)) != 0) {
    return std::nullopt;
  }
  return out;
}

} // namespace

std::size_t PaymentDocumentCodec::maxBytes(Kind kind) {
  const auto index = static_cast<std::size_t>(kind);
  require(index >= 1 && index <= 3, "kind");
  return kCaps[index];
}

std::string_view PaymentDocumentCodec::name(Kind kind) {
  const auto index = static_cast<std::size_t>(kind);
  require(index >= 1 && index <= 3, "kind");
  return kNames[index];
}

Decoded PaymentDocumentCodec::decode(std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8, "truncated");
  require(bytes[0] == 'N' && bytes[1] == 'O' && bytes[2] == 'D' && bytes[3] == 'O', "magic");
  require(((bytes[4] << 8) | bytes[5]) == kPaymentVersion, "version");
  const auto index = static_cast<std::size_t>((bytes[6] << 8) | bytes[7]);
  require(index >= 1 && index <= 3, "kind");
  require(bytes.size() <= kCaps[index], "cap");
  Document document;
  if (index == 1) {
    document = Request{};
  } else if (index == 2) {
    document = Acknowledgement{};
  } else {
    document = Evidence{};
  }
  Reader reader(bytes.subspan(8));
  frame(reader, document);
  reader.end();
  std::visit([](const auto &body) { validate(body); }, document);
  return Decoded{std::move(document), Bytes(bytes.begin(), bytes.end()), documentId(bytes)};
}

Bytes PaymentDocumentCodec::encode(const Document &document) {
  Document copy = document;
  std::visit([](const auto &body) { validate(body); }, copy);
  const auto kind = static_cast<Kind>(copy.index() + 1);
  Writer writer;
  frame(writer, copy);
  Bytes out = header(kind);
  append(out, writer.out());
  require(out.size() <= maxBytes(kind), "cap");
  return out;
}

Bytes32 PaymentDocumentCodec::documentId(std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8, "truncated");
  const auto kind = static_cast<Kind>((bytes[6] << 8) | bytes[7]);
  return crypto::taggedHash(std::string("PAY/ID/") + std::string(name(kind)), bytes);
}

Bytes PaymentDocumentCodec::preimage(std::span<const std::uint8_t> bytes) {
  require(bytes.size() > 72, "truncated");
  return Bytes(bytes.begin(), bytes.end() - 64);
}

std::string PaymentDocumentCodec::toText(std::span<const std::uint8_t> document) {
  std::string out(kTextPrefix);
  std::uint32_t value = 0;
  int bits = 0;
  for (const std::uint8_t byte : document) {
    value = ((value << 8) | byte) & 0xFFFFU;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push_back(kAlphabet[(value >> bits) & 31U]);
    }
  }
  if (bits > 0) {
    out.push_back(kAlphabet[(value << (5 - bits)) & 31U]);
  }
  return out;
}

CarrierResult PaymentDocumentCodec::openCarrier(Carrier carrier,
                                                std::span<const std::uint8_t> bytes) {
  CarrierResult result;
  if (bytes.size() > kCarrierBytes) {
    return result;
  }
  Bytes document;
  if (carrier == Carrier::FILE) {
    document.assign(bytes.begin(), bytes.end());
  } else {
    const std::string_view text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    if (!text.starts_with(kTextPrefix)) {
      return result;
    }
    auto decoded = base32Decode(text.substr(kTextPrefix.size()));
    if (!decoded) {
      return result;
    }
    document = std::move(*decoded);
  }
  try {
    if (decode(document).kind() != Kind::REQUEST) {
      result.status = CarrierStatus::MALFORMED;
      return result;
    }
  } catch (const CodecError &) {
    result.status = CarrierStatus::MALFORMED;
    return result;
  }
  result.status = CarrierStatus::OK;
  result.document = std::move(document);
  return result;
}

std::optional<std::uint64_t> PaymentDocumentCodec::parseDecimal(std::string_view text) {
  if (text.empty() || text.size() > 20) {
    return std::nullopt;
  }
  const auto point = text.find('.');
  const std::string_view whole = text.substr(0, point);
  const std::string_view fraction =
      point == std::string_view::npos ? std::string_view() : text.substr(point + 1);
  const auto digits = [](std::string_view part) {
    return std::all_of(part.begin(), part.end(), [](char c) { return c >= '0' && c <= '9'; });
  };
  if (whole.empty() || !digits(whole) || (whole.size() > 1 && whole[0] == '0')) {
    return std::nullopt;
  }
  if (point != std::string_view::npos &&
      (fraction.empty() || fraction.size() > 8 || !digits(fraction))) {
    return std::nullopt;
  }
  U128 value = 0;
  for (const char c : whole) {
    value = value * 10 + static_cast<unsigned>(c - '0');
  }
  for (std::size_t index = 0; index < 8; ++index) {
    value = value * 10 + (index < fraction.size() ? static_cast<unsigned>(fraction[index] - '0')
                                                  : 0U);
  }
  if (value < 1 || value > kMaxAmount) {
    return std::nullopt;
  }
  return static_cast<std::uint64_t>(value);
}

Bytes32 PaymentDocumentCodec::account(const Bytes32 &key) {
  return crypto::taggedHash("ACCOUNT", key.span());
}

Bytes32 PaymentDocumentCodec::treasuryAccount() {
  return crypto::taggedHash("TREASURY", Bytes{});
}

bool PaymentDocumentCodec::isSigningDomain(std::string_view domain) {
  return std::find(kSigningDomains.begin(), kSigningDomains.end(), domain) !=
         kSigningDomains.end();
}

Bytes32 PaymentDocumentCodec::publicKey(const std::array<std::uint8_t, 32> &seed) {
  EVP_PKEY *key = privateKey(seed);
  std::array<std::uint8_t, 32> raw{};
  std::size_t size = raw.size();
  const int ok = EVP_PKEY_get_raw_public_key(key, raw.data(), &size);
  EVP_PKEY_free(key);
  if (ok != 1 || size != raw.size()) {
    throw std::runtime_error("OpenSSL failed to derive an Ed25519 key");
  }
  return Bytes32(raw);
}

Signature PaymentDocumentCodec::sign(std::string_view domain,
                                     std::span<const std::uint8_t> preimage,
                                     const std::array<std::uint8_t, 32> &seed) {
  if (!isSigningDomain(domain)) {
    throw std::invalid_argument("not a payment document signing domain");
  }
  const Bytes32 digest = crypto::taggedHash(domain, preimage);
  EVP_PKEY *key = privateKey(seed);
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  Signature signature{};
  std::size_t size = signature.size();
  const bool ok = context != nullptr &&
                  EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key) == 1 &&
                  EVP_DigestSign(context, signature.data(), &size, digest.data(),
                                 digest.size()) == 1 &&
                  size == signature.size();
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(key);
  if (!ok) {
    throw std::runtime_error("OpenSSL Ed25519 signing failed");
  }
  return signature;
}

bool PaymentDocumentCodec::verify(std::string_view domain, std::span<const std::uint8_t> preimage,
                                  const Bytes32 &key, const Signature &signature) {
  if (!isSigningDomain(domain)) {
    return false;
  }
  const Bytes32 digest = crypto::taggedHash(domain, preimage);
  EVP_PKEY *pkey =
      EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr, key.data(), key.size());
  if (pkey == nullptr) {
    return false;
  }
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  const int status =
      context != nullptr && EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, pkey) == 1
          ? EVP_DigestVerify(context, signature.data(), signature.size(), digest.data(),
                             digest.size())
          : 0;
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(pkey);
  return status == 1;
}

} // namespace nodo::payment
