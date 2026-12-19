#include "archive/ArchiveSignature.hpp"

#include "serialization/ObjectCodec.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"

#include <stdexcept>
#include <string_view>

namespace nodo::archive {

namespace {

std::string signedMessage(const std::vector<unsigned char> &body,
                          ArchiveSignature::Purpose purpose) {
  if (body.empty()) {
    throw std::invalid_argument("Missing archival signing body.");
  }
  const auto bytes = std::string_view(
      reinterpret_cast<const char *>(body.data()), body.size());
  using Kind = serialization::ObjectKind;
  if (purpose == ArchiveSignature::Purpose::REGISTRATION &&
      serialization::isObject(Kind::ARCHIVE_PROVIDER_BODY, bytes)) {
    return crypto::taggedHash("ARCHIVE/REGISTRATION", body).toBytes();
  }
  if (purpose == ArchiveSignature::Purpose::PROOF &&
      serialization::isObject(Kind::ARCHIVAL_PROOF_BODY, bytes)) {
    return crypto::taggedHash("ARCHIVE/PROOF", body).toBytes();
  }
  throw std::invalid_argument("Archival body and signature purpose differ.");
}

const crypto::Ed25519SignatureProvider &provider() {
  static const crypto::Ed25519SignatureProvider instance;
  return instance;
}

} // namespace

crypto::Signature ArchiveSignature::sign(const std::vector<unsigned char> &body,
                                         Purpose purpose,
                                         const crypto::KeyPair &key) {
  if (key.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519) {
    throw std::invalid_argument("Archive providers sign with Ed25519 keys.");
  }
  return provider().sign(signedMessage(body, purpose), key.publicKey(),
                         key.privateKeyForSigningOnly(),
                         crypto::SigningDomain::ARCHIVAL_PROOF);
}

bool ArchiveSignature::verify(const std::vector<unsigned char> &body,
                              Purpose purpose,
                              const crypto::Signature &signature,
                              const crypto::PublicKey &expectedPublicKey) {
  try {
    if (signature.domain() != crypto::SigningDomain::ARCHIVAL_PROOF ||
        signature.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519 ||
        signature.publicKey() != expectedPublicKey) {
      return false;
    }
    return provider().verify(signedMessage(body, purpose), signature).success();
  } catch (const std::exception &) {
    return false;
  }
}

void ArchiveSignature::write(serialization::CanonicalWriter &writer,
                             const crypto::Signature &signature) {
  serialization::writeSignature(writer, signature);
}

crypto::Signature ArchiveSignature::read(serialization::CanonicalReader &reader) {
  crypto::Signature signature = serialization::readSignature(reader);
  if (signature.domain() != crypto::SigningDomain::ARCHIVAL_PROOF ||
      signature.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519 ||
      !signature.isValid()) {
    throw std::invalid_argument("Archive signature is invalid or non-canonical.");
  }
  return signature;
}

} // namespace nodo::archive
