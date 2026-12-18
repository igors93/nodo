#include "archive/ArchiveSignature.hpp"

#include "serialization/ObjectCodec.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"

#include <stdexcept>

namespace nodo::archive {

namespace {

std::string signedMessage(const std::vector<unsigned char> &body,
                          std::string_view purpose) {
  return crypto::taggedHash(purpose, body).toBytes();
}

const crypto::Ed25519SignatureProvider &provider() {
  static const crypto::Ed25519SignatureProvider instance;
  return instance;
}

} // namespace

crypto::Signature ArchiveSignature::sign(const std::vector<unsigned char> &body,
                                         std::string_view purpose,
                                         const crypto::KeyPair &key) {
  if (key.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519) {
    throw std::invalid_argument("Archive providers sign with Ed25519 keys.");
  }
  return provider().sign(signedMessage(body, purpose), key.publicKey(),
                         key.privateKeyForSigningOnly(),
                         crypto::SigningDomain::ARCHIVAL_PROOF);
}

bool ArchiveSignature::verify(const std::vector<unsigned char> &body,
                              std::string_view purpose,
                              const crypto::Signature &signature,
                              const std::string &expectedPublicKeyHex) {
  try {
    if (signature.domain() != crypto::SigningDomain::ARCHIVAL_PROOF ||
        signature.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519 ||
        signature.publicKey().keyMaterial() != expectedPublicKeyHex) {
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
