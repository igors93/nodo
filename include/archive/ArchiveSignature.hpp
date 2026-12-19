#ifndef NODO_ARCHIVE_ARCHIVE_SIGNATURE_HPP
#define NODO_ARCHIVE_ARCHIVE_SIGNATURE_HPP

#include "crypto/KeyPair.hpp"
#include "crypto/Signature.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace nodo::archive {

/*
 * Ed25519 signatures for archive provider objects under their own signing
 * domain (NODO_ARCHIVAL_PROOF_V1), so a registration or proof signature can
 * never be replayed as a transaction, vote or handshake signature. The signed
 * message is a purpose-separated digest of the canonical body. Signatures
 * carry no unsigned timestamp, so the encoded object is non-malleable.
 */
class ArchiveSignature {
public:
  enum class Purpose { REGISTRATION, PROOF };

  static crypto::Signature sign(const std::vector<unsigned char> &body,
                                Purpose purpose,
                                const crypto::KeyPair &key);

  static bool verify(const std::vector<unsigned char> &body,
                     Purpose purpose,
                     const crypto::Signature &signature,
                     const crypto::PublicKey &expectedPublicKey);

  static void write(serialization::CanonicalWriter &writer,
                    const crypto::Signature &signature);
  static crypto::Signature read(serialization::CanonicalReader &reader);
};

} // namespace nodo::archive

#endif
