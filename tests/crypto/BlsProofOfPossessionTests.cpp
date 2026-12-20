#include "../common/TestFramework.hpp"
#include "config/NetworkParameters.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionPayload.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "../common/HashTestSupport.hpp"

#include <blst.h>

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace nodo;
using nodo::test::require;
using crypto::Bls12381SignatureProvider;
using crypto::KeyPair;
constexpr std::int64_t kNow = 1900000000;

template <typename F> void requireThrows(F &&action, const std::string &why) {
  bool threw = false;
  try { action(); } catch (const std::exception &) { threw = true; }
  require(threw, why);
}

std::string proof(const KeyPair &key) {
  return Bls12381SignatureProvider::createProofOfPossession(
      key.publicKey(), key.privateKeyForSigningOnly());
}

void testProofAndPayloads() {
  const auto a = KeyPair::createDeterministicBls12381KeyPair("pop-a");
  const auto b = KeyPair::createDeterministicBls12381KeyPair("pop-b");
  const auto pa = proof(a);
  require(pa == proof(a) && pa.size() == 192, "PoP is deterministic and 96 bytes.");
  require(Bls12381SignatureProvider::verifyProofOfPossession(a.publicKey(), pa),
          "Valid PoP must verify.");
  require(!Bls12381SignatureProvider::verifyProofOfPossession(b.publicKey(), pa),
          "PoP for another key must fail.");
  require(!Bls12381SignatureProvider::verifyProofOfPossession(
      crypto::PublicKey(crypto::CryptoAlgorithm::BLS12_381,
                        std::string(96, '0')), pa),
      "Invalid G1 point must fail.");
  const auto keyBytes = crypto::hexDecode(a.publicKey().keyMaterial());
  const std::string keyMessage(keyBytes.begin(), keyBytes.end());
  const auto voteSignature = Bls12381SignatureProvider().sign(
      keyMessage, a.publicKey(), a.privateKeyForSigningOnly(),
      crypto::SigningDomain::VALIDATOR_VOTE);
  require(!Bls12381SignatureProvider::verifyProofOfPossession(
      a.publicKey(), voteSignature.signatureHex()),
      "Existing signing domains cannot serve as PoP.");
  require(!Bls12381SignatureProvider::verifyProofOfPossession(a.publicKey(), ""),
          "Missing PoP must fail.");
  require(!Bls12381SignatureProvider::verifyProofOfPossession(
      a.publicKey(), std::string(192, '0')),
      "Invalid G2 point must fail.");
  std::string uppercase = pa;
  for (char &digit : uppercase) {
    if (digit >= 'a' && digit <= 'f') { digit -= 'a' - 'A'; break; }
  }
  require(!Bls12381SignatureProvider::verifyProofOfPossession(a.publicKey(), uppercase),
          "Non-canonical PoP hex must fail.");
  std::string tampered = pa;
  tampered[10] = tampered[10] == '0' ? '1' : '0';
  require(!Bls12381SignatureProvider::verifyProofOfPossession(a.publicKey(), tampered),
          "Altered PoP must fail.");
  requireThrows([&] { (void)Bls12381SignatureProvider::createProofOfPossession(
      a.publicKey(), b.privateKeyForSigningOnly()); },
      "Owner cannot prove possession of another validator's key.");

  const core::ValidatorRegistrationPayload valid(a.publicKey(), core::ValidatorMetadataId{"metadata"}, pa);
  require(valid.isValid() &&
          core::ValidatorRegistrationPayload::decode(valid.encode())
              .proofOfPossession() == pa,
          "Registration PoP must be canonical and round-trip.");
  require(!core::ValidatorRegistrationPayload(a.publicKey(), core::ValidatorMetadataId{"metadata"}, "").isValid(),
          "Registration without PoP must fail.");
  require(!core::ValidatorRegistrationPayload(a.publicKey(), core::ValidatorMetadataId{"metadata"}, proof(b)).isValid(),
          "Registration with false PoP must fail.");
  const auto oldAddress = crypto::AddressDerivation::deriveFromPublicKey(a.publicKey()).value();
  const core::ValidatorKeyRotationPayload rotation(oldAddress, b.publicKey(),
                                                   core::ValidatorMetadataId{"metadata"}, 2, core::RotationReasonId{"reason"}, proof(b));
  require(rotation.isValid() &&
          core::ValidatorKeyRotationPayload::decode(rotation.encode())
              .proofOfPossession() == proof(b),
          "Rotation PoP must be canonical and round-trip.");
  require(!core::ValidatorKeyRotationPayload(oldAddress, b.publicKey(),
                                             core::ValidatorMetadataId{"metadata"}, 2, core::RotationReasonId{"reason"}, pa).isValid(),
          "Rotation with old key's PoP must fail.");
  require(!core::ValidatorKeyRotationPayload(oldAddress, b.publicKey(),
                                             core::ValidatorMetadataId{"metadata"}, 2, core::RotationReasonId{"reason"}, "").isValid(),
          "Rotation without PoP must fail.");

  const core::ValidatorRegistrationRecord record(oldAddress, a.publicKey(), 1,
                                                  "metadata", kNow, pa);
  require(record.isValid(), "Valid registry record must verify PoP.");
  require(!core::ValidatorRegistrationRecord(oldAddress, a.publicKey(), 1,
                                              "metadata", kNow, "").isValid(),
          "Registry must reject a record without PoP.");
  core::ValidatorRegistry registry;
  const core::ValidatorRegistrationRecord unproven(
      oldAddress, a.publicKey(), 1, "metadata", kNow, "");
  require(!registry.registerValidator(unproven).accepted(),
          "Direct registry insertion without PoP must fail.");
  require(!registry.registerPendingValidator(
      unproven, core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS,
      oldAddress).accepted(),
      "Pending activation without PoP must fail.");
  const core::ValidatorRegistryEntry forgedEntry(
      unproven, core::ValidatorRegistrationStatus::ACTIVE, kNow,
      core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS, 0, 0,
      oldAddress);
  require(!registry.restoreEntry(forgedEntry),
          "Snapshot restore must reject unproven validator keys.");
  require(registry.registerValidator(record).accepted(),
          "Proven validator must register.");
  const core::ValidatorRegistrationRecord unprovenRotation(
      crypto::AddressDerivation::deriveFromPublicKey(b.publicKey()).value(),
      b.publicKey(), 2, "metadata", kNow + 1, "");
  require(!registry.rotateValidatorKey(oldAddress, unprovenRotation,
                                        kNow + 1).success(),
          "Direct registry rotation without PoP must fail.");
  require(!config::BootstrapValidatorConfig::funded(a.publicKey(), 1, 1'000'000,
                                                    "metadata", oldAddress, "").isValid(),
          "Genesis validator must reject a missing PoP.");
}

void testBuilderAndAggregation() {
  const auto a = KeyPair::createDeterministicBls12381KeyPair("pop-aggregate-a");
  const auto b = KeyPair::createDeterministicBls12381KeyPair("pop-aggregate-b");
  const auto owner = KeyPair::createDeterministicEd25519KeyPair("pop-owner");
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Signer signer(owner, ed);
  const auto address = crypto::AddressDerivation::deriveFromPublicKey(a.publicKey()).value();
  const core::TransactionBuildRequest request(address,
      utils::Amount::fromRawUnits(1000000), utils::Amount::fromRawUnits(1), 1, kNow);
  requireThrows([&] { (void)core::TransactionBuilder::buildSignedValidatorRegistration(
      request, a.publicKey(), core::ValidatorMetadataId{"metadata"}, "", signer, "chain"); },
      "Owner signature alone cannot register a BLS key.");
  requireThrows([&] { (void)core::TransactionBuilder::buildSignedValidatorRegistration(
      request, a.publicKey(), core::ValidatorMetadataId{"metadata"}, proof(b), signer, "chain"); },
      "Owner cannot register another BLS key using a different PoP.");
  const auto tx = core::TransactionBuilder::buildSignedValidatorRegistration(
      request, a.publicKey(), core::ValidatorMetadataId{"metadata"}, proof(a), signer, "chain");
  require(core::ValidatorRegistrationPayload::decode(tx.data())
              .proofOfPossession() == proof(a), "Signed transaction binds PoP.");
  const core::TransactionBuildRequest rotateRequest(address, utils::Amount(),
      utils::Amount::fromRawUnits(1), 2, kNow + 1);
  requireThrows([&] { (void)core::TransactionBuilder::buildSignedValidatorKeyRotation(
      rotateRequest, b.publicKey(), core::ValidatorMetadataId{"metadata"}, 2, core::RotationReasonId{"reason"}, "", signer, "chain"); },
      "Owner signature alone cannot rotate to an unproven BLS key.");
  requireThrows([&] { (void)core::TransactionBuilder::buildSignedValidatorKeyRotation(
      rotateRequest, b.publicKey(), core::ValidatorMetadataId{"metadata"}, 2, core::RotationReasonId{"reason"}, proof(a),
      signer, "chain"); }, "Rotation rejects a different key's PoP.");

  auto rotate = [&](const std::string &metadata, const std::string &reason) {
    return core::TransactionBuilder::buildSignedValidatorKeyRotation(
        rotateRequest, b.publicKey(), core::ValidatorMetadataId{metadata},
        2, core::RotationReasonId{reason}, proof(b), signer, "chain");
  };
  const auto rotation = rotate("key:1", "scheduled");
  const auto decoded = core::ValidatorKeyRotationPayload::decode(rotation.data());
  require(decoded.metadataId().wire == "key:1" &&
              decoded.rotationReasonId().wire == "scheduled" &&
              rotation.signingPayload() != rotate("key:2", "scheduled").signingPayload() &&
              rotation.signingPayload() != rotate("key:1", "recovery").signingPayload(),
          "The owner authenticates both distinct protocol identifiers.");
  requireThrows([&] { (void)rotate("key:1", "Human readable reason"); },
                "A display description cannot replace the rotation identifier.");
  requireThrows([&] { (void)rotate(std::string(257, 'x'), "scheduled"); },
                "Oversized metadata identifiers fail before signing.");

  const Bls12381SignatureProvider bls;
  const auto sa = bls.sign("same-message", a.publicKey(),
                           a.privateKeyForSigningOnly(),
                           crypto::SigningDomain::VALIDATOR_VOTE);
  const auto sb = bls.sign("same-message", b.publicKey(),
                           b.privateKeyForSigningOnly(),
                           crypto::SigningDomain::VALIDATOR_VOTE);
  const auto aggregated = Bls12381SignatureProvider::aggregateSignatures(
      {sa, sb}, {proof(a), proof(b)});
  require(bls.verify("same-message", aggregated).success(),
          "Aggregate of PoP-verified keys must verify.");
  requireThrows([&] { (void)Bls12381SignatureProvider::aggregateSignatures(
      {sa, sb}, {proof(a)}); }, "Aggregate requires every PoP.");
  requireThrows([&] { (void)Bls12381SignatureProvider::aggregateSignatures(
      {sa, sb}, {proof(a), proof(a)}); },
      "Aggregate rejects another signer's PoP.");
  requireThrows([&] { (void)Bls12381SignatureProvider::aggregateSignatures(
      {sa, sa}, {proof(a), proof(a)}); },
      "Aggregate rejects a duplicated signer.");
  auto corrupt = proof(b);
  corrupt[20] = corrupt[20] == '0' ? '1' : '0';
  requireThrows([&] { (void)Bls12381SignatureProvider::aggregateSignatures(
      {sa, sb}, {proof(a), corrupt}); },
      "Aggregate rejects tampered PoP.");

  // Rogue-key construction: P_rogue = P_b - P_a. Without possession
  // verification, P_a + P_rogue can impersonate a two-signer aggregate.
  const auto aBytes = crypto::hexDecode(a.publicKey().keyMaterial());
  const auto bBytes = crypto::hexDecode(b.publicKey().keyMaterial());
  blst_p1_affine aAffine, bAffine;
  require(blst_p1_uncompress(&aAffine, aBytes.data()) == BLST_SUCCESS &&
          blst_p1_uncompress(&bAffine, bBytes.data()) == BLST_SUCCESS,
          "Test keys must decode.");
  blst_p1 negA, bPoint, roguePoint;
  blst_p1_from_affine(&negA, &aAffine);
  blst_p1_from_affine(&bPoint, &bAffine);
  blst_p1_cneg(&negA, true);
  blst_p1_add_or_double(&roguePoint, &bPoint, &negA);
  std::array<unsigned char, 48> rogueBytes{};
  blst_p1_compress(rogueBytes.data(), &roguePoint);
  const crypto::PublicKey rogueKey(crypto::CryptoAlgorithm::BLS12_381,
      crypto::hexEncode(rogueBytes.data(), rogueBytes.size()));
  require(Bls12381SignatureProvider::isValidPublicKeyMaterial(
      rogueKey.keyMaterial()), "Rogue key must be curve-valid.");
  require(!Bls12381SignatureProvider::verifyProofOfPossession(rogueKey, proof(b)),
          "Attacker PoP does not authorize a rogue key.");
  const crypto::Signature rogueSignature(sb.suite(), sb.domain(), sb.algorithm(),
                                         rogueKey, sb.signatureHex());
  requireThrows([&] { (void)Bls12381SignatureProvider::aggregateSignatures(
      {sa, rogueSignature}, {proof(a), proof(b)}); },
      "Rogue-key aggregate must be rejected before point addition.");
}
} // namespace

int main() {
  try {
    testProofAndPayloads();
    testBuilderAndAggregation();
    std::cout << "BLS proof of possession tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "BLS proof of possession tests failed: " << error.what() << '\n';
    return 1;
  }
}
