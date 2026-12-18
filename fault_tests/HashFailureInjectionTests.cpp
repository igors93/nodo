#include <openssl/evp.h>

#include <cstring>
#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <string>

namespace {
enum class Failure {
  None, Context, Algorithm, Init, Update, Final, Length, EvidencePayload
};
Failure failure = Failure::None;

EVP_MD_CTX *testContextNew() {
  return failure == Failure::Context ? nullptr : EVP_MD_CTX_new();
}
const EVP_MD *testSha256() {
  return failure == Failure::Algorithm ? nullptr : EVP_sha256();
}
int testDigestInit(EVP_MD_CTX *ctx, const EVP_MD *md, ENGINE *engine) {
  return failure == Failure::Init ? 0 : EVP_DigestInit_ex(ctx, md, engine);
}
int testDigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t size) {
  if (failure == Failure::Update ||
      (failure == Failure::EvidencePayload && size == 3 &&
       std::memcmp(data, "bad", 3) == 0)) return 0;
  return EVP_DigestUpdate(ctx, data, size);
}
int testDigestFinal(EVP_MD_CTX *ctx, unsigned char *output,
                    unsigned int *size) {
  if (failure == Failure::Final) return 0;
  const int result = EVP_DigestFinal_ex(ctx, output, size);
  if (failure == Failure::Length && result == 1) *size = 31;
  return result;
}
} // namespace

#define EVP_MD_CTX_new testContextNew
#define EVP_sha256 testSha256
#define EVP_DigestInit_ex testDigestInit
#define EVP_DigestUpdate testDigestUpdate
#define EVP_DigestFinal_ex testDigestFinal
#include "../src/crypto/hash.c"
#undef EVP_MD_CTX_new
#undef EVP_sha256
#undef EVP_DigestInit_ex
#undef EVP_DigestUpdate
#undef EVP_DigestFinal_ex

#include "crypto/AddressDerivation.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/PublicKey.hpp"
#include "economics/GovernanceTransitionProof.hpp"
#include "p2p/DiscoveryService.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/LoopbackTransport.hpp"
#include "storage/ProtocolEvidenceStore.hpp"

namespace {
void require(bool condition, const char *message) {
  if (!condition) throw std::runtime_error(message);
}

template <class Action> void requireThrows(Action action, const char *message) {
  bool threw = false;
  try {
    action();
  } catch (const std::runtime_error &) {
    threw = true;
  }
  require(threw, message);
}

void testStage(Failure stage) {
  failure = stage;
  char hex[NODO_HASH_BUFFER_SIZE];
  std::memset(hex, 'x', sizeof(hex));
  require(nodo_hash_string("abc", hex, sizeof(hex)) == 0 && hex[0] == '\0',
          "Provider failure produced a hexadecimal hash.");
  std::memset(hex, 'x', sizeof(hex));
  require(nodo_hash_bytes(reinterpret_cast<const unsigned char *>("abc"), 3,
                          hex, sizeof(hex)) == 0 && hex[0] == '\0',
          "Provider failure produced a byte-input hash.");
  unsigned char raw[NODO_HASH_DIGEST_SIZE];
  std::memset(raw, 0x7e, sizeof(raw));
  require(nodo_hash_digest(reinterpret_cast<const unsigned char *>("abc"), 3,
                           raw, sizeof(raw)) == 0 && raw[0] == 0x7e,
          "Provider failure published a binary digest.");
  requireThrows([] { (void)nodo::crypto::taggedHash("TEST", "abc"); },
                "Tagged hash did not propagate failure.");
  requireThrows([] { (void)nodo::crypto::sha256("abc"); },
                "Hash256 did not propagate failure.");
}

void testCallerPropagation() {
  failure = Failure::None;
  const nodo::crypto::Hash256 proposalId = nodo::crypto::sha256("proposal");
  const nodo::crypto::Hash256 transitionId = nodo::crypto::sha256("transition");
  failure = Failure::Update;
  const nodo::crypto::PublicKey key(
      nodo::crypto::CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE, "key");
  requireThrows([&] { (void)key.fingerprint(); },
                "Public key accepted a failed fingerprint.");
  requireThrows([&] { (void)nodo::crypto::AddressDerivation::deriveFromPublicKey(key); },
                "Address derivation accepted a failed digest.");
  requireThrows([] { (void)nodo::p2p::DiscoveryService("local", 0, 0); },
                "Peer discovery accepted a substitute binary digest.");
  requireThrows([&] {
    (void)nodo::economics::GovernanceTransitionProof::build(
        proposalId, transitionId,
        nodo::economics::GovernanceLifecycleState::SUBMITTED,
        nodo::economics::GovernanceLifecycleState::DECIDED_APPROVED,
        1, "actor", "v1");
  }, "Governance proof accepted a failed digest.");
}

void testEvidenceCaptureFailsClosed() {
  failure = Failure::None;
  const auto directory = std::filesystem::temp_directory_path() /
                         "nodo_hash_failure_evidence_test";
  std::error_code error;
  std::filesystem::remove_all(directory, error);
  nodo::storage::ProtocolEvidenceStore store(directory);
  auto bus = std::make_shared<nodo::p2p::LoopbackTransportBus>();
  nodo::p2p::LoopbackTransport transport(bus);
  nodo::p2p::GossipMeshConfig config(
      "node-b", "localnet", "chain-localnet", "1",
      nodo::crypto::sha256("test-genesis-v1"),
      60, 1, 100, 50);
  nodo::p2p::GossipMesh mesh(config, transport, &store);
  require(mesh.registerPeer(nodo::p2p::PeerMetadata(
              "node-a", nodo::p2p::PeerEndpoint("127.0.0.1", 19001),
              nodo::crypto::sha256("fingerprint-node-a"), 1000, 1000, 0, false)).success(),
          "Could not register evidence subject.");
  const nodo::p2p::NetworkEnvelope envelope(
      "wrongnet", "chain-localnet", "1", nodo::p2p::NetworkMessageType::PING,
      "node-a", 1000, 60, "bad");

  failure = Failure::EvidencePayload;
  mesh.reportPeerMisbehavior(envelope,
      nodo::p2p::PeerMisbehaviorType::INVALID_MESSAGE, "bad envelope", 1001);
  failure = Failure::None;
  require(store.loadAll().empty(), "Failed evidence hash was persisted.");
  require(mesh.evidenceCaptureHealth().totalPersistFailures() == 1,
          "Evidence hash failure was not reported.");
  mesh.reportPeerMisbehavior(envelope,
      nodo::p2p::PeerMisbehaviorType::INVALID_MESSAGE, "bad envelope", 1002);
  require(store.loadAll().size() == 1,
          "Hash failure suppressed a later evidence retry.");
  std::filesystem::remove_all(directory, error);
}
} // namespace

int main() {
  try {
    for (const auto stage : {Failure::Context, Failure::Algorithm,
                             Failure::Init, Failure::Update,
                             Failure::Final, Failure::Length}) {
      testStage(stage);
    }
    testCallerPropagation();
    testEvidenceCaptureFailsClosed();
    failure = Failure::None;
    require(nodo::crypto::sha256("abc").toHex() ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "Injected boundary changed SHA-256 after failures.");
    return 0;
  } catch (const std::exception &error) {
    fprintf(stderr, "Hash failure injection test: %s\n", error.what());
    return 1;
  }
}
