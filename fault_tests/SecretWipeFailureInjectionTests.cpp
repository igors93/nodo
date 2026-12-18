// Roadmap 2.9: proves that KeyEncryptionService wipes the derived AES key and
// the decryption output on every failure path. The real implementation is
// compiled here with interposed OpenSSL calls that fail at a chosen stage and
// record which buffers held secrets; the secure-allocator release observer
// then confirms that exactly those buffers were wiped before being freed.
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <cstring>

namespace {

enum class Stage {
  None, Kdf, CipherContext, CipherInit, AadUpdate, DataUpdate, TagControl, Final
};
Stage failAt = Stage::None;
const unsigned char *recordedKdfOutput = nullptr;
const unsigned char *recordedCipherKey = nullptr;
const unsigned char *recordedPlaintext = nullptr;

int testPbkdf2(const char *password, int passwordLength,
               const unsigned char *salt, int saltLength, int iterations,
               const EVP_MD *digest, int keyLength, unsigned char *out) {
  recordedKdfOutput = out;
  if (failAt == Stage::Kdf) {
    // A failing KDF may still have written partial key material.
    std::memset(out, 0x5a, static_cast<std::size_t>(keyLength));
    return 0;
  }
  return PKCS5_PBKDF2_HMAC(password, passwordLength, salt, saltLength,
                           iterations, digest, keyLength, out);
}

EVP_CIPHER_CTX *testCipherContextNew() {
  return failAt == Stage::CipherContext ? nullptr : EVP_CIPHER_CTX_new();
}

int testEncryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                    ENGINE *engine, const unsigned char *key,
                    const unsigned char *iv) {
  if (key != nullptr) {
    recordedCipherKey = key;
    if (failAt == Stage::CipherInit) return 0;
  }
  return EVP_EncryptInit_ex(ctx, cipher, engine, key, iv);
}

int testDecryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                    ENGINE *engine, const unsigned char *key,
                    const unsigned char *iv) {
  if (key != nullptr) {
    recordedCipherKey = key;
    if (failAt == Stage::CipherInit) return 0;
  }
  return EVP_DecryptInit_ex(ctx, cipher, engine, key, iv);
}

int testEncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outLength,
                      const unsigned char *in, int inLength) {
  if (out == nullptr && failAt == Stage::AadUpdate) return 0;
  if (out != nullptr && failAt == Stage::DataUpdate) return 0;
  return EVP_EncryptUpdate(ctx, out, outLength, in, inLength);
}

int testDecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outLength,
                      const unsigned char *in, int inLength) {
  if (out == nullptr) {
    return failAt == Stage::AadUpdate
               ? 0
               : EVP_DecryptUpdate(ctx, out, outLength, in, inLength);
  }
  // Really decrypt first: the output buffer then holds plaintext even when
  // the call reports failure.
  recordedPlaintext = out;
  const int result = EVP_DecryptUpdate(ctx, out, outLength, in, inLength);
  return failAt == Stage::DataUpdate ? 0 : result;
}

int testCipherControl(EVP_CIPHER_CTX *ctx, int type, int argument, void *ptr) {
  if (failAt == Stage::TagControl &&
      (type == EVP_CTRL_GCM_GET_TAG || type == EVP_CTRL_GCM_SET_TAG)) {
    return 0;
  }
  return EVP_CIPHER_CTX_ctrl(ctx, type, argument, ptr);
}

int testEncryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outLength) {
  return failAt == Stage::Final ? 0 : EVP_EncryptFinal_ex(ctx, out, outLength);
}

int testDecryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outLength) {
  return failAt == Stage::Final ? 0 : EVP_DecryptFinal_ex(ctx, out, outLength);
}

} // namespace

#define PKCS5_PBKDF2_HMAC testPbkdf2
#define EVP_CIPHER_CTX_new testCipherContextNew
#define EVP_EncryptInit_ex testEncryptInit
#define EVP_DecryptInit_ex testDecryptInit
#define EVP_EncryptUpdate testEncryptUpdate
#define EVP_DecryptUpdate testDecryptUpdate
#define EVP_CIPHER_CTX_ctrl testCipherControl
#define EVP_EncryptFinal_ex testEncryptFinal
#define EVP_DecryptFinal_ex testDecryptFinal
#include "../src/crypto/KeyEncryptionService.cpp"
#undef PKCS5_PBKDF2_HMAC
#undef EVP_CIPHER_CTX_new
#undef EVP_EncryptInit_ex
#undef EVP_DecryptInit_ex
#undef EVP_EncryptUpdate
#undef EVP_DecryptUpdate
#undef EVP_CIPHER_CTX_ctrl
#undef EVP_EncryptFinal_ex
#undef EVP_DecryptFinal_ex

#include "crypto/SecureMemory.hpp"

#include <algorithm>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::string_view kPlaintext =
    "575910d6babd3a27ef8b016b5b48a8c35e970d9b3d6cfa4e87784e2d0718f447";
// A legacy PBKDF2 envelope of kPlaintext (key id "golden-key", password
// "golden-password"), captured before roadmap 2.9.
constexpr std::string_view kEnvelope =
    "NODO_ENC_V1:44b41dbbab2159277e350a25f0481f7b952ed9b7503c10aadb49a0e4b574fa66"
    "13aec164ea2da6410fd1225f81689a4e540db89d1e7d76f8af70e06209a38065aeebee0a1fb7"
    "da18191f1e342963738a65a2030105447ea4a5d13bdb95b70320147a81ddfaa4280b5ee2e4d1"
    "fa1d1e379c5a064cdb68deab0a642d40";

struct Release {
  const unsigned char *data;
  bool wiped;
};

std::vector<Release> &releases() {
  static std::vector<Release> log;
  return log;
}

void recordRelease(const unsigned char *data, std::size_t size) noexcept {
  releases().push_back(Release{
      data, std::all_of(data, data + size,
                        [](unsigned char byte) { return byte == 0; })});
}

void require(bool condition, const std::string &message) {
  if (!condition) throw std::runtime_error(message);
}

void resetRecording() {
  recordedKdfOutput = nullptr;
  recordedCipherKey = nullptr;
  recordedPlaintext = nullptr;
  releases().clear();
}

void requireWipedOnRelease(const unsigned char *data, const std::string &what) {
  require(data != nullptr, what + " was never recorded.");
  for (auto it = releases().rbegin(); it != releases().rend(); ++it) {
    if (it->data == data) {
      require(it->wiped, what + " was released without being wiped.");
      return;
    }
  }
  throw std::runtime_error(what + " was not released through secure memory.");
}

const char *stageName(Stage stage) {
  switch (stage) {
  case Stage::Kdf: return "KDF";
  case Stage::CipherContext: return "cipher context";
  case Stage::CipherInit: return "cipher init";
  case Stage::AadUpdate: return "AAD update";
  case Stage::DataUpdate: return "data update";
  case Stage::TagControl: return "tag control";
  case Stage::Final: return "final";
  default: return "none";
  }
}

void testEncryptionFailuresWipeTheDerivedKey() {
  for (const Stage stage : {Stage::CipherContext, Stage::CipherInit,
                            Stage::AadUpdate, Stage::DataUpdate, Stage::Final,
                            Stage::TagControl}) {
    resetRecording();
    failAt = stage;
    const std::string envelope = nodo::crypto::KeyEncryptionService::encrypt(
        "fault-key", kPlaintext, "fault-password");
    failAt = Stage::None;

    const std::string label = std::string("encrypt failing at ") + stageName(stage);
    require(envelope.empty(), label + " still produced an envelope.");
    if (recordedKdfOutput != nullptr) {
      requireWipedOnRelease(recordedKdfOutput, label + ": derived key");
    }
    if (stage != Stage::CipherContext) {
      requireWipedOnRelease(recordedCipherKey, label + ": cipher key");
    }
  }
}

void testDecryptionFailuresWipeKeyAndPlaintext() {
  for (const Stage stage : {Stage::Kdf, Stage::CipherContext, Stage::CipherInit,
                            Stage::AadUpdate, Stage::DataUpdate,
                            Stage::TagControl, Stage::Final}) {
    resetRecording();
    failAt = stage;
    {
      const nodo::crypto::SecureBuffer recovered =
          nodo::crypto::KeyEncryptionService::decrypt(
              "golden-key", std::string(kEnvelope), "golden-password");
      failAt = Stage::None;
      require(recovered.empty(), std::string("decrypt failing at ") +
                                     stageName(stage) + " returned data.");
    }

    const std::string label = std::string("decrypt failing at ") + stageName(stage);
    requireWipedOnRelease(recordedKdfOutput, label + ": derived key");
    if (stage == Stage::CipherInit || stage == Stage::AadUpdate ||
        stage == Stage::DataUpdate || stage == Stage::TagControl ||
        stage == Stage::Final) {
      requireWipedOnRelease(recordedCipherKey, label + ": cipher key");
    }
    if (stage == Stage::DataUpdate || stage == Stage::TagControl ||
        stage == Stage::Final) {
      // These stages fail after AES-GCM has written the real plaintext.
      requireWipedOnRelease(recordedPlaintext, label + ": plaintext");
    }
  }
}

void testSuccessfulDecryptionWipesEverythingAfterUse() {
  resetRecording();
  const unsigned char *returned = nullptr;
  {
    const nodo::crypto::SecureBuffer recovered =
        nodo::crypto::KeyEncryptionService::decrypt(
            "golden-key", std::string(kEnvelope), "golden-password");
    require(recovered.view() == kPlaintext, "The golden envelope did not decrypt.");
    returned = recovered.data();
    requireWipedOnRelease(recordedKdfOutput, "derived key after success");
  }
  requireWipedOnRelease(returned, "returned plaintext");
}

} // namespace

int main() {
  try {
    nodo::crypto::testing::setSecureReleaseObserver(&recordRelease);
    releases().reserve(4096);
    testEncryptionFailuresWipeTheDerivedKey();
    testDecryptionFailuresWipeKeyAndPlaintext();
    testSuccessfulDecryptionWipesEverythingAfterUse();
    nodo::crypto::testing::setSecureReleaseObserver(nullptr);
  } catch (const std::exception &error) {
    nodo::crypto::testing::setSecureReleaseObserver(nullptr);
    std::fprintf(stderr, "SecretWipeFailureInjectionTests failed: %s\n",
                 error.what());
    return 1;
  }
  std::puts("SecretWipeFailureInjectionTests passed");
  return 0;
}
