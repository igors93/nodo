/* Built and run by CMake before exposing any cryptographic target. */
#include <blst.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

int main(void) {
    static const unsigned char seed[32] = {1};
    blst_scalar key;
    blst_p1 public_key;
    blst_keygen(&key, seed, sizeof(seed), NULL, 0);
    blst_sk_to_pk_in_g1(&public_key, &key);
    if (!blst_sk_check(&key) || !blst_p1_in_g1(&public_key)
        || blst_p1_is_inf(&public_key)) {
        return 1;
    }
    if (OpenSSL_version_num() != OPENSSL_VERSION_NUMBER) {
        return 2;
    }
    EVP_KDF *argon = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    if (!argon) {
        return 3;
    }
    EVP_KDF_free(argon);
    return 0;
}
