#include "crypto/hash.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

const char* nodo_hash_algorithm_name(void) {
    return "SHA-256";
}

int nodo_hash_digest_parts(
    const unsigned char* const* parts,
    const unsigned long long* part_sizes,
    unsigned int count,
    unsigned char* output,
    unsigned int output_size
) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_size = 0;
    EVP_MD_CTX* context = NULL;
    int ok = 0;

    if (output == NULL || output_size < NODO_HASH_DIGEST_SIZE) {
        return 0;
    }

    if (count != 0U && (parts == NULL || part_sizes == NULL)) {
        return 0;
    }

    for (unsigned int i = 0U; i < count; ++i) {
        if (parts[i] == NULL && part_sizes[i] != 0ULL) {
            return 0;
        }
#if SIZE_MAX < ULLONG_MAX
        if (part_sizes[i] > (unsigned long long)SIZE_MAX) {
            return 0;
        }
#endif
    }

    context = EVP_MD_CTX_new();
    if (context == NULL) {
        return 0;
    }

    const EVP_MD* algorithm = EVP_sha256();
    ok = algorithm != NULL && EVP_DigestInit_ex(context, algorithm, NULL) == 1;
    for (unsigned int i = 0U; ok && i < count; ++i) {
        if (part_sizes[i] != 0ULL) {
            ok = EVP_DigestUpdate(context, parts[i], (size_t)part_sizes[i]) == 1;
        }
    }
    if (ok) {
        ok = EVP_DigestFinal_ex(context, digest, &digest_size) == 1 &&
             digest_size == NODO_HASH_DIGEST_SIZE;
    }

    EVP_MD_CTX_free(context);

    if (ok) {
        memcpy(output, digest, NODO_HASH_DIGEST_SIZE);
    }

    /* The digest may be secret (a seed-derived key); leave no stack copy. */
    OPENSSL_cleanse(digest, sizeof(digest));
    return ok ? 1 : 0;
}

int nodo_hash_digest(
    const unsigned char* input,
    unsigned long long input_size,
    unsigned char* output,
    unsigned int output_size
) {
    const unsigned char* parts[1];
    unsigned long long sizes[1];

    parts[0] = input;
    sizes[0] = input_size;
    return nodo_hash_digest_parts(parts, sizes, 1U, output, output_size);
}

int nodo_hash_bytes(
    const unsigned char* input,
    unsigned long long input_size,
    char* output,
    unsigned int output_size
) {
    static const char hex_digits[] = "0123456789abcdef";
    unsigned char digest[NODO_HASH_DIGEST_SIZE];
    char hex[NODO_HASH_BUFFER_SIZE];

    if (output == NULL) {
        return 0;
    }

    if (output_size < NODO_HASH_BUFFER_SIZE) {
        if (output_size != 0U) {
            output[0] = '\0';
        }
        return 0;
    }

    if (nodo_hash_digest(input, input_size, digest, sizeof(digest)) != 1) {
        output[0] = '\0';
        return 0;
    }

    for (unsigned int i = 0U; i < NODO_HASH_DIGEST_SIZE; ++i) {
        hex[i * 2U] = hex_digits[digest[i] >> 4U];
        hex[i * 2U + 1U] = hex_digits[digest[i] & 0x0fU];
    }

    hex[NODO_HASH_HEX_SIZE] = '\0';
    memcpy(output, hex, sizeof(hex));
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(hex, sizeof(hex));
    return 1;
}

int nodo_hash_string(
    const char* input,
    char* output,
    unsigned int output_size
) {
    if (input == NULL) {
        if (output != NULL && output_size != 0U) {
            output[0] = '\0';
        }
        return 0;
    }

    return nodo_hash_bytes(
        (const unsigned char*)input,
        (unsigned long long)strlen(input),
        output,
        output_size
    );
}
