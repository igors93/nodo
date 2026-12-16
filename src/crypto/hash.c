#include "crypto/hash.h"

#include <openssl/evp.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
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

    ok = EVP_DigestInit_ex(context, EVP_sha256(), NULL) == 1;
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

    if (!ok) {
        return 0;
    }

    memcpy(output, digest, NODO_HASH_DIGEST_SIZE);
    return 1;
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

void nodo_hash_bytes(
    const unsigned char* input,
    unsigned long long input_size,
    char* output,
    unsigned int output_size
) {
    unsigned char digest[NODO_HASH_DIGEST_SIZE];

    if (output == NULL || output_size < NODO_HASH_BUFFER_SIZE) {
        return;
    }

    output[0] = '\0';

    if (nodo_hash_digest(input, input_size, digest, sizeof(digest)) != 1) {
        return;
    }

    for (unsigned int i = 0U; i < NODO_HASH_DIGEST_SIZE; ++i) {
        (void)snprintf(
            output + (i * 2U),
            output_size - (i * 2U),
            "%02x",
            digest[i]
        );
    }

    output[NODO_HASH_HEX_SIZE] = '\0';
}

void nodo_hash_string(
    const char* input,
    char* output,
    unsigned int output_size
) {
    if (input == NULL) {
        nodo_hash_bytes(NULL, 0ULL, output, output_size);
        return;
    }

    nodo_hash_bytes(
        (const unsigned char*)input,
        (unsigned long long)strlen(input),
        output,
        output_size
    );
}
