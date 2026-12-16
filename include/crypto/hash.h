#ifndef NODO_CRYPTO_HASH_H
#define NODO_CRYPTO_HASH_H

#define NODO_HASH_DIGEST_SIZE 32
#define NODO_HASH_HEX_SIZE 64
#define NODO_HASH_BUFFER_SIZE 65

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Nodo hash boundary.
 *
 * Current implementation:
 * SHA-256. The binary digest functions below are the protocol entry point;
 * C++ code uses them through crypto::Hash256 and crypto::sha256, which hold
 * hashes as 32 raw bytes and treat failure as fatal.
 *
 * Security note:
 * The boundary remains intentionally small so production deployments can later
 * swap this internal implementation for an audited provider/library without
 * rewriting the blockchain core.
 */
const char* nodo_hash_algorithm_name(void);

/*
 * SHA-256 over the concatenation of `count` parts. Writes exactly
 * NODO_HASH_DIGEST_SIZE bytes to `output` and returns 1 on success. Returns 0
 * on any failure (invalid arguments or provider error); the caller must then
 * treat the output as undefined and must not use it.
 */
int nodo_hash_digest_parts(
    const unsigned char* const* parts,
    const unsigned long long* part_sizes,
    unsigned int count,
    unsigned char* output,
    unsigned int output_size
);

/* Single-part form of nodo_hash_digest_parts. */
int nodo_hash_digest(
    const unsigned char* input,
    unsigned long long input_size,
    unsigned char* output,
    unsigned int output_size
);

/*
 * Legacy hexadecimal helpers for textual identifiers of the development
 * text formats. They write an empty string on failure (roadmap 2.3); protocol
 * hashes must use the binary functions above.
 */
void nodo_hash_bytes(
    const unsigned char* input,
    unsigned long long input_size,
    char* output,
    unsigned int output_size
);

void nodo_hash_string(
    const char* input,
    char* output,
    unsigned int output_size
);

#ifdef __cplusplus
}
#endif

#endif
