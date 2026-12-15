/* SPDX-License-Identifier: Apache-2.0 AND MIT */
#ifndef OQS_ABELLIAN_H
#define OQS_ABELLIAN_H

#include <stddef.h>
#include <openssl/types.h>

/*
 * Commutative entropy combiner. It does not replace OpenSSL/liboqs DRBGs;
 * it only combines independently requested DRBG outputs for provider-side
 * non-key-material decisions and tests.
 */
int oqs_abellian_bytes(OSSL_LIB_CTX *libctx, unsigned char *out, size_t outlen);

/* Uniform permutation of [0, count), using rejection sampling. */
int oqs_abellian_permute(OSSL_LIB_CTX *libctx, size_t *values, size_t count);

#endif
