/* SPDX-License-Identifier: Apache-2.0 AND MIT */
#include "oqs_abellian.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>

static int random_bytes(OSSL_LIB_CTX *libctx, unsigned char *buf, size_t len) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	return RAND_priv_bytes_ex(libctx, buf, len, 0) == 1;
#else
	(void)libctx;
	return RAND_priv_bytes(buf, len) == 1;
#endif
}

int oqs_abellian_bytes(OSSL_LIB_CTX *libctx, unsigned char *out, size_t outlen) {
	unsigned char left[32], right[32];
	unsigned int digest_len = 0;
	EVP_MD_CTX *ctx = NULL;
	size_t produced = 0;
	int ok = 0;

	if (out == NULL && outlen != 0)
		return 0;
	if (outlen == 0)
		return 1;

	ctx = EVP_MD_CTX_new();
	if (ctx == NULL || !random_bytes(libctx, left, sizeof(left))
		|| !random_bytes(libctx, right, sizeof(right)))
		goto end;
	for (size_t i = 0; i < sizeof(left); i++)
		left[i] ^= right[i];
	if (!EVP_DigestInit_ex(ctx, EVP_sha256(), NULL)
		|| !EVP_DigestUpdate(ctx, left, sizeof(left))
		|| !EVP_DigestFinal_ex(ctx, left, &digest_len))
		goto end;
	while (produced < outlen) {
		size_t take = outlen - produced;
		if (take > sizeof(left))
			take = sizeof(left);
		OPENSSL_memcpy(out + produced, left, take);
		produced += take;
		if (produced < outlen) {
			if (!random_bytes(libctx, right, sizeof(right)))
				goto end;
			for (size_t i = 0; i < sizeof(left); i++)
				left[i] ^= right[i];
		}
	}
	ok = 1;
end:
	OPENSSL_cleanse(left, sizeof(left));
	OPENSSL_cleanse(right, sizeof(right));
	EVP_MD_CTX_free(ctx);
	return ok;
}

int oqs_abellian_permute(OSSL_LIB_CTX *libctx, size_t *values, size_t count) {
	unsigned char random_word[sizeof(uint64_t)];
	size_t i;
	int ok = 0;

	if (values == NULL && count != 0)
		return 0;
	for (i = count; i > 1; i--) {
		uint64_t limit = UINT64_MAX - (UINT64_MAX % i);
		uint64_t word;
		do {
			if (!oqs_abellian_bytes(libctx, random_word, sizeof(random_word)))
				goto end;
			word = 0;
			for (size_t j = 0; j < sizeof(random_word); j++)
				word = (word << 8) | random_word[j];
		} while (word >= limit);
		{
			size_t selected = (size_t)(word % i);
			size_t tmp = values[i - 1];
			values[i - 1] = values[selected];
			values[selected] = tmp;
		}
	}
	ok = 1;
end:
	OPENSSL_cleanse(random_word, sizeof(random_word));
	return ok;
}
