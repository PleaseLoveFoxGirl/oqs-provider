/* SPDX-License-Identifier: Apache-2.0 AND MIT */
#include "oqs_abellian.h"

#include <openssl/crypto.h>
#include <stdio.h>

int main(void) {
	size_t values[32];
	unsigned char bytes[64];
	size_t i;

	for (i = 0; i < 32; i++)
		values[i] = i;
	if (!oqs_abellian_bytes(NULL, bytes, sizeof(bytes))
		|| !oqs_abellian_permute(NULL, values, 32))
		return 1;
	for (i = 0; i < 32; i++) {
		size_t j;
		for (j = 0; j < i; j++)
			if (values[i] == values[j])
				return 1;
		if (values[i] >= 32)
			return 1;
	}
	OPENSSL_cleanse(bytes, sizeof(bytes));
	puts("Abelian entropy combiner and uniform group permutation passed");
	return 0;
}
