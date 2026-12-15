/* SPDX-License-Identifier: Apache-2.0 AND MIT */
#include "oqs_memory.h"

#include <string.h>
#include <stdio.h>

int main(void) {
	void *ptr = oqs_memory_zalloc(4096);
	oqs_memory_page_info info;

	if (ptr == NULL || !oqs_memory_query(ptr, &info) || info.page_size == 0)
		return 1;
	memset(ptr, 0xA5, 4096);
	if (!oqs_memory_release(&ptr) || ptr != NULL)
		return 1;
	puts("Memory ownership and page query passed");
	return 0;
}
