/* SPDX-License-Identifier: Apache-2.0 AND MIT */
#ifndef OQS_MEMORY_H
#define OQS_MEMORY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	size_t page_size;
	size_t allocation_granularity;
	size_t region_size;
	unsigned readable : 1;
	unsigned writable : 1;
	unsigned executable : 1;
	unsigned large_page : 1;
} oqs_memory_page_info;

void *oqs_memory_zalloc(size_t size);
int oqs_memory_release(void **ptr);
int oqs_memory_query(const void *address, oqs_memory_page_info *info);

#ifdef __cplusplus
}
#endif
#endif
