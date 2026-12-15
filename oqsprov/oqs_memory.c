/* SPDX-License-Identifier: Apache-2.0 AND MIT */
#include "oqs_memory.h"

#include <openssl/crypto.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

#define OQS_MEMORY_MAGIC UINT64_C(0x4f51534d454d3031)

typedef struct {
	uint64_t magic;
	size_t size;
} oqs_memory_header;

void *oqs_memory_zalloc(size_t size) {
	size_t total;
	oqs_memory_header *header;

	if (size > SIZE_MAX - sizeof(*header))
		return NULL;
	total = sizeof(*header) + size;
	header = OPENSSL_zalloc(total);
	if (header == NULL)
		return NULL;
	header->magic = OQS_MEMORY_MAGIC;
	header->size = size;
	return header + 1;
}

int oqs_memory_release(void **ptr) {
	oqs_memory_header *header;

	if (ptr == NULL || *ptr == NULL)
		return 1;
	header = ((oqs_memory_header *)*ptr) - 1;
	if (header->magic != OQS_MEMORY_MAGIC)
		return 0;
	header->magic = 0;
	OPENSSL_clear_free(header, sizeof(*header) + header->size);
	*ptr = NULL;
	return 1;
}

int oqs_memory_query(const void *address, oqs_memory_page_info *info) {
	if (address == NULL || info == NULL)
		return 0;
	memset(info, 0, sizeof(*info));
#ifdef _WIN32
	{
		SYSTEM_INFO system_info;
		MEMORY_BASIC_INFORMATION mbi;
		SIZE_T queried;
		DWORD protect;
		SIZE_T large_page;

		GetSystemInfo(&system_info);
		info->page_size = system_info.dwPageSize;
		info->allocation_granularity = system_info.dwAllocationGranularity;
		queried = VirtualQuery(address, &mbi, sizeof(mbi));
		if (queried != sizeof(mbi))
			return 0;
		info->region_size = (size_t)mbi.RegionSize;
		protect = mbi.Protect;
		info->readable = (protect & (PAGE_READONLY | PAGE_READWRITE |
									 PAGE_WRITECOPY | PAGE_EXECUTE_READ |
									 PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
		info->writable = (protect & (PAGE_READWRITE | PAGE_WRITECOPY |
									 PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
		info->executable = (protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
									   PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
		large_page = GetLargePageMinimum();
		info->large_page = large_page != 0 &&
						   ((uintptr_t)mbi.BaseAddress % large_page) == 0 &&
						   ((size_t)mbi.RegionSize % large_page) == 0;
		return 1;
	}
#else
	info->page_size = (size_t)sysconf(_SC_PAGESIZE);
	info->allocation_granularity = info->page_size;
	info->region_size = info->page_size;
	return info->page_size != 0;
#endif
}
