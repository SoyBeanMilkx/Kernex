#include "base.h"

#ifdef KX_HOST_TEST
#include <stdlib.h>
#include <time.h>
#endif

void *kx_memcpy(void *dst, const void *src, size_t n) {
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
	return dst;
}

void *kx_memset(void *dst, int c, size_t n) {
	uint8_t *d = (uint8_t *)dst;
	while (n--)
		*d++ = (uint8_t)c;
	return dst;
}

int kx_memcmp(const void *a, const void *b, size_t n) {
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;
	for (size_t i = 0; i < n; i++) {
		if (pa[i] != pb[i])
			return (int)pa[i] - (int)pb[i];
	}
	return 0;
}

size_t kx_strlen(const char *s) {
	size_t len = 0;
	if (!s)
		return 0;
	while (s[len])
		len++;
	return len;
}

int kx_strcmp(const char *a, const char *b) {
	if (a == b)
		return 0;
	if (!a)
		return -1;
	if (!b)
		return 1;
	while (*a && (*a == *b)) {
		a++;
		b++;
	}
	return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int kx_strncmp(const char *a, const char *b, size_t n) {
	for (size_t i = 0; i < n; i++) {
		if (a[i] != b[i])
			return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
		if (a[i] == '\0')
			return 0;
	}
	return 0;
}

size_t kx_strlcpy(char *dst, const char *src, size_t size) {
	size_t slen = kx_strlen(src);
	if (size > 0) {
		size_t copy = (slen >= size) ? (size - 1) : slen;
		if (copy > 0)
			kx_memcpy(dst, src, copy);
		dst[copy] = '\0';
	}
	return slen;
}

#ifndef KX_HOST_TEST
void *memcpy(void *dst, const void *src, size_t n) {
	return kx_memcpy(dst, src, n);
}

void *memset(void *dst, int c, size_t n) {
	return kx_memset(dst, c, n);
}

void *memmove(void *dst, const void *src, size_t n) {
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	if (d < s) {
		while (n--)
			*d++ = *s++;
	} else if (d > s) {
		d += n;
		s += n;
		while (n--)
			*--d = *--s;
	}
	return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
	return kx_memcmp(a, b, n);
}
#endif

void kx_spin_lock_irqsave_impl(kx_spinlock_t *lock, uint64_t *irq_flags) {
	uint64_t daif = 0;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
	__asm__ volatile("mrs %0, daif\n"
			 "msr daifset, #2\n"
		: "=r"(daif)
		:
		: "memory");
#endif
	if (irq_flags)
		*irq_flags = daif;
	kx_raw_spin_lock(lock);
}

void kx_spin_unlock_irqrestore_impl(kx_spinlock_t *lock, uint64_t irq_flags) {
	kx_raw_spin_unlock(lock);
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
	__asm__ volatile("msr daif, %0\n" : : "r"(irq_flags) : "memory");
#else
	(void)irq_flags;
#endif
}

void kx_flush_icache_range(uint64_t start, uint64_t end) {
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
	uint64_t ctr = 0;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
	uint64_t iline = 4ULL << (ctr & 0xf);

	uint64_t addr = start & ~(dline - 1);
	for (; addr < end; addr += dline)
		__asm__ volatile("dc cvau, %0" ::"r"(addr) : "memory");
	__asm__ volatile("dsb ish" ::: "memory");

	addr = start & ~(iline - 1);
	for (; addr < end; addr += iline)
		__asm__ volatile("ic ivau, %0" ::"r"(addr) : "memory");
	__asm__ volatile("dsb ish\nisb" ::: "memory");
#else
	(void)start;
	(void)end;
#endif
}

uint64_t kx_get_current_task(void) {
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
	uint64_t t = 0;
	__asm__ volatile("mrs %0, sp_el0" : "=r"(t));
	return t;
#else
	return 0;
#endif
}

uint64_t kx_read_cntvct(void) {
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
	uint64_t cnt = 0;
	__asm__ volatile("mrs %0, cntvct_el0" : "=r"(cnt));
	return cnt;
#elif defined(KX_HOST_TEST)
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#else
	return 0x123456789abcdef0ULL;
#endif
}

uint64_t kx_generate_token(uint64_t seed) {
	uint64_t x =
		kx_read_cntvct() ^ seed ^ (uint64_t)(uintptr_t)&g_kx_hub ^ 0x9e3779b97f4a7c15ULL;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	x = x ^ (x >> 31);
	if (x == 0)
		x = 0x58454e52454b0001ULL;
	return x;
}

void *kx_alloc_exec_mem(uint64_t size, uint32_t *out_kind) {
#ifdef KX_HOST_TEST
	void *p = calloc(1, (size_t)size);
	if (out_kind)
		*out_kind = KX_HUB_ALLOC_MODULE_ALLOC;
	return p;
#else
	if (g_kx_hub.ksyms.execmem_alloc) {
		void *p = g_kx_hub.ksyms.execmem_alloc(0, size);
		if (p) {
			if (out_kind)
				*out_kind = KX_HUB_ALLOC_EXECMEM;
			return p;
		}
	}
	if (g_kx_hub.ksyms.module_alloc) {
		void *p = g_kx_hub.ksyms.module_alloc(size);
		if (p) {
			if (out_kind)
				*out_kind = KX_HUB_ALLOC_MODULE_ALLOC;
			return p;
		}
	}
	return NULL;
#endif
}

void kx_free_exec_mem(void *ptr, uint32_t kind) {
	if (!ptr)
		return;
#ifdef KX_HOST_TEST
	(void)kind;
	free(ptr);
#else
	if (kind == KX_HUB_ALLOC_EXECMEM && g_kx_hub.ksyms.execmem_free) {
		g_kx_hub.ksyms.execmem_free(ptr);
		return;
	}
	if (g_kx_hub.ksyms.vfree)
		g_kx_hub.ksyms.vfree(ptr);
#endif
}

int kx_set_mem_rw(uint64_t addr, uint64_t size) {
#ifdef KX_HOST_TEST
	(void)addr;
	(void)size;
	return 0;
#else
	uint64_t pg = g_kx_hub.page_size ? g_kx_hub.page_size : 4096U;
	uint64_t aligned = KX_ALIGN_DOWN(addr, pg);
	int npages = (int)((KX_ALIGN_UP(addr + size, pg) - aligned) / pg);
	if (g_kx_hub.ksyms.set_memory_rw)
		return g_kx_hub.ksyms.set_memory_rw(aligned, npages);
	return 0;
#endif
}

int kx_set_mem_rx(uint64_t addr, uint64_t size) {
#ifdef KX_HOST_TEST
	(void)addr;
	(void)size;
	return 0;
#else
	uint64_t pg = g_kx_hub.page_size ? g_kx_hub.page_size : 4096U;
	uint64_t aligned = KX_ALIGN_DOWN(addr, pg);
	int npages = (int)((KX_ALIGN_UP(addr + size, pg) - aligned) / pg);
	int rc = 0;
	if (g_kx_hub.ksyms.set_memory_ro)
		rc = g_kx_hub.ksyms.set_memory_ro(aligned, npages);
	if (g_kx_hub.ksyms.set_memory_x) {
		int rc2 = g_kx_hub.ksyms.set_memory_x(aligned, npages);
		if (rc == 0)
			rc = rc2;
	}
	kx_flush_icache_range(addr, addr + size);
	return rc;
#endif
}
