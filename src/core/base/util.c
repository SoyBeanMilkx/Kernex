#include "internal.h"

#ifdef KX_HOST_TEST
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#endif

void *kx_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--)
        *d++ = *s++;
    return dst;
}

void *kx_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--)
        *d++ = (uint8_t)c;
    return dst;
}

int kx_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i])
            return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

size_t kx_strlen(const char *s)
{
    size_t len = 0;
    if (!s)
        return 0;
    while (s[len])
        len++;
    return len;
}

int kx_strcmp(const char *a, const char *b)
{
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

int kx_strncmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i])
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        if (a[i] == '\0')
            return 0;
    }
    return 0;
}

size_t kx_strlcpy(char *dst, const char *src, size_t size)
{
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
void *memcpy(void *dst, const void *src, size_t n)
{
    return kx_memcpy(dst, src, n);
}

void *memset(void *dst, int c, size_t n)
{
    return kx_memset(dst, c, n);
}

void *memmove(void *dst, const void *src, size_t n)
{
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

int memcmp(const void *a, const void *b, size_t n)
{
    return kx_memcmp(a, b, n);
}
#endif

void kx_spin_lock_irqsave_impl(kx_spinlock_t *lock, uint64_t *irq_flags)
{
    uint64_t daif = 0;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
    __asm__ volatile(
        "mrs %0, daif\n"
        "msr daifset, #2\n"
        : "=r"(daif)
        :
        : "memory"
    );
#endif
    if (irq_flags)
        *irq_flags = daif;
    kx_raw_spin_lock(lock);
}

void kx_spin_unlock_irqrestore_impl(kx_spinlock_t *lock, uint64_t irq_flags)
{
    kx_raw_spin_unlock(lock);
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
    __asm__ volatile(
        "msr daif, %0\n"
        :
        : "r"(irq_flags)
        : "memory"
    );
#else
    (void)irq_flags;
#endif
}

void kx_flush_icache_range(uint64_t start, uint64_t end)
{
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
    uint64_t iline = 4ULL << (ctr & 0xf);

    uint64_t addr = start & ~(dline - 1);
    for (; addr < end; addr += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(addr) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");

    addr = start & ~(iline - 1);
    for (; addr < end; addr += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(addr) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
#else
    (void)start;
    (void)end;
#endif
}

uint64_t kx_get_current_task(void)
{
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
    uint64_t t = 0;
    __asm__ volatile("mrs %0, sp_el0" : "=r"(t));
    return t;
#else
    return 0;
#endif
}

uint64_t kx_read_cntvct(void)
{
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

uint64_t kx_generate_token(uint64_t seed)
{
    uint64_t x = kx_read_cntvct() ^ seed ^ (uint64_t)(uintptr_t)&g_kx_hub ^ 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    x = x ^ (x >> 31);
    if (x == 0)
        x = 0x58454e52454b0001ULL;
    return x;
}

void *kx_alloc_exec_mem(uint64_t size, uint32_t *out_kind)
{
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

void kx_free_exec_mem(void *ptr, uint32_t kind)
{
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

int kx_set_mem_rw(uint64_t addr, uint64_t size)
{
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

int kx_set_mem_rx(uint64_t addr, uint64_t size)
{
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

void kx_kutil_init_offsets(void)
{
    struct kx_kern_offsets *o = &g_kx_hub.offs;
    kx_memset(o, 0, sizeof(*o));
    o->task_pid           = -1;
    o->task_tgid          = -1;
    o->task_mm            = -1;
    o->task_active_mm     = -1;
    o->task_cred          = -1;
    o->task_real_cred     = -1;
    o->task_stack         = -1;
    o->pt_regs_size       = -1;
    o->mm_pgd             = -1;
    o->cred_uid           = -1;
    o->cred_euid          = -1;
    o->cred_cap_effective = -1;

    if (kx_btf_available_impl()) {
        o->task_pid           = kx_btf_member_offset_impl("task_struct", "pid");
        o->task_tgid          = kx_btf_member_offset_impl("task_struct", "tgid");
        o->task_mm            = kx_btf_member_offset_impl("task_struct", "mm");
        o->task_active_mm     = kx_btf_member_offset_impl("task_struct", "active_mm");
        o->task_cred          = kx_btf_member_offset_impl("task_struct", "cred");
        o->task_real_cred     = kx_btf_member_offset_impl("task_struct", "real_cred");
        o->task_stack         = kx_btf_member_offset_impl("task_struct", "stack");
        o->pt_regs_size       = kx_btf_struct_size_impl("pt_regs");
        o->mm_pgd             = kx_btf_member_offset_impl("mm_struct", "pgd");
        o->cred_uid           = kx_btf_member_offset_impl("cred", "uid");
        o->cred_euid          = kx_btf_member_offset_impl("cred", "euid");
        o->cred_cap_effective = kx_btf_member_offset_impl("cred", "cap_effective");
        if (o->task_pid >= 0 && o->task_tgid >= 0 && o->task_cred >= 0 && o->cred_uid >= 0) {
            o->valid = 1;
            return;
        }
    }

    if (o->cred_uid < 0)
        o->cred_uid = 4;
    if (o->cred_euid < 0)
        o->cred_euid = 20;
    if (o->cred_cap_effective < 0)
        o->cred_cap_effective = 56;
    o->valid = (o->task_pid >= 0 && o->task_tgid >= 0 && o->task_cred >= 0) ? 1 : 0;
}

#ifdef KX_HOST_TEST
static uint32_t g_mock_uid = 0;
static int32_t  g_mock_tid = 1001;
static int32_t  g_mock_tgid = 1000;
static uint64_t g_mock_mm = 0xffff000010000000ULL;
static uint64_t g_mock_cap_eff = (1ULL << 19) | (1ULL << 21);

void kx_test_set_mock_task(uint32_t uid, int32_t tgid, int32_t tid,
                           uint64_t mm, uint64_t cap_eff)
{
    g_mock_uid = uid;
    g_mock_tgid = tgid;
    g_mock_tid = tid;
    g_mock_mm = mm;
    g_mock_cap_eff = cap_eff;
}
#endif

uint32_t kx_kutil_current_uid(void)
{
#ifdef KX_HOST_TEST
    return g_mock_uid;
#else
    uint64_t task = kx_get_current_task();
    if (!task || g_kx_hub.offs.task_cred < 0 || g_kx_hub.offs.cred_uid < 0)
        return (uint32_t)-1;
    uint64_t cred = *(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_cred);
    if (!cred)
        return (uint32_t)-1;
    return *(const volatile uint32_t *)(uintptr_t)(cred + (uint64_t)g_kx_hub.offs.cred_uid);
#endif
}

int32_t kx_kutil_current_tid(void)
{
#ifdef KX_HOST_TEST
    return g_mock_tid;
#else
    uint64_t task = kx_get_current_task();
    if (!task || g_kx_hub.offs.task_pid < 0)
        return -1;
    return *(const volatile int32_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_pid);
#endif
}

int32_t kx_kutil_current_tgid(void)
{
#ifdef KX_HOST_TEST
    return g_mock_tgid;
#else
    uint64_t task = kx_get_current_task();
    if (!task || g_kx_hub.offs.task_tgid < 0)
        return -1;
    return *(const volatile int32_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_tgid);
#endif
}

uint64_t kx_kutil_current_mm(void)
{
#ifdef KX_HOST_TEST
    return g_mock_mm;
#else
    uint64_t task = kx_get_current_task();
    if (!task || g_kx_hub.offs.task_mm < 0)
        return 0;
    return *(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_mm);
#endif
}

uint64_t kx_kutil_time_ns(void)
{
#ifndef KX_HOST_TEST
    if (g_kx_hub.ksyms.ktime_get_ns)
        return g_kx_hub.ksyms.ktime_get_ns();
#endif
    return kx_read_cntvct();
}

int32_t kx_kutil_auth_check(uint32_t req_flags)
{
    uint32_t uid = kx_kutil_current_uid();
    uint64_t cap_eff = 0;

#ifdef KX_HOST_TEST
    cap_eff = g_mock_cap_eff;
#else
    uint64_t task = kx_get_current_task();
    if (task && g_kx_hub.offs.task_cred >= 0 && g_kx_hub.offs.cred_cap_effective >= 0) {
        uint64_t cred = *(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_cred);
        if (cred)
            cap_eff = *(const volatile uint64_t *)(uintptr_t)(cred + (uint64_t)g_kx_hub.offs.cred_cap_effective);
    }
#endif

    if (req_flags == 0)
        req_flags = KX_AUTH_ROOT | KX_AUTH_CAP_SYS_PTRACE;

    if ((req_flags & KX_AUTH_ROOT) && uid == 0)
        return KX_OK;
    if ((req_flags & KX_AUTH_CAP_SYS_PTRACE) && (cap_eff & (1ULL << 19)))
        return KX_OK;
    if ((req_flags & KX_AUTH_CAP_SYS_ADMIN) && (cap_eff & (1ULL << 21)))
        return KX_OK;

    return -KX_EPERM;
}

int64_t kx_kutil_copy_from_user(void *dst, const void *usrc, uint64_t len)
{
    if (!dst || !usrc)
        return -KX_EFAULT;
    if (len == 0)
        return 0;
#ifdef KX_HOST_TEST
    kx_memcpy(dst, usrc, (size_t)len);
    return 0;
#else
    if (g_kx_hub.ksyms.raw_copy_from_user) {
        uint64_t rem = g_kx_hub.ksyms.raw_copy_from_user(dst, usrc, len);
        return rem ? -KX_EFAULT : 0;
    }
    return -KX_ENOSYS;
#endif
}

int64_t kx_kutil_copy_to_user(void *udst, const void *src, uint64_t len)
{
    if (!udst || !src)
        return -KX_EFAULT;
    if (len == 0)
        return 0;
#ifdef KX_HOST_TEST
    kx_memcpy(udst, src, (size_t)len);
    return 0;
#else
    if (g_kx_hub.ksyms.raw_copy_to_user) {
        uint64_t rem = g_kx_hub.ksyms.raw_copy_to_user(udst, src, len);
        return rem ? -KX_EFAULT : 0;
    }
    return -KX_ENOSYS;
#endif
}

int64_t kx_kutil_copy_from_user_nofault(void *dst, const void *usrc, uint64_t len)
{
    if (!dst || !usrc)
        return -KX_EFAULT;
    if (len == 0)
        return 0;
#ifdef KX_HOST_TEST
    kx_memcpy(dst, usrc, (size_t)len);
    return 0;
#else
    if (g_kx_hub.ksyms.copy_from_user_nofault)
        return g_kx_hub.ksyms.copy_from_user_nofault(dst, usrc, len);
    return kx_kutil_copy_from_user(dst, usrc, len);
#endif
}

void *kx_kutil_alloc(uint64_t size, uint32_t flags)
{
    if (size == 0)
        return NULL;
#ifdef KX_HOST_TEST
    void *p = (flags & KX_ALLOC_ZERO) ? calloc(1, (size_t)size) : malloc((size_t)size);
    return p;
#else
    void *p = NULL;
    if (flags & KX_ALLOC_VMALLOC) {
        if (g_kx_hub.ksyms.vmalloc)
            p = g_kx_hub.ksyms.vmalloc(size);
    } else if (g_kx_hub.ksyms.kmalloc) {
        uint32_t gfp = (flags & KX_ALLOC_ATOMIC) ? 0x0a20U : 0x0cc0U;
        p = g_kx_hub.ksyms.kmalloc(size, gfp);
    }
    if (p && (flags & KX_ALLOC_ZERO))
        kx_memset(p, 0, (size_t)size);
    return p;
#endif
}

void kx_kutil_free(void *ptr, uint32_t flags)
{
    if (!ptr)
        return;
#ifdef KX_HOST_TEST
    (void)flags;
    free(ptr);
#else
    if (flags & KX_ALLOC_VMALLOC) {
        if (g_kx_hub.ksyms.vfree)
            g_kx_hub.ksyms.vfree(ptr);
    } else if (g_kx_hub.ksyms.kfree) {
        g_kx_hub.ksyms.kfree(ptr);
    }
#endif
}

void kx_kutil_log(uint32_t level, const char *fmt, ...)
{
#ifdef KX_HOST_TEST
    (void)level;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
#else
    (void)level;
    if (!g_kx_hub.ksyms.printk || !fmt)
        return;
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    uint64_t a0 = __builtin_va_arg(ap, uint64_t);
    uint64_t a1 = __builtin_va_arg(ap, uint64_t);
    uint64_t a2 = __builtin_va_arg(ap, uint64_t);
    uint64_t a3 = __builtin_va_arg(ap, uint64_t);
    uint64_t a4 = __builtin_va_arg(ap, uint64_t);
    uint64_t a5 = __builtin_va_arg(ap, uint64_t);
    __builtin_va_end(ap);
    g_kx_hub.ksyms.printk(fmt, a0, a1, a2, a3, a4, a5);
#endif
}
