#include "internal.h"

static struct kx_pgtable_info g_pginfo;

#ifdef KX_HOST_TEST
typedef uint64_t (*kx_test_p2v_fn_t)(uint64_t pa);
static kx_test_p2v_fn_t g_test_p2v_hook = NULL;

void kx_test_set_pgtable_p2v(kx_test_p2v_fn_t fn)
{
    g_test_p2v_hook = fn;
}
#endif

static uint32_t decode_tg0_shift(uint64_t tcr)
{
    uint32_t tg0 = (uint32_t)((tcr >> 14) & 3U);
    switch (tg0) {
    case 0: return 12U;
    case 2: return 14U;
    case 1: return 16U;
    default: return 12U;
    }
}

static uint32_t decode_tg1_shift(uint64_t tcr)
{
    uint32_t tg1 = (uint32_t)((tcr >> 30) & 3U);
    switch (tg1) {
    case 2: return 12U;
    case 1: return 14U;
    case 3: return 16U;
    default: return 12U;
    }
}

static uint32_t calc_levels(uint32_t page_shift, uint32_t va_bits)
{
    uint32_t stride = page_shift - 3U;
    for (uint32_t lvl = 0; lvl < 4U; lvl++) {
        uint32_t shift = page_shift + (3U - lvl) * stride;
        if (va_bits > shift)
            return 4U - lvl;
    }
    return 1U;
}

static uint32_t decode_normal_mair_mask(uint64_t mair)
{
    uint32_t mask = 0;
    for (uint32_t i = 0; i < 8U; i++) {
        uint8_t attr = (uint8_t)((mair >> (i * 8U)) & 0xffU);
        if ((attr & 0xf0U) != 0 && (attr & 0x0fU) != 0)
            mask |= (1U << i);
    }
    return mask;
}

void kx_pgtable_init_from_regs(uint64_t tcr, uint64_t mair,
                               uint64_t page_offset, uint64_t phys_offset,
                               int at_verified)
{
    kx_memset(&g_pginfo, 0, sizeof(g_pginfo));
    g_pginfo.tcr_el1  = tcr;
    g_pginfo.mair_el1 = mair;

    uint32_t t0sz = (uint32_t)(tcr & 0x3fU);
    uint32_t t1sz = (uint32_t)((tcr >> 16) & 0x3fU);
    uint32_t shift0 = decode_tg0_shift(tcr);
    uint32_t shift1 = decode_tg1_shift(tcr);
    uint32_t page_shift = shift1 ? shift1 : shift0;

    g_pginfo.page_shift       = page_shift;
    g_pginfo.page_size        = 1U << page_shift;
    g_pginfo.va_bits_user     = (t0sz < 64U) ? (64U - t0sz) : 39U;
    g_pginfo.va_bits_kern     = (t1sz < 64U) ? (64U - t1sz) : 39U;
    g_pginfo.levels_user      = calc_levels(shift0, g_pginfo.va_bits_user);
    g_pginfo.levels_kern      = calc_levels(page_shift, g_pginfo.va_bits_kern);
    g_pginfo.normal_mair_mask = decode_normal_mair_mask(mair);
    g_pginfo.page_offset      = page_offset;
    g_pginfo.phys_offset      = phys_offset;
    g_pginfo.at_verified      = at_verified ? 1U : 0U;
}

#if defined(__aarch64__) && !defined(KX_HOST_TEST)
static uint64_t arm64_at_s1e1r(uint64_t va, int *out_ok)
{
    uint64_t par = 0;
    uint64_t daif = 0;
    __asm__ volatile(
        "mrs %0, daif\n"
        "msr daifset, #2\n"
        "at s1e1r, %2\n"
        "isb\n"
        "mrs %1, par_el1\n"
        "msr daif, %0\n"
        : "=&r"(daif), "=r"(par)
        : "r"(va)
        : "memory"
    );
    if ((par & 1ULL) != 0) {
        if (out_ok)
            *out_ok = 0;
        return 0;
    }
    if (out_ok)
        *out_ok = 1;
    return (par & 0x0000fffffffff000ULL) | (va & 0xfffULL);
}
#endif

int32_t kx_pgtable_init(void)
{
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
    uint64_t tcr = 0;
    uint64_t mair = 0;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
    __asm__ volatile("mrs %0, mair_el1" : "=r"(mair));

    uint32_t t1sz = (uint32_t)((tcr >> 16) & 0x3fU);
    uint32_t va_bits = (t1sz < 64U) ? (64U - t1sz) : 39U;

    uint64_t phys_offset = 0;
    if (g_kx_hub.ksyms.memstart_addr_sym) {
        phys_offset = *(const volatile uint64_t *)(uintptr_t)g_kx_hub.ksyms.memstart_addr_sym;
    }

    uint64_t page_offset = (~0ULL) << va_bits;
    int verified = 0;

    void *probe = kx_kutil_alloc(64, KX_ALLOC_KERNEL | KX_ALLOC_ZERO);
    if (probe) {
        uint64_t pva = (uint64_t)(uintptr_t)probe;
        int at_ok = 0;
        uint64_t ppa = arm64_at_s1e1r(pva, &at_ok);
        if (at_ok) {
            uint64_t derived_po = pva - (ppa - phys_offset);
            if ((derived_po & 0x3fffffffULL) == 0) {
                page_offset = derived_po;
                verified = 1;
            }
        }
        kx_kutil_free(probe, KX_ALLOC_KERNEL);
    }

    kx_pgtable_init_from_regs(tcr, mair, page_offset, phys_offset, verified);
    return KX_OK;
#else
    uint64_t default_tcr = (25ULL << 0) | (0ULL << 14) | (25ULL << 16) | (2ULL << 30);
    uint64_t default_mair = 0x00000000bb44ff00ULL;
    kx_pgtable_init_from_regs(default_tcr, default_mair,
                              0xffffff8000000000ULL, 0x80000000ULL, 1);
    return KX_OK;
#endif
}

int32_t kx_pgtable_info_impl(struct kx_pgtable_info *out)
{
    if (!out)
        return -KX_EINVAL;
    *out = g_pginfo;
    return KX_OK;
}

uint64_t kx_virt_to_phys_impl(uint64_t va)
{
    if (va >= g_pginfo.page_offset) {
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
        int ok = 0;
        uint64_t pa = arm64_at_s1e1r(va, &ok);
        if (ok)
            return pa;
#endif
        return (va - g_pginfo.page_offset) + g_pginfo.phys_offset;
    }

#if defined(__aarch64__) && !defined(KX_HOST_TEST)
    int ok = 0;
    uint64_t pa = arm64_at_s1e1r(va, &ok);
    if (ok)
        return pa;
#endif
    return 0;
}

uint64_t kx_phys_to_virt_impl(uint64_t pa)
{
#ifdef KX_HOST_TEST
    if (g_test_p2v_hook)
        return g_test_p2v_hook(pa);
#endif
    if (pa < g_pginfo.phys_offset)
        return 0;
    return (pa - g_pginfo.phys_offset) + g_pginfo.page_offset;
}

int32_t kx_pgtable_entry_impl(uint64_t pgd_virt, uint64_t va,
                              struct kx_pte_result *out)
{
    if (!pgd_virt || !out)
        return -KX_EINVAL;

    kx_memset(out, 0, sizeof(*out));

    uint32_t is_kern = (va >> 63) & 1U;
    uint32_t page_shift = is_kern ? decode_tg1_shift(g_pginfo.tcr_el1)
                                  : decode_tg0_shift(g_pginfo.tcr_el1);
    if (page_shift != 12U && page_shift != 14U && page_shift != 16U)
        page_shift = g_pginfo.page_shift ? g_pginfo.page_shift : 12U;

    uint32_t va_bits = is_kern ? g_pginfo.va_bits_kern : g_pginfo.va_bits_user;
    uint32_t levels  = calc_levels(page_shift, va_bits);
    uint32_t start_lvl = 4U - levels;
    uint32_t stride = page_shift - 3U;
    uint64_t page_size = 1ULL << page_shift;
    uint64_t page_mask = page_size - 1ULL;
    uint64_t oa_mask = 0x0000fffffffff000ULL & ~page_mask;

    uint64_t clean_va = is_kern ? va : (va & ((1ULL << va_bits) - 1ULL));

    uint64_t table_virt = pgd_virt;

    for (uint32_t lvl = start_lvl; lvl < 4U; lvl++) {
        uint32_t shift = page_shift + (3U - lvl) * stride;
        uint32_t bits = stride;
        if (lvl == start_lvl && va_bits > shift && (va_bits - shift) < stride)
            bits = va_bits - shift;

        uint64_t idx = (clean_va >> shift) & ((1ULL << bits) - 1ULL);
        uint64_t entry_va = table_virt + idx * sizeof(uint64_t);
        uint64_t desc = *(const volatile uint64_t *)(uintptr_t)entry_va;

        if ((desc & 1ULL) == 0) {
            out->desc     = desc;
            out->pte_addr = entry_va;
            out->level    = lvl;
            out->valid    = 0;
            return -KX_ENOENT;
        }

        if (lvl < 3U) {
            if ((desc & 2ULL) == 0) {
                uint64_t block_size = 1ULL << shift;
                uint64_t block_mask = block_size - 1ULL;
                uint64_t block_pa = (desc & 0x0000fffffffff000ULL & ~block_mask)
                                  | (clean_va & block_mask);
                out->desc      = desc;
                out->pte_addr  = entry_va;
                out->phys_addr = block_pa;
                out->level     = lvl;
                out->is_block  = 1U;
                out->valid     = 1U;
                return KX_OK;
            }

            uint64_t next_pa = desc & oa_mask;
            uint64_t next_va = kx_phys_to_virt_impl(next_pa);
            if (!next_va)
                return -KX_EFAULT;
            table_virt = next_va;
        } else {
            if ((desc & 2ULL) == 0) {
                out->desc     = desc;
                out->pte_addr = entry_va;
                out->level    = 3U;
                out->valid    = 0;
                return -KX_ENOENT;
            }

            uint64_t pa = (desc & oa_mask) | (clean_va & page_mask);
            out->desc      = desc;
            out->pte_addr  = entry_va;
            out->phys_addr = pa;
            out->level     = 3U;
            out->is_block  = 0U;
            out->valid     = 1U;
            return KX_OK;
        }
    }

    return -KX_ENOENT;
}

uint64_t kx_pgtable_phys_impl(uint64_t pgd_virt, uint64_t va)
{
    struct kx_pte_result res;
    if (kx_pgtable_entry_impl(pgd_virt, va, &res) != KX_OK || !res.valid)
        return 0;
    return res.phys_addr;
}
