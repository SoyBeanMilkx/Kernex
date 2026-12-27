#include "internal.h"

_Static_assert(__builtin_offsetof(struct kx_hook_args, arg) == 0, "arg offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, x8) == 96, "x8 offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, lr) == 104, "lr offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, ret) == 112, "ret offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, ret1) == 120, "ret1 offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, origin) == 128, "origin offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, local) == 136, "local offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, skip_origin) == 200, "skip_origin offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, flags) == 204, "flags offset mismatch");
_Static_assert(__builtin_offsetof(struct kx_hook_args, udata) == 208, "udata offset mismatch");
_Static_assert(sizeof(struct kx_hook_args) == 216, "kx_hook_args size mismatch");

#define KX_SLOT_STUB_SIZE     32U
#define KX_SLOT_ORIGIN_OFF    32U
#define KX_SLOT_ORIGIN_SIZE   (KX_TRAMP_MAX_INSNS * 4U)
#define KX_SLOT_EXEC_STRIDE   (KX_SLOT_STUB_SIZE + KX_SLOT_ORIGIN_SIZE)

#define KX_SLOT_FREE          0U
#define KX_SLOT_ACTIVE        1U
#define KX_SLOT_DRAINING      2U

#define KX_REENTER_SLOTS      8U

struct kx_hook_node {
    volatile uint32_t active;
    volatile uint32_t enabled;
    uint32_t          client_id;
    int32_t           priority;
    uint32_t          flags;
    uint32_t          reserved;
    uint64_t          handle;
    kx_hook_cb_t      before;
    kx_hook_cb_t      after;
    void             *udata;
    volatile uint64_t active_tasks[KX_REENTER_SLOTS];
};

struct kx_hook_slot {
    volatile uint32_t      state;
    volatile uint32_t      inflight;
    uint32_t               chain_count;
    uint32_t               is_replace;
    uint64_t               target_addr;
    uint64_t               stub_addr;
    uint64_t               origin_addr;
    struct kx_reloc_result reloc;
    struct kx_hook_node    nodes[KX_MAX_HOOK_CHAIN];
};

struct kx_hook_mgr {
    kx_spinlock_t       lock;
    volatile uint32_t   patch_mutex;
    uint8_t            *exec_pool;
    uint64_t            exec_pool_size;
    uint32_t            exec_pool_kind;
    volatile uint32_t   blocked_slots;
    uint64_t            next_handle;
    struct kx_hook_slot slots[KX_MAX_HOOK_SLOTS];
};

static struct kx_hook_mgr g_hooks;

#ifdef KX_HOST_TEST
typedef int  (*kx_test_patch_fn_t)(uint64_t addr, const uint32_t *insns, uint32_t cnt);
typedef void (*kx_test_origin_fn_t)(uint64_t target_addr, struct kx_hook_args *args);
typedef int  (*kx_test_sym_size_fn_t)(uint64_t addr, uint64_t *size, uint64_t *offset);

static kx_test_patch_fn_t    g_test_patch_fn    = NULL;
static kx_test_origin_fn_t   g_test_origin_fn   = NULL;
static kx_test_sym_size_fn_t g_test_sym_size_fn = NULL;
static uint32_t              g_test_rcu_syncs   = 0;
static uint32_t              g_test_nosync_cnt  = 0;
static uint32_t              g_test_stopm_cnt   = 0;
static uint32_t              g_test_msleep_cnt  = 0;

void kx_test_hook_set_mocks(kx_test_patch_fn_t patch_fn, kx_test_origin_fn_t origin_fn)
{
    g_test_patch_fn    = patch_fn;
    g_test_origin_fn   = origin_fn;
    g_test_sym_size_fn = NULL;
    g_test_rcu_syncs   = 0;
    g_test_nosync_cnt  = 0;
    g_test_stopm_cnt   = 0;
    g_test_msleep_cnt  = 0;
}

void kx_test_hook_set_sym_size_mock(kx_test_sym_size_fn_t fn)
{
    g_test_sym_size_fn = fn;
}

uint32_t kx_test_hook_get_rcu_syncs(void)  { return g_test_rcu_syncs; }
uint32_t kx_test_hook_get_nosync_cnt(void) { return g_test_nosync_cnt; }
uint32_t kx_test_hook_get_stopm_cnt(void)  { return g_test_stopm_cnt; }
uint32_t kx_test_hook_get_msleep_cnt(void) { return g_test_msleep_cnt; }

void kx_test_hook_bump_inflight(uint64_t target_addr, int delta)
{
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        if (g_hooks.slots[i].target_addr == target_addr &&
            kx_atomic_load_acq(&g_hooks.slots[i].state) != KX_SLOT_FREE) {
            if (delta > 0)
                kx_atomic_add_fetch(&g_hooks.slots[i].inflight, (uint32_t)delta);
            else
                kx_atomic_sub_fetch(&g_hooks.slots[i].inflight, (uint32_t)(-delta));
            return;
        }
    }
}

void kx_hook_common_entry(void) {}

void kx_hook_invoke_origin(uint64_t origin_addr, struct kx_hook_args *args)
{
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        if (g_hooks.slots[i].origin_addr == origin_addr) {
            if (g_test_origin_fn)
                g_test_origin_fn(g_hooks.slots[i].target_addr, args);
            return;
        }
    }
    if (g_test_origin_fn)
        g_test_origin_fn(origin_addr, args);
}

void kx_test_hook_simulate_call(uint64_t target_addr, struct kx_hook_args *args)
{
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        if (kx_atomic_load_acq(&g_hooks.slots[i].state) == KX_SLOT_ACTIVE &&
            g_hooks.slots[i].target_addr == target_addr) {
            kx_hook_dispatch_c(i, args);
            return;
        }
    }
    if (g_test_origin_fn)
        g_test_origin_fn(target_addr, args);
}
#endif

static void patch_mutex_lock(void)
{
    uint32_t exp = 0;
    while (!kx_atomic_cmpxchg(&g_hooks.patch_mutex, &exp, 1U)) {
        exp = 0;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
        __asm__ volatile("yield" ::: "memory");
#endif
    }
}

static void patch_mutex_unlock(void)
{
    kx_atomic_store_rel(&g_hooks.patch_mutex, 0U);
}

static void kx_sync_rcu(void)
{
#ifdef KX_HOST_TEST
    g_test_rcu_syncs++;
#else
    if (g_kx_hub.ksyms.synchronize_rcu)
        g_kx_hub.ksyms.synchronize_rcu();
#endif
}

static void kx_sleep_1ms(void)
{
#ifdef KX_HOST_TEST
    g_test_msleep_cnt++;
#else
    if (g_kx_hub.ksyms.msleep) {
        g_kx_hub.ksyms.msleep(1U);
    } else {
        for (volatile uint32_t s = 0; s < 50000U; s++) {
#if defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
        }
    }
#endif
}

static int32_t kx_patch_kernel_text(uint64_t addr, const uint32_t *insns, uint32_t cnt)
{
    if (cnt == 0U || cnt > KX_MAX_PATCH_INSNS)
        return -KX_EINVAL;

#ifdef KX_HOST_TEST
    if (cnt == 1U)
        g_test_nosync_cnt++;
    else
        g_test_stopm_cnt++;
    if (g_test_patch_fn)
        return g_test_patch_fn(addr, insns, cnt);
    kx_memcpy((void *)(uintptr_t)addr, insns, (size_t)cnt * 4U);
    return KX_OK;
#else
    if (cnt == 1U && g_kx_hub.ksyms.aarch64_insn_patch_text_nosync) {
        int rc = g_kx_hub.ksyms.aarch64_insn_patch_text_nosync(
            (void *)(uintptr_t)addr, insns[0]);
        if (rc == 0)
            return KX_OK;
    }
    if (!g_kx_hub.ksyms.aarch64_insn_patch_text)
        return -KX_ENOSYS;

    void *addrs[KX_MAX_PATCH_INSNS];
    uint32_t words[KX_MAX_PATCH_INSNS];
    for (uint32_t i = 0; i < cnt; i++) {
        addrs[i] = (void *)(uintptr_t)(addr + (uint64_t)i * 4ULL);
        words[i] = insns[i];
    }
    int rc = g_kx_hub.ksyms.aarch64_insn_patch_text(addrs, words, (int)cnt);
    return (rc == 0) ? KX_OK : rc;
#endif
}

static int32_t kx_write_rx_trampoline(uint64_t dst_addr, const uint32_t *words, uint32_t cnt)
{
    if (cnt == 0U || cnt > KX_TRAMP_MAX_INSNS)
        return -KX_EINVAL;

#ifdef KX_HOST_TEST
    kx_memcpy((void *)(uintptr_t)dst_addr, words, (size_t)cnt * 4U);
    return KX_OK;
#else
    if (g_kx_hub.ksyms.aarch64_insn_patch_text_nosync) {
        int all_ok = 1;
        for (uint32_t i = 0; i < cnt; i++) {
            int rc = g_kx_hub.ksyms.aarch64_insn_patch_text_nosync(
                (void *)(uintptr_t)(dst_addr + (uint64_t)i * 4ULL), words[i]);
            if (rc != 0) {
                all_ok = 0;
                break;
            }
        }
        if (all_ok)
            return KX_OK;
    }

    if (g_kx_hub.ksyms.aarch64_insn_patch_text) {
        void *addrs[16];
        uint32_t batch[16];
        uint32_t off = 0;
        int all_ok = 1;
        while (off < cnt) {
            uint32_t n = KX_MIN(cnt - off, 16U);
            for (uint32_t i = 0; i < n; i++) {
                addrs[i] = (void *)(uintptr_t)(dst_addr + (uint64_t)(off + i) * 4ULL);
                batch[i] = words[off + i];
            }
            if (g_kx_hub.ksyms.aarch64_insn_patch_text(addrs, batch, (int)n) != 0) {
                all_ok = 0;
                break;
            }
            off += n;
        }
        if (all_ok)
            return KX_OK;
    }

    uint64_t pool_base = (uint64_t)(uintptr_t)g_hooks.exec_pool;
    kx_set_mem_rw(pool_base, g_hooks.exec_pool_size);
    kx_memcpy((void *)(uintptr_t)dst_addr, words, (size_t)cnt * 4U);
    kx_set_mem_rx(pool_base, g_hooks.exec_pool_size);
    return KX_OK;
#endif
}

static uint32_t query_target_func_avail_bytes(uint64_t addr)
{
    uint64_t sym_size = 0, sym_off = 0;
#ifdef KX_HOST_TEST
    if (g_test_sym_size_fn && g_test_sym_size_fn(addr, &sym_size, &sym_off) != 0 &&
        sym_size > sym_off) {
        uint64_t rem = sym_size - sym_off;
        return (rem > 0xffffffffULL) ? 0xffffffffU : (uint32_t)rem;
    }
    return 0U;
#else
    if (g_kx_hub.ksyms.kallsyms_lookup_size_offset &&
        g_kx_hub.ksyms.kallsyms_lookup_size_offset(addr, &sym_size, &sym_off) != 0 &&
        sym_size > sym_off) {
        uint64_t rem = sym_size - sym_off;
        return (rem > 0xffffffffULL) ? 0xffffffffU : (uint32_t)rem;
    }
    return 0U;
#endif
}

static int is_existing_hook_addr(uint64_t addr)
{
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        if (kx_atomic_load_acq(&g_hooks.slots[i].state) == KX_SLOT_ACTIVE &&
            g_hooks.slots[i].target_addr == addr)
            return 1;
    }
    return 0;
}

static uint64_t resolve_branch_thunk(uint64_t addr, uint32_t flags)
{
    if (flags & KX_HOOK_F_NO_FOLLOW_B)
        return addr;

    uint64_t cur = addr;
    for (int hop = 0; hop < 8; hop++) {
        if (is_existing_hook_addr(cur))
            break;

        const uint32_t *code = (const uint32_t *)(uintptr_t)cur;
        uint32_t insn0 = code[0];
        uint64_t next = cur;

        if ((insn0 & 0xfc000000U) == 0x14000000U) {
            int64_t imm = (int64_t)((uint64_t)(insn0 & 0x03ffffffU) << 38) >> 36;
            next = (uint64_t)((int64_t)cur + imm);
        } else if ((insn0 & 0xffffff3fU) == 0xd503241fU) {
            uint32_t insn1 = code[1];
            if ((insn1 & 0xfc000000U) == 0x14000000U) {
                int64_t imm = (int64_t)((uint64_t)(insn1 & 0x03ffffffU) << 38) >> 36;
                next = (uint64_t)((int64_t)(cur + 4ULL) + imm);
            }
        }

        if (next == cur || (next & 3ULL) != 0ULL)
            break;
#ifndef KX_HOST_TEST
        if ((next >> 63) == 0ULL)
            break;
#endif
        cur = next;
    }
    return cur;
}

static void build_slot_stub(uint32_t *stub_buf, uint32_t slot_idx, uint64_t common_entry)
{
    stub_buf[0] = 0xd503245fU;
    stub_buf[1] = 0x52800010U | ((slot_idx & 0xffffU) << 5);
    stub_buf[2] = 0x58000051U;
    stub_buf[3] = 0xd61f0220U;
    stub_buf[4] = (uint32_t)(common_entry & 0xffffffffULL);
    stub_buf[5] = (uint32_t)(common_entry >> 32);
    stub_buf[6] = 0xd503201fU;
    stub_buf[7] = 0xd503201fU;
}

int32_t kx_hook_subsystem_init(void)
{
    kx_memset(&g_hooks, 0, sizeof(g_hooks));
    g_hooks.next_handle = 1ULL;

    uint64_t raw_size = (uint64_t)KX_MAX_HOOK_SLOTS * KX_SLOT_EXEC_STRIDE;
    uint64_t pool_size = KX_ALIGN_UP(raw_size, KX_HUB_PAGE_ALIGN);

    uint32_t kind = 0;
    uint8_t *pool = (uint8_t *)kx_alloc_exec_mem(pool_size, &kind);
    if (!pool)
        return -KX_ENOMEM;

    kx_set_mem_rw((uint64_t)(uintptr_t)pool, pool_size);
    kx_memset(pool, 0, (size_t)pool_size);

    uint64_t common_entry = (uint64_t)(uintptr_t)kx_hook_common_entry;
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        uint8_t *slot_base = pool + (uint64_t)i * KX_SLOT_EXEC_STRIDE;
        build_slot_stub((uint32_t *)slot_base, i, common_entry);
        g_hooks.slots[i].stub_addr   = (uint64_t)(uintptr_t)slot_base;
        g_hooks.slots[i].origin_addr = (uint64_t)(uintptr_t)(slot_base + KX_SLOT_ORIGIN_OFF);
    }

    kx_set_mem_rx((uint64_t)(uintptr_t)pool, pool_size);

    g_hooks.exec_pool      = pool;
    g_hooks.exec_pool_size = pool_size;
    g_hooks.exec_pool_kind = kind;
    return KX_OK;
}

static int drain_slot_inflight(struct kx_hook_slot *slot)
{
    kx_sync_rcu();

    for (uint32_t spins = 0; spins < 1024U; spins++) {
        if (kx_atomic_load_acq(&slot->inflight) == 0U)
            return 1;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
        __asm__ volatile("yield" ::: "memory");
#endif
    }

#ifdef KX_HOST_TEST
    const uint32_t max_ms = 5U;
#else
    const uint32_t max_ms = 5000U;
#endif
    for (uint32_t ms = 0; ms < max_ms; ms++) {
        if (kx_atomic_load_acq(&slot->inflight) == 0U)
            return 1;
        kx_sleep_1ms();
    }

    return (kx_atomic_load_acq(&slot->inflight) == 0U) ? 1 : 0;
}

int32_t kx_hook_has_blocked_inflight(void)
{
    return (kx_atomic_load_acq(&g_hooks.blocked_slots) > 0U) ? 1 : 0;
}

void kx_hook_subsystem_fini(void)
{
    patch_mutex_lock();
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE)
            continue;

        uint64_t patch_addr = s->target_addr + (uint64_t)s->reloc.patch_offset_insns * 4ULL;
        kx_patch_kernel_text(patch_addr, s->reloc.orig_insns, s->reloc.patch_count);
        kx_atomic_store_rel(&s->state, KX_SLOT_DRAINING);

        if (drain_slot_inflight(s)) {
            kx_memset(s->nodes, 0, sizeof(s->nodes));
            s->chain_count = 0;
            s->is_replace  = 0;
            s->target_addr = 0;
            kx_atomic_store_rel(&s->state, KX_SLOT_FREE);
        } else {
            kx_atomic_add_fetch(&g_hooks.blocked_slots, 1U);
            kx_kutil_log(KX_LOG_ERR,
                         "kernex: hook slot %u (addr=0x%llx) still has %u blocked inflight call(s); retaining exec pages to prevent UAF\n",
                         (uint64_t)i, s->target_addr, (uint64_t)kx_atomic_load_acq(&s->inflight), 0ULL);
        }
    }

    if (g_hooks.exec_pool && kx_atomic_load_acq(&g_hooks.blocked_slots) == 0U) {
        kx_set_mem_rw((uint64_t)(uintptr_t)g_hooks.exec_pool, g_hooks.exec_pool_size);
        kx_free_exec_mem(g_hooks.exec_pool, g_hooks.exec_pool_kind);
        g_hooks.exec_pool = NULL;
    }
    patch_mutex_unlock();
}

static inline uint64_t current_task_tag(void)
{
#ifdef KX_HOST_TEST
    return (uint64_t)(uint32_t)kx_kutil_current_tid() + 1ULL;
#else
    uint64_t t = kx_get_current_task();
    return t ? t : 1ULL;
#endif
}

static int node_try_enter_reenter(struct kx_hook_node *node, uint64_t tag, int *out_rslot)
{
    *out_rslot = -1;
    if (!(node->flags & KX_HOOK_F_NO_REENTER))
        return 1;

    for (uint32_t k = 0; k < KX_REENTER_SLOTS; k++) {
        if (kx_atomic_load_acq(&node->active_tasks[k]) == tag)
            return 0;
    }

    for (uint32_t k = 0; k < KX_REENTER_SLOTS; k++) {
        uint64_t zero = 0ULL;
        if (kx_atomic_cmpxchg(&node->active_tasks[k], &zero, tag)) {
            *out_rslot = (int)k;
            return 1;
        }
    }
    return 1;
}

static void node_leave_reenter(struct kx_hook_node *node, int rslot)
{
    if (rslot >= 0 && rslot < (int)KX_REENTER_SLOTS)
        kx_atomic_store_rel(&node->active_tasks[rslot], 0ULL);
}

void kx_hook_dispatch_c(uint32_t slot_idx, struct kx_hook_args *args)
{
    if (KX_UNLIKELY(slot_idx >= KX_MAX_HOOK_SLOTS || !args))
        return;

    struct kx_hook_slot *slot = &g_hooks.slots[slot_idx];
    kx_atomic_add_fetch(&slot->inflight, 1U);

    uint64_t origin_addr = slot->origin_addr;
    args->origin = origin_addr;

    if (KX_UNLIKELY(kx_atomic_load_acq(&slot->state) != KX_SLOT_ACTIVE)) {
        kx_hook_invoke_origin(origin_addr, args);
        kx_atomic_sub_fetch(&slot->inflight, 1U);
        return;
    }

    struct kx_hook_node *node_ptrs[KX_MAX_HOOK_CHAIN];
    kx_hook_cb_t befores[KX_MAX_HOOK_CHAIN];
    kx_hook_cb_t afters[KX_MAX_HOOK_CHAIN];
    void        *udatas[KX_MAX_HOOK_CHAIN];
    int32_t      prios[KX_MAX_HOOK_CHAIN];
    uint64_t     handles[KX_MAX_HOOK_CHAIN];
    int          rslots[KX_MAX_HOOK_CHAIN];
    uint64_t     locals[KX_MAX_HOOK_CHAIN][8];
    uint32_t     n = 0;

    uint64_t ttag = 0ULL;

    for (uint32_t i = 0; i < KX_MAX_HOOK_CHAIN; i++) {
        struct kx_hook_node *nd = &slot->nodes[i];
        if (!kx_atomic_load_acq(&nd->active) || !kx_atomic_load_acq(&nd->enabled))
            continue;

        int rslot = -1;
        if (nd->flags & KX_HOOK_F_NO_REENTER) {
            if (!ttag)
                ttag = current_task_tag();
            if (!node_try_enter_reenter(nd, ttag, &rslot))
                continue;
        }

        int32_t pr = nd->priority;
        uint64_t h = nd->handle;
        kx_hook_cb_t bf = nd->before;
        kx_hook_cb_t af = nd->after;
        void *ud = nd->udata;

        uint32_t pos = n;
        while (pos > 0U &&
               (prios[pos - 1U] > pr ||
                (prios[pos - 1U] == pr && handles[pos - 1U] > h))) {
            node_ptrs[pos] = node_ptrs[pos - 1U];
            befores[pos]   = befores[pos - 1U];
            afters[pos]    = afters[pos - 1U];
            udatas[pos]    = udatas[pos - 1U];
            prios[pos]     = prios[pos - 1U];
            handles[pos]   = handles[pos - 1U];
            rslots[pos]    = rslots[pos - 1U];
            pos--;
        }
        node_ptrs[pos] = nd;
        befores[pos]   = bf;
        afters[pos]    = af;
        udatas[pos]    = ud;
        prios[pos]     = pr;
        handles[pos]   = h;
        rslots[pos]    = rslot;
        n++;
    }

    if (KX_UNLIKELY(n == 0U)) {
        kx_hook_invoke_origin(origin_addr, args);
        kx_atomic_sub_fetch(&slot->inflight, 1U);
        return;
    }

    if (KX_LIKELY(n == 1U)) {
        kx_memset(args->local, 0, sizeof(args->local));
        args->udata = udatas[0];
        if (befores[0])
            befores[0](args);
        if (!args->skip_origin)
            kx_hook_invoke_origin(origin_addr, args);
        if (afters[0]) {
            args->udata = udatas[0];
            afters[0](args);
        }
        node_leave_reenter(node_ptrs[0], rslots[0]);
        kx_atomic_sub_fetch(&slot->inflight, 1U);
        return;
    }

    uint32_t ran_before = 0;
    for (uint32_t i = 0; i < n; i++) {
        kx_memset(args->local, 0, sizeof(args->local));
        args->udata = udatas[i];
        if (befores[i])
            befores[i](args);
        kx_memcpy(locals[i], args->local, sizeof(args->local));
        ran_before = i + 1U;
        if (args->flags & KX_HOOK_F_SKIP_CHAIN)
            break;
    }

    if (!args->skip_origin)
        kx_hook_invoke_origin(origin_addr, args);

    for (uint32_t i = ran_before; i > 0U; i--) {
        uint32_t idx = i - 1U;
        if (afters[idx]) {
            kx_memcpy(args->local, locals[idx], sizeof(args->local));
            args->udata = udatas[idx];
            afters[idx](args);
        }
    }

    for (uint32_t i = 0; i < n; i++)
        node_leave_reenter(node_ptrs[i], rslots[i]);

    kx_atomic_sub_fetch(&slot->inflight, 1U);
}

int32_t kx_hook_add_ex_impl(uint32_t client_id, const struct kx_hook_cfg *cfg,
                            uint64_t *out_handle)
{
    if (!cfg || !cfg->target_addr || (cfg->target_addr & 3ULL) != 0ULL ||
        (!cfg->before && !cfg->after))
        return -KX_EINVAL;

    patch_mutex_lock();

    uint64_t target_addr = resolve_branch_thunk(cfg->target_addr, cfg->flags);
    uint32_t initial_enabled = (cfg->flags & KX_HOOK_F_DISABLED) ? 0U : 1U;

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);

    int32_t existing_idx = -1;
    int32_t free_idx = -1;
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        uint32_t st = kx_atomic_load_rlx(&g_hooks.slots[i].state);
        if (st == KX_SLOT_ACTIVE) {
            if (g_hooks.slots[i].target_addr == target_addr) {
                existing_idx = (int32_t)i;
                break;
            }
        } else if (st == KX_SLOT_FREE && free_idx < 0) {
            free_idx = (int32_t)i;
        }
    }

    if (existing_idx >= 0) {
        struct kx_hook_slot *slot = &g_hooks.slots[existing_idx];
        if (slot->is_replace) {
            kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
            patch_mutex_unlock();
            return -KX_EBUSY;
        }

        int32_t node_idx = -1;
        for (uint32_t j = 0; j < KX_MAX_HOOK_CHAIN; j++) {
            if (!kx_atomic_load_rlx(&slot->nodes[j].active)) {
                node_idx = (int32_t)j;
                break;
            }
        }
        if (node_idx < 0) {
            kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
            patch_mutex_unlock();
            return -KX_ENOSPC;
        }

        uint64_t handle = g_hooks.next_handle++;
        struct kx_hook_node *node = &slot->nodes[node_idx];
        kx_memset(node, 0, sizeof(*node));
        node->client_id = client_id;
        node->priority  = cfg->priority;
        node->flags     = cfg->flags;
        node->handle    = handle;
        node->before    = cfg->before;
        node->after     = cfg->after;
        node->udata     = cfg->udata;
        kx_atomic_store_rel(&node->enabled, initial_enabled);
        kx_atomic_store_rel(&node->active, 1U);
        slot->chain_count++;

        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        patch_mutex_unlock();

        if (out_handle)
            *out_handle = handle;
        return KX_OK;
    }

    if (free_idx < 0) {
        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        patch_mutex_unlock();
        return -KX_ENOSPC;
    }

    struct kx_hook_slot *slot = &g_hooks.slots[free_idx];
    uint64_t handle = g_hooks.next_handle++;

    kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);

    uint32_t orig_buf[KX_MAX_PATCH_INSNS + 2U];
    kx_memcpy(orig_buf, (const void *)(uintptr_t)target_addr, sizeof(orig_buf));
    uint32_t func_avail_bytes = query_target_func_avail_bytes(target_addr);

    struct kx_reloc_result reloc;
    int32_t rc = kx_arm64_reloc_prologue(target_addr, orig_buf,
                                         (uint32_t)KX_ARRAY_SIZE(orig_buf),
                                         func_avail_bytes,
                                         slot->stub_addr, slot->origin_addr,
                                         &reloc);
    if (rc != KX_OK) {
        patch_mutex_unlock();
        return rc;
    }

    rc = kx_write_rx_trampoline(slot->origin_addr, reloc.tramp_insns, reloc.tramp_count);
    if (rc != KX_OK) {
        patch_mutex_unlock();
        return rc;
    }

    kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
    slot->target_addr = target_addr;
    slot->is_replace  = 0U;
    kx_memcpy(&slot->reloc, &reloc, sizeof(reloc));
    slot->chain_count = 1U;
    kx_memset(slot->nodes, 0, sizeof(slot->nodes));
    slot->nodes[0].client_id = client_id;
    slot->nodes[0].priority  = cfg->priority;
    slot->nodes[0].flags     = cfg->flags;
    slot->nodes[0].handle    = handle;
    slot->nodes[0].before    = cfg->before;
    slot->nodes[0].after     = cfg->after;
    slot->nodes[0].udata     = cfg->udata;
    kx_atomic_store_rel(&slot->nodes[0].enabled, initial_enabled);
    kx_atomic_store_rel(&slot->nodes[0].active, 1U);
    kx_atomic_store_rel(&slot->state, KX_SLOT_ACTIVE);
    kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);

    uint64_t patch_addr = target_addr + (uint64_t)reloc.patch_offset_insns * 4ULL;
    rc = kx_patch_kernel_text(patch_addr, reloc.patch_insns, reloc.patch_count);
    if (rc != KX_OK) {
        kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
        kx_atomic_store_rel(&slot->nodes[0].active, 0U);
        slot->chain_count = 0;
        slot->target_addr = 0;
        kx_atomic_store_rel(&slot->state, KX_SLOT_FREE);
        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        patch_mutex_unlock();
        return rc;
    }

    patch_mutex_unlock();
    if (out_handle)
        *out_handle = handle;
    return KX_OK;
}

int32_t kx_hook_add_impl(uint32_t client_id, uint64_t target_addr,
                         kx_hook_cb_t before, kx_hook_cb_t after,
                         void *udata, uint64_t *out_handle)
{
    struct kx_hook_cfg cfg;
    kx_memset(&cfg, 0, sizeof(cfg));
    cfg.target_addr = target_addr;
    cfg.before      = before;
    cfg.after       = after;
    cfg.udata       = udata;
    cfg.priority    = 0;
    cfg.flags       = 0U;
    return kx_hook_add_ex_impl(client_id, &cfg, out_handle);
}

int32_t kx_hook_replace_impl(uint32_t client_id, uint64_t target_addr,
                             void *replace_fn, uint64_t *out_origin,
                             uint64_t *out_handle)
{
    if (!target_addr || (target_addr & 3ULL) != 0ULL || !replace_fn || !out_origin)
        return -KX_EINVAL;

    patch_mutex_lock();
    target_addr = resolve_branch_thunk(target_addr, 0U);

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
    int32_t free_idx = -1;
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        uint32_t st = kx_atomic_load_rlx(&g_hooks.slots[i].state);
        if (st == KX_SLOT_ACTIVE && g_hooks.slots[i].target_addr == target_addr) {
            kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
            patch_mutex_unlock();
            return -KX_EBUSY;
        }
        if (st == KX_SLOT_FREE && free_idx < 0)
            free_idx = (int32_t)i;
    }
    if (free_idx < 0) {
        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        patch_mutex_unlock();
        return -KX_ENOSPC;
    }

    struct kx_hook_slot *slot = &g_hooks.slots[free_idx];
    uint64_t handle = g_hooks.next_handle++;
    kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);

    uint32_t orig_buf[KX_MAX_PATCH_INSNS + 2U];
    kx_memcpy(orig_buf, (const void *)(uintptr_t)target_addr, sizeof(orig_buf));
    uint32_t func_avail_bytes = query_target_func_avail_bytes(target_addr);

    struct kx_reloc_result reloc;
    int32_t rc = kx_arm64_reloc_prologue(target_addr, orig_buf,
                                         (uint32_t)KX_ARRAY_SIZE(orig_buf),
                                         func_avail_bytes,
                                         (uint64_t)(uintptr_t)replace_fn,
                                         slot->origin_addr,
                                         &reloc);
    if (rc != KX_OK) {
        patch_mutex_unlock();
        return rc;
    }

    rc = kx_write_rx_trampoline(slot->origin_addr, reloc.tramp_insns, reloc.tramp_count);
    if (rc != KX_OK) {
        patch_mutex_unlock();
        return rc;
    }

    kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
    slot->target_addr = target_addr;
    slot->is_replace  = 1U;
    kx_memcpy(&slot->reloc, &reloc, sizeof(reloc));
    slot->chain_count = 1U;
    kx_memset(slot->nodes, 0, sizeof(slot->nodes));
    slot->nodes[0].client_id = client_id;
    slot->nodes[0].handle    = handle;
    slot->nodes[0].udata     = replace_fn;
    kx_atomic_store_rel(&slot->nodes[0].enabled, 1U);
    kx_atomic_store_rel(&slot->nodes[0].active, 1U);
    kx_atomic_store_rel(&slot->state, KX_SLOT_ACTIVE);
    kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);

    uint64_t patch_addr = target_addr + (uint64_t)reloc.patch_offset_insns * 4ULL;
    rc = kx_patch_kernel_text(patch_addr, reloc.patch_insns, reloc.patch_count);
    if (rc != KX_OK) {
        kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
        kx_atomic_store_rel(&slot->nodes[0].active, 0U);
        slot->chain_count = 0;
        slot->is_replace  = 0;
        slot->target_addr = 0;
        kx_atomic_store_rel(&slot->state, KX_SLOT_FREE);
        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        patch_mutex_unlock();
        return rc;
    }

    patch_mutex_unlock();
    *out_origin = slot->origin_addr;
    if (out_handle)
        *out_handle = handle;
    return KX_OK;
}

int32_t kx_hook_set_enabled_impl(uint32_t client_id, uint64_t handle, int32_t enabled)
{
    if (handle == 0ULL)
        return -KX_EINVAL;

    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE || s->is_replace)
            continue;
        for (uint32_t j = 0; j < KX_MAX_HOOK_CHAIN; j++) {
            if (kx_atomic_load_acq(&s->nodes[j].active) &&
                s->nodes[j].handle == handle) {
                if (s->nodes[j].client_id != client_id)
                    return -KX_EPERM;
                kx_atomic_store_rel(&s->nodes[j].enabled, enabled ? 1U : 0U);
                return KX_OK;
            }
        }
    }
    return -KX_ENOENT;
}

static int32_t remove_node_from_slot_locked(struct kx_hook_slot *slot, uint32_t node_idx)
{
    uint64_t irq = 0;
    int need_restore = 0;
    uint64_t patch_addr = 0;
    struct kx_reloc_result saved_reloc;

    kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
    if (!kx_atomic_load_rlx(&slot->nodes[node_idx].active)) {
        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        return -KX_ENOENT;
    }

    kx_atomic_store_rel(&slot->nodes[node_idx].enabled, 0U);
    kx_atomic_store_rel(&slot->nodes[node_idx].active, 0U);
    if (slot->chain_count > 0U)
        slot->chain_count--;

    if (slot->chain_count == 0U) {
        need_restore = 1;
        kx_memcpy(&saved_reloc, &slot->reloc, sizeof(saved_reloc));
        patch_addr   = slot->target_addr + (uint64_t)saved_reloc.patch_offset_insns * 4ULL;
        kx_atomic_store_rel(&slot->state, KX_SLOT_DRAINING);
    }
    kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);

    if (need_restore) {
        kx_patch_kernel_text(patch_addr, saved_reloc.orig_insns, saved_reloc.patch_count);
        if (drain_slot_inflight(slot)) {
            kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
            slot->target_addr = 0;
            slot->is_replace  = 0;
            kx_memset(slot->nodes, 0, sizeof(slot->nodes));
            kx_atomic_store_rel(&slot->state, KX_SLOT_FREE);
            kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
        } else {
            kx_atomic_add_fetch(&g_hooks.blocked_slots, 1U);
            kx_kutil_log(KX_LOG_WARN,
                         "kernex: hook on 0x%llx still has %u blocked inflight call(s); slot pinned\n",
                         slot->target_addr, (uint64_t)kx_atomic_load_acq(&slot->inflight), 0ULL, 0ULL);
        }
    } else {
        drain_slot_inflight(slot);
        kx_spin_lock_irqsave_impl(&g_hooks.lock, &irq);
        kx_memset(&slot->nodes[node_idx], 0, sizeof(slot->nodes[node_idx]));
        kx_spin_unlock_irqrestore_impl(&g_hooks.lock, irq);
    }

    return KX_OK;
}

int32_t kx_hook_del_impl(uint32_t client_id, uint64_t handle)
{
    if (handle == 0ULL)
        return -KX_EINVAL;

    patch_mutex_lock();
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE)
            continue;
        for (uint32_t j = 0; j < KX_MAX_HOOK_CHAIN; j++) {
            if (kx_atomic_load_acq(&s->nodes[j].active) &&
                s->nodes[j].handle == handle) {
                if (s->nodes[j].client_id != client_id) {
                    patch_mutex_unlock();
                    return -KX_EPERM;
                }
                int32_t rc = remove_node_from_slot_locked(s, j);
                patch_mutex_unlock();
                return rc;
            }
        }
    }
    patch_mutex_unlock();
    return -KX_ENOENT;
}

int32_t kx_hook_del_by_addr_impl(uint32_t client_id, uint64_t target_addr,
                                 kx_hook_cb_t before, kx_hook_cb_t after)
{
    if (!target_addr)
        return -KX_EINVAL;

    patch_mutex_lock();
    uint64_t resolved = resolve_branch_thunk(target_addr, 0U);
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE)
            continue;
        if (s->target_addr != target_addr && s->target_addr != resolved)
            continue;
        for (uint32_t j = 0; j < KX_MAX_HOOK_CHAIN; j++) {
            if (kx_atomic_load_acq(&s->nodes[j].active) &&
                s->nodes[j].client_id == client_id &&
                s->nodes[j].before == before &&
                s->nodes[j].after == after) {
                int32_t rc = remove_node_from_slot_locked(s, j);
                patch_mutex_unlock();
                return rc;
            }
        }
    }
    patch_mutex_unlock();
    return -KX_ENOENT;
}

uint32_t kx_hook_reclaim_client(uint32_t client_id)
{
    uint32_t reclaimed = 0;
    patch_mutex_lock();
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE)
            continue;
        for (uint32_t j = 0; j < KX_MAX_HOOK_CHAIN; j++) {
            if (kx_atomic_load_acq(&s->nodes[j].active) &&
                s->nodes[j].client_id == client_id) {
                if (remove_node_from_slot_locked(s, j) == KX_OK)
                    reclaimed++;
            }
        }
    }
    patch_mutex_unlock();
    return reclaimed;
}

uint32_t kx_hook_count_client(uint32_t client_id)
{
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE)
            continue;
        for (uint32_t j = 0; j < KX_MAX_HOOK_CHAIN; j++) {
            if (kx_atomic_load_acq(&s->nodes[j].active) &&
                s->nodes[j].client_id == client_id)
                cnt++;
        }
    }
    return cnt;
}

void kx_hook_fill_stats(struct kx_status_snapshot *snap)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
        struct kx_hook_slot *s = &g_hooks.slots[i];
        if (kx_atomic_load_acq(&s->state) != KX_SLOT_ACTIVE)
            continue;
        snap->hooks[n].target_addr = s->target_addr;
        snap->hooks[n].chain_len   = s->chain_count;
        snap->hooks[n].inflight    = kx_atomic_load_rlx(&s->inflight);
        snap->hooks[n].patch_len   = s->reloc.patch_count * 4U;
        snap->hooks[n].reserved    = s->is_replace;
        n++;
    }
    snap->num_hooks = n;
    snap->summary.hook_count = n;
}
