#include "internal.h"

#define ARM64_MDSCR_SS          (1ULL << 0)
#define ARM64_MDSCR_MDE         (1ULL << 15)
#define ARM64_PSR_SS_BIT        (1ULL << 21)

#define ARM64_DBGBCR_EL0_ENABLE ((1ULL << 0) | (2ULL << 1) | (0xfULL << 5))

struct kx_brp_slot {
    uint32_t     in_use;
    uint32_t     client_id;
    uint64_t     handle;
    uint64_t     mm;
    int32_t      tgid;
    int32_t      tid;
    uint64_t     va;
    uint64_t     bcr;
    uint32_t     flags;
    kx_hwbp_cb_t callback;
    void        *udata;
};

struct kx_wrp_slot {
    uint32_t     in_use;
    uint32_t     client_id;
    uint64_t     handle;
    uint64_t     mm;
    int32_t      tgid;
    int32_t      tid;
    uint64_t     va;
    uint64_t     wvr;
    uint64_t     wcr;
    uint32_t     len;
    uint32_t     type;
    uint32_t     flags;
    kx_hwbp_cb_t callback;
    void        *udata;
};

struct kx_ss_slot {
    uint32_t     in_use;
    uint32_t     client_id;
    uint64_t     handle;
    uint64_t     mm;
    int32_t      tid;
    uint32_t     flags;
    uint32_t     mask_brp_bits;
    uint32_t     mask_wrp_bits;
    kx_hwbp_cb_t callback;
    void        *udata;
};

struct kx_hwbp_mgr {
    kx_spinlock_t      lock;
    uint32_t           num_brp;
    uint32_t           num_wrp;
    uint32_t           hooks_installed;
    uint32_t           active_total;
    uint64_t           next_handle;
    struct kx_brp_slot brps[KX_MAX_HWBP_BRP];
    struct kx_wrp_slot wrps[KX_MAX_HWBP_WRP];
    struct kx_ss_slot  ss[KX_MAX_SS_TASKS];
};

static struct kx_hwbp_mgr g_hwbp;

#ifdef KX_HOST_TEST
struct kx_test_dbg_state {
    uint32_t brp_caps;
    uint32_t wrp_caps;
    uint64_t bvr[KX_MAX_HWBP_BRP];
    uint64_t bcr[KX_MAX_HWBP_BRP];
    uint64_t wvr[KX_MAX_HWBP_WRP];
    uint64_t wcr[KX_MAX_HWBP_WRP];
    uint64_t mdscr;
    uint32_t hooks_install_calls;
    uint32_t hooks_remove_calls;
};

static struct kx_test_dbg_state g_test_dbg = { .brp_caps = 6, .wrp_caps = 4 };

void kx_test_dbg_reset(uint32_t brps, uint32_t wrps)
{
    kx_memset(&g_test_dbg, 0, sizeof(g_test_dbg));
    g_test_dbg.brp_caps = brps;
    g_test_dbg.wrp_caps = wrps;
}

const struct kx_test_dbg_state *kx_test_dbg_get_state(void)
{
    return &g_test_dbg;
}

void kx_dbg_probe_caps_local(uint32_t *out_brps, uint32_t *out_wrps)
{
    *out_brps = g_test_dbg.brp_caps;
    *out_wrps = g_test_dbg.wrp_caps;
}

void kx_dbg_write_brp(uint32_t idx, uint64_t bvr, uint64_t bcr)
{
    if (idx < KX_MAX_HWBP_BRP) {
        g_test_dbg.bvr[idx] = bvr;
        g_test_dbg.bcr[idx] = bcr;
    }
}

void kx_dbg_write_wrp(uint32_t idx, uint64_t wvr, uint64_t wcr)
{
    if (idx < KX_MAX_HWBP_WRP) {
        g_test_dbg.wvr[idx] = wvr;
        g_test_dbg.wcr[idx] = wcr;
    }
}

uint64_t kx_dbg_read_mdscr(void)
{
    return g_test_dbg.mdscr;
}

void kx_dbg_write_mdscr(uint64_t val)
{
    g_test_dbg.mdscr = val;
}

int32_t kx_hwbp_install_hooks(void)
{
    g_test_dbg.hooks_install_calls++;
    return KX_OK;
}

void kx_hwbp_remove_hooks(void)
{
    g_test_dbg.hooks_remove_calls++;
}
#endif

static int encode_watchpoint(uint64_t va, uint32_t len, uint32_t type,
                             uint64_t *out_wvr, uint64_t *out_wcr)
{
    if (len == 0U || (type & KX_WP_RW) == 0U)
        return -KX_EINVAL;

    uint64_t lsc = 0;
    if (type & KX_WP_READ)
        lsc |= 1ULL;
    if (type & KX_WP_WRITE)
        lsc |= 2ULL;

    uint64_t wcr = (1ULL << 0) | (2ULL << 1) | (lsc << 3);

    if (len <= 8U) {
        uint32_t byte_off = (uint32_t)(va & 7ULL);
        if (byte_off + len > 8U)
            return -KX_EINVAL;
        uint32_t bas = ((1U << len) - 1U) << byte_off;
        *out_wvr = va & ~7ULL;
        *out_wcr = wcr | ((uint64_t)bas << 5);
        return KX_OK;
    }

    if ((len & (len - 1U)) != 0U)
        return -KX_EINVAL;
    if ((va & ((uint64_t)len - 1ULL)) != 0ULL)
        return -KX_EINVAL;

    uint32_t mask_bits = 0;
    uint32_t tmp = len;
    while (tmp > 1U) {
        tmp >>= 1;
        mask_bits++;
    }
    if (mask_bits < 3U || mask_bits > 31U)
        return -KX_EINVAL;

    *out_wvr = va;
    *out_wcr = wcr | (0xffULL << 5) | ((uint64_t)mask_bits << 24);
    return KX_OK;
}

static int task_matches_target(uint64_t target_mm, int32_t target_tgid,
                               int32_t target_tid, uint32_t flags,
                               uint64_t cur_mm, int32_t cur_tgid, int32_t cur_tid)
{
    int proc_match = 0;
    if (target_mm && cur_mm && target_mm == cur_mm)
        proc_match = 1;
    else if (target_tgid > 0 && cur_tgid == target_tgid)
        proc_match = 1;

    if (!proc_match)
        return 0;

    if (flags & KX_HWBP_F_PER_TID)
        return (target_tid > 0 && cur_tid == target_tid) ? 1 : 0;

    return 1;
}

int32_t kx_hwbp_subsystem_init(void)
{
    kx_memset(&g_hwbp, 0, sizeof(g_hwbp));
    g_hwbp.next_handle = 1ULL;

    uint32_t brps = 0, wrps = 0;
    kx_dbg_probe_caps_local(&brps, &wrps);
    if (brps > KX_MAX_HWBP_BRP)
        brps = KX_MAX_HWBP_BRP;
    if (wrps > KX_MAX_HWBP_WRP)
        wrps = KX_MAX_HWBP_WRP;

    g_hwbp.num_brp = brps;
    g_hwbp.num_wrp = wrps;
    return KX_OK;
}

void kx_hwbp_subsystem_fini(void)
{
    if (g_hwbp.hooks_installed) {
        kx_hwbp_remove_hooks();
        g_hwbp.hooks_installed = 0;
    }

    for (uint32_t i = 0; i < g_hwbp.num_brp; i++)
        kx_dbg_write_brp(i, 0, 0);
    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++)
        kx_dbg_write_wrp(i, 0, 0);

    kx_memset(g_hwbp.brps, 0, sizeof(g_hwbp.brps));
    kx_memset(g_hwbp.wrps, 0, sizeof(g_hwbp.wrps));
    kx_memset(g_hwbp.ss, 0, sizeof(g_hwbp.ss));
    g_hwbp.active_total = 0;
}

static int32_t ensure_hooks_lazy_locked(int *out_need_install)
{
    *out_need_install = (!g_hwbp.hooks_installed && g_hwbp.active_total == 0U) ? 1 : 0;
    return KX_OK;
}

static void maybe_activate_hooks(int need_install)
{
    if (!need_install)
        return;
    if (kx_hwbp_install_hooks() == KX_OK) {
        uint64_t irq = 0;
        kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
        g_hwbp.hooks_installed = 1U;
        kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
    }
}

static void maybe_deactivate_hooks(int need_remove)
{
    if (!need_remove)
        return;
    kx_hwbp_remove_hooks();
    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
    if (g_hwbp.active_total == 0U)
        g_hwbp.hooks_installed = 0U;
    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
}

int32_t kx_hwbp_caps_impl(uint32_t *out_brp, uint32_t *out_wrp)
{
    if (out_brp)
        *out_brp = kx_atomic_load_acq(&g_hwbp.num_brp);
    if (out_wrp)
        *out_wrp = kx_atomic_load_acq(&g_hwbp.num_wrp);
    return KX_OK;
}

void kx_hwbp_probe_cpu_impl(void)
{
    uint32_t local_brp = 0, local_wrp = 0;
    kx_dbg_probe_caps_local(&local_brp, &local_wrp);
    if (local_brp > KX_MAX_HWBP_BRP)
        local_brp = KX_MAX_HWBP_BRP;
    if (local_wrp > KX_MAX_HWBP_WRP)
        local_wrp = KX_MAX_HWBP_WRP;

    uint32_t cur = kx_atomic_load_acq(&g_hwbp.num_brp);
    while (local_brp > 0U && (cur == 0U || local_brp < cur)) {
        if (kx_atomic_cmpxchg(&g_hwbp.num_brp, &cur, local_brp))
            break;
    }

    cur = kx_atomic_load_acq(&g_hwbp.num_wrp);
    while (local_wrp > 0U && (cur == 0U || local_wrp < cur)) {
        if (kx_atomic_cmpxchg(&g_hwbp.num_wrp, &cur, local_wrp))
            break;
    }
}

int32_t kx_brp_alloc_impl(uint32_t client_id, const struct kx_brp_cfg *cfg,
                          uint64_t *out_handle)
{
    if (!cfg || !cfg->va || (cfg->va & 3ULL) != 0ULL || !cfg->callback)
        return -KX_EINVAL;
    if (!cfg->mm && cfg->tgid <= 0)
        return -KX_EINVAL;

    uint64_t irq = 0;
    int need_install = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    int32_t free_slot = -1;
    for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
        if (!g_hwbp.brps[i].in_use) {
            free_slot = (int32_t)i;
            break;
        }
    }
    if (free_slot < 0) {
        kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
        return -KX_ENOSPC;
    }

    ensure_hooks_lazy_locked(&need_install);

    uint64_t handle = g_hwbp.next_handle++;
    struct kx_brp_slot *s = &g_hwbp.brps[free_slot];
    s->in_use    = 1U;
    s->client_id = client_id;
    s->handle    = handle;
    s->mm        = cfg->mm;
    s->tgid      = cfg->tgid;
    s->tid       = cfg->tid;
    s->va        = cfg->va;
    s->bcr       = ARM64_DBGBCR_EL0_ENABLE;
    s->flags     = cfg->flags;
    s->callback  = cfg->callback;
    s->udata     = cfg->udata;
    g_hwbp.active_total++;

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    maybe_activate_hooks(need_install);
    if (out_handle)
        *out_handle = handle;
    return KX_OK;
}

int32_t kx_brp_free_impl(uint32_t client_id, uint64_t handle)
{
    if (handle == 0ULL)
        return -KX_EINVAL;

    uint64_t irq = 0;
    int need_remove = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
        if (g_hwbp.brps[i].in_use && g_hwbp.brps[i].handle == handle) {
            if (g_hwbp.brps[i].client_id != client_id) {
                kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
                return -KX_EPERM;
            }
            kx_memset(&g_hwbp.brps[i], 0, sizeof(g_hwbp.brps[i]));
            kx_dbg_write_brp(i, 0, 0);
            if (g_hwbp.active_total > 0U)
                g_hwbp.active_total--;
            if (g_hwbp.active_total == 0U && g_hwbp.hooks_installed)
                need_remove = 1;
            kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
            maybe_deactivate_hooks(need_remove);
            return KX_OK;
        }
    }

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
    return -KX_ENOENT;
}

int32_t kx_wrp_alloc_impl(uint32_t client_id, const struct kx_wrp_cfg *cfg,
                          uint64_t *out_handle)
{
    if (!cfg || !cfg->va || !cfg->callback)
        return -KX_EINVAL;
    if (!cfg->mm && cfg->tgid <= 0)
        return -KX_EINVAL;

    uint64_t wvr = 0, wcr = 0;
    int rc = encode_watchpoint(cfg->va, cfg->len, cfg->type, &wvr, &wcr);
    if (rc != KX_OK)
        return rc;

    uint64_t irq = 0;
    int need_install = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    int32_t free_slot = -1;
    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
        if (!g_hwbp.wrps[i].in_use) {
            free_slot = (int32_t)i;
            break;
        }
    }
    if (free_slot < 0) {
        kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
        return -KX_ENOSPC;
    }

    ensure_hooks_lazy_locked(&need_install);

    uint64_t handle = g_hwbp.next_handle++;
    struct kx_wrp_slot *s = &g_hwbp.wrps[free_slot];
    s->in_use    = 1U;
    s->client_id = client_id;
    s->handle    = handle;
    s->mm        = cfg->mm;
    s->tgid      = cfg->tgid;
    s->tid       = cfg->tid;
    s->va        = cfg->va;
    s->wvr       = wvr;
    s->wcr       = wcr;
    s->len       = cfg->len;
    s->type      = cfg->type;
    s->flags     = cfg->flags;
    s->callback  = cfg->callback;
    s->udata     = cfg->udata;
    g_hwbp.active_total++;

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    maybe_activate_hooks(need_install);
    if (out_handle)
        *out_handle = handle;
    return KX_OK;
}

int32_t kx_wrp_free_impl(uint32_t client_id, uint64_t handle)
{
    if (handle == 0ULL)
        return -KX_EINVAL;

    uint64_t irq = 0;
    int need_remove = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
        if (g_hwbp.wrps[i].in_use && g_hwbp.wrps[i].handle == handle) {
            if (g_hwbp.wrps[i].client_id != client_id) {
                kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
                return -KX_EPERM;
            }
            kx_memset(&g_hwbp.wrps[i], 0, sizeof(g_hwbp.wrps[i]));
            kx_dbg_write_wrp(i, 0, 0);
            if (g_hwbp.active_total > 0U)
                g_hwbp.active_total--;
            if (g_hwbp.active_total == 0U && g_hwbp.hooks_installed)
                need_remove = 1;
            kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
            maybe_deactivate_hooks(need_remove);
            return KX_OK;
        }
    }

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
    return -KX_ENOENT;
}

int32_t kx_ss_enable_impl(uint32_t client_id, const struct kx_ss_cfg *cfg,
                          uint64_t *out_handle)
{
    if (!cfg || cfg->tid <= 0 || !cfg->callback)
        return -KX_EINVAL;

    uint64_t irq = 0;
    int need_install = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    int32_t free_idx = -1;
    for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
        if (g_hwbp.ss[i].in_use) {
            if (g_hwbp.ss[i].tid == cfg->tid &&
                (cfg->mm == 0 || g_hwbp.ss[i].mm == 0 || g_hwbp.ss[i].mm == cfg->mm)) {
                kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
                return -KX_EBUSY;
            }
        } else if (free_idx < 0) {
            free_idx = (int32_t)i;
        }
    }
    if (free_idx < 0) {
        kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
        return -KX_ENOSPC;
    }

    ensure_hooks_lazy_locked(&need_install);

    uint64_t handle = g_hwbp.next_handle++;
    struct kx_ss_slot *s = &g_hwbp.ss[free_idx];
    s->in_use        = 1U;
    s->client_id     = client_id;
    s->handle        = handle;
    s->mm            = cfg->mm;
    s->tid           = cfg->tid;
    s->flags         = cfg->flags;
    s->mask_brp_bits = cfg->mask_brp_bits;
    s->mask_wrp_bits = cfg->mask_wrp_bits;
    s->callback      = cfg->callback;
    s->udata         = cfg->udata;
    g_hwbp.active_total++;

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    maybe_activate_hooks(need_install);
    if (out_handle)
        *out_handle = handle;
    return KX_OK;
}

int32_t kx_ss_disable_impl(uint32_t client_id, uint64_t handle)
{
    if (handle == 0ULL)
        return -KX_EINVAL;

    uint64_t irq = 0;
    int need_remove = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
        if (g_hwbp.ss[i].in_use && g_hwbp.ss[i].handle == handle) {
            if (g_hwbp.ss[i].client_id != client_id) {
                kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
                return -KX_EPERM;
            }
            kx_memset(&g_hwbp.ss[i], 0, sizeof(g_hwbp.ss[i]));
            if (g_hwbp.active_total > 0U)
                g_hwbp.active_total--;
            if (g_hwbp.active_total == 0U && g_hwbp.hooks_installed)
                need_remove = 1;
            kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
            maybe_deactivate_hooks(need_remove);
            return KX_OK;
        }
    }

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
    return -KX_ENOENT;
}

void kx_hwbp_on_switch_to(uint64_t next_mm, int32_t next_tgid, int32_t next_tid,
                          struct kx_pt_regs *next_regs)
{
    uint64_t irq = 0;
    uint32_t mask_brp = 0;
    uint32_t mask_wrp = 0;
    int      want_ss  = 0;
    int      any_hw   = 0;

    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

    for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
        const struct kx_ss_slot *ss = &g_hwbp.ss[i];
        if (!ss->in_use)
            continue;
        if (ss->tid == next_tid && (ss->mm == 0 || next_mm == 0 || ss->mm == next_mm)) {
            want_ss  = 1;
            mask_brp = ss->mask_brp_bits;
            mask_wrp = ss->mask_wrp_bits;
            break;
        }
    }

    for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
        const struct kx_brp_slot *s = &g_hwbp.brps[i];
        int masked = (mask_brp & (1U << i)) != 0U;
        if (s->in_use && !masked &&
            task_matches_target(s->mm, s->tgid, s->tid, s->flags,
                                next_mm, next_tgid, next_tid)) {
            kx_dbg_write_brp(i, s->va, s->bcr);
            any_hw = 1;
        } else {
            kx_dbg_write_brp(i, 0, 0);
        }
    }

    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
        const struct kx_wrp_slot *s = &g_hwbp.wrps[i];
        int masked = (mask_wrp & (1U << i)) != 0U;
        if (s->in_use && !masked &&
            task_matches_target(s->mm, s->tgid, s->tid, s->flags,
                                next_mm, next_tgid, next_tid)) {
            kx_dbg_write_wrp(i, s->wvr, s->wcr);
            any_hw = 1;
        } else {
            kx_dbg_write_wrp(i, 0, 0);
        }
    }

    uint64_t mdscr = kx_dbg_read_mdscr();
    if (any_hw)
        mdscr |= ARM64_MDSCR_MDE;
    else
        mdscr &= ~ARM64_MDSCR_MDE;

    if (want_ss) {
        mdscr |= ARM64_MDSCR_SS;
        if (next_regs)
            next_regs->pstate |= ARM64_PSR_SS_BIT;
    } else {
        mdscr &= ~ARM64_MDSCR_SS;
        if (next_regs)
            next_regs->pstate &= ~ARM64_PSR_SS_BIT;
    }
    kx_dbg_write_mdscr(mdscr);

    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
}

int32_t kx_hwbp_on_breakpoint(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs)
{
    uint64_t cur_mm   = kx_kutil_current_mm();
    int32_t  cur_tgid = kx_kutil_current_tgid();
    int32_t  cur_tid  = kx_kutil_current_tid();
    uint64_t pc       = regs ? regs->pc : addr;

    kx_hwbp_cb_t cb = NULL;
    struct kx_hwbp_event ev;
    kx_memset(&ev, 0, sizeof(ev));

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
    for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
        const struct kx_brp_slot *s = &g_hwbp.brps[i];
        if (!s->in_use)
            continue;
        if (s->va != pc && s->va != addr)
            continue;
        if (!task_matches_target(s->mm, s->tgid, s->tid, s->flags,
                                 cur_mm, cur_tgid, cur_tid))
            continue;
        cb = s->callback;
        ev.handle        = s->handle;
        ev.addr          = addr;
        ev.pc            = pc;
        ev.esr           = esr;
        ev.pt_regs       = regs;
        ev.tgid          = cur_tgid;
        ev.tid           = cur_tid;
        ev.slot          = i;
        ev.is_watchpoint = 0U;
        ev.udata         = s->udata;
        break;
    }
    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    return cb ? cb(&ev) : 0;
}

int32_t kx_hwbp_on_watchpoint(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs)
{
    uint64_t cur_mm   = kx_kutil_current_mm();
    int32_t  cur_tgid = kx_kutil_current_tgid();
    int32_t  cur_tid  = kx_kutil_current_tid();
    uint64_t pc       = regs ? regs->pc : 0;

    kx_hwbp_cb_t cb = NULL;
    struct kx_hwbp_event ev;
    kx_memset(&ev, 0, sizeof(ev));

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
        const struct kx_wrp_slot *s = &g_hwbp.wrps[i];
        if (!s->in_use)
            continue;
        if (addr < s->va || addr >= s->va + s->len)
            continue;
        if (!task_matches_target(s->mm, s->tgid, s->tid, s->flags,
                                 cur_mm, cur_tgid, cur_tid))
            continue;
        cb = s->callback;
        ev.handle        = s->handle;
        ev.addr          = addr;
        ev.pc            = pc;
        ev.esr           = esr;
        ev.pt_regs       = regs;
        ev.tgid          = cur_tgid;
        ev.tid           = cur_tid;
        ev.slot          = i;
        ev.is_watchpoint = 1U;
        ev.udata         = s->udata;
        break;
    }
    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    return cb ? cb(&ev) : 0;
}

int32_t kx_hwbp_on_single_step(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs)
{
    uint64_t cur_mm   = kx_kutil_current_mm();
    int32_t  cur_tgid = kx_kutil_current_tgid();
    int32_t  cur_tid  = kx_kutil_current_tid();
    uint64_t pc       = regs ? regs->pc : addr;

    kx_hwbp_cb_t cb = NULL;
    struct kx_hwbp_event ev;
    kx_memset(&ev, 0, sizeof(ev));

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
    for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
        const struct kx_ss_slot *s = &g_hwbp.ss[i];
        if (!s->in_use)
            continue;
        if (s->tid != cur_tid)
            continue;
        if (s->mm != 0 && cur_mm != 0 && s->mm != cur_mm)
            continue;
        cb = s->callback;
        ev.handle        = s->handle;
        ev.addr          = pc;
        ev.pc            = pc;
        ev.esr           = esr;
        ev.pt_regs       = regs;
        ev.tgid          = cur_tgid;
        ev.tid           = cur_tid;
        ev.slot          = i;
        ev.is_watchpoint = 2U;
        ev.udata         = s->udata;
        break;
    }
    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    return cb ? cb(&ev) : 0;
}

uint32_t kx_hwbp_reclaim_client(uint32_t client_id)
{
    uint32_t reclaimed = 0;
    int need_remove = 0;
    uint64_t irq = 0;

    kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
    for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
        if (g_hwbp.brps[i].in_use && g_hwbp.brps[i].client_id == client_id) {
            kx_memset(&g_hwbp.brps[i], 0, sizeof(g_hwbp.brps[i]));
            kx_dbg_write_brp(i, 0, 0);
            if (g_hwbp.active_total > 0U)
                g_hwbp.active_total--;
            reclaimed++;
        }
    }
    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
        if (g_hwbp.wrps[i].in_use && g_hwbp.wrps[i].client_id == client_id) {
            kx_memset(&g_hwbp.wrps[i], 0, sizeof(g_hwbp.wrps[i]));
            kx_dbg_write_wrp(i, 0, 0);
            if (g_hwbp.active_total > 0U)
                g_hwbp.active_total--;
            reclaimed++;
        }
    }
    for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
        if (g_hwbp.ss[i].in_use && g_hwbp.ss[i].client_id == client_id) {
            kx_memset(&g_hwbp.ss[i], 0, sizeof(g_hwbp.ss[i]));
            if (g_hwbp.active_total > 0U)
                g_hwbp.active_total--;
            reclaimed++;
        }
    }
    if (g_hwbp.active_total == 0U && g_hwbp.hooks_installed)
        need_remove = 1;
    kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

    maybe_deactivate_hooks(need_remove);
    return reclaimed;
}

void kx_hwbp_count_client(uint32_t client_id, uint32_t *brp,
                          uint32_t *wrp, uint32_t *ss)
{
    uint32_t b = 0, w = 0, s = 0;
    for (uint32_t i = 0; i < g_hwbp.num_brp; i++)
        if (g_hwbp.brps[i].in_use && g_hwbp.brps[i].client_id == client_id)
            b++;
    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++)
        if (g_hwbp.wrps[i].in_use && g_hwbp.wrps[i].client_id == client_id)
            w++;
    for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++)
        if (g_hwbp.ss[i].in_use && g_hwbp.ss[i].client_id == client_id)
            s++;
    if (brp) *brp = b;
    if (wrp) *wrp = w;
    if (ss)  *ss  = s;
}

void kx_hwbp_fill_stats(struct kx_status_snapshot *snap)
{
    uint32_t n = 0;
    uint32_t brp_used = 0;
    uint32_t wrp_used = 0;

    for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
        if (!g_hwbp.brps[i].in_use)
            continue;
        brp_used++;
        if (n < KX_ARRAY_SIZE(snap->hwbp_slots)) {
            snap->hwbp_slots[n].slot          = i;
            snap->hwbp_slots[n].client_id     = g_hwbp.brps[i].client_id;
            snap->hwbp_slots[n].is_watchpoint = 0U;
            snap->hwbp_slots[n].type_or_len   = 4U;
            snap->hwbp_slots[n].tgid          = g_hwbp.brps[i].tgid;
            snap->hwbp_slots[n].tid           = g_hwbp.brps[i].tid;
            snap->hwbp_slots[n].va            = g_hwbp.brps[i].va;
            n++;
        }
    }

    for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
        if (!g_hwbp.wrps[i].in_use)
            continue;
        wrp_used++;
        if (n < KX_ARRAY_SIZE(snap->hwbp_slots)) {
            snap->hwbp_slots[n].slot          = i;
            snap->hwbp_slots[n].client_id     = g_hwbp.wrps[i].client_id;
            snap->hwbp_slots[n].is_watchpoint = 1U;
            snap->hwbp_slots[n].type_or_len   = (g_hwbp.wrps[i].type << 16) | (g_hwbp.wrps[i].len & 0xffffU);
            snap->hwbp_slots[n].tgid          = g_hwbp.wrps[i].tgid;
            snap->hwbp_slots[n].tid           = g_hwbp.wrps[i].tid;
            snap->hwbp_slots[n].va            = g_hwbp.wrps[i].va;
            n++;
        }
    }

    snap->num_hwbp_slots    = n;
    snap->summary.brp_used  = brp_used;
    snap->summary.brp_total = g_hwbp.num_brp;
    snap->summary.wrp_used  = wrp_used;
    snap->summary.wrp_total = g_hwbp.num_wrp;
}
