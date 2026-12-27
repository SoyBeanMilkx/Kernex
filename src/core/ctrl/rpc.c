#include "internal.h"

struct kx_rpc_entry {
    volatile uint32_t active;
    uint32_t          client_id;
    uint32_t          option_magic;
    uint32_t          reserved;
    kx_rpc_handler_t  handler;
    void             *ctx;
};

struct kx_rpc_mgr {
    kx_spinlock_t       lock;
    uint64_t            prctl_hook_handle;
    struct kx_rpc_entry entries[KX_MAX_RPC_HANDLERS];
};

static struct kx_rpc_mgr g_rpc;

int64_t kx_rpc_dispatch_prctl(uint64_t option, uint64_t arg2, uint64_t arg3,
                              uint64_t arg4, uint64_t arg5, int *out_handled)
{
    if (out_handled)
        *out_handled = 0;

    uint32_t opt32 = (uint32_t)option;

    if (opt32 == KX_PRCTL_ATTACH_KERN && arg2 == KX_PRCTL_COOKIE && arg3 != 0) {
        if (out_handled)
            *out_handled = 1;

#ifndef KX_HOST_TEST
        if ((arg3 >> 63) == 0)
            return -KX_EPERM;
#endif
        struct kx_kern_attach_req *req = (struct kx_kern_attach_req *)(uintptr_t)arg3;
        uint32_t cid = 0;
        int32_t rc = kx_client_attach_internal(req->name, req->abi_major,
                                               req->abi_minor, &cid);
        if (rc != KX_OK)
            return rc;

        req->out_client_id = cid;
        req->out_api_addr  = (uint64_t)(uintptr_t)&g_kx_hub.api;
        req->out_token     = g_kx_hub.session_token;
        return KX_OK;
    }

    if (opt32 == KX_PRCTL_DISCOVER && arg2 == KX_PRCTL_COOKIE) {
        if (out_handled)
            *out_handled = 1;

        int32_t auth = kx_kutil_auth_check(KX_AUTH_ROOT | KX_AUTH_CAP_SYS_PTRACE);
        if (auth != KX_OK)
            return auth;
        if (!arg3)
            return -KX_EINVAL;

        struct kx_discover_reply reply;
        kx_hub_fill_discover_reply(&reply);

        uint64_t copy_len = arg4 ? KX_MIN(arg4, (uint64_t)sizeof(reply))
                                 : (uint64_t)sizeof(reply);
        int64_t rc = kx_kutil_copy_to_user((void *)(uintptr_t)arg3, &reply, copy_len);
        return (rc == 0) ? KX_OK : rc;
    }

    if (opt32 == KX_PRCTL_STATUS && arg2 == KX_PRCTL_COOKIE) {
        if (out_handled)
            *out_handled = 1;

        int32_t auth = kx_kutil_auth_check(KX_AUTH_ROOT | KX_AUTH_CAP_SYS_PTRACE);
        if (auth != KX_OK)
            return auth;
        if (!arg3)
            return -KX_EINVAL;

        struct kx_status_snapshot *snap = (struct kx_status_snapshot *)kx_kutil_alloc(
            sizeof(*snap), KX_ALLOC_VMALLOC | KX_ALLOC_ZERO);
        if (!snap)
            return -KX_ENOMEM;

        kx_query_status_impl(snap);
        uint64_t copy_len = arg4 ? KX_MIN(arg4, (uint64_t)sizeof(*snap))
                                 : (uint64_t)sizeof(*snap);
        int64_t rc = kx_kutil_copy_to_user((void *)(uintptr_t)arg3, snap, copy_len);
        kx_kutil_free(snap, KX_ALLOC_VMALLOC);
        return (rc == 0) ? KX_OK : rc;
    }

    for (uint32_t i = 0; i < KX_MAX_RPC_HANDLERS; i++) {
        if (kx_atomic_load_acq(&g_rpc.entries[i].active) &&
            g_rpc.entries[i].option_magic == opt32) {
            kx_rpc_handler_t fn = g_rpc.entries[i].handler;
            void *ctx = g_rpc.entries[i].ctx;
            if (fn) {
                if (out_handled)
                    *out_handled = 1;
                return fn(arg2, arg3, arg4, arg5, ctx);
            }
        }
    }

    return 0;
}

static void prctl_hook_before(struct kx_hook_args *args)
{
    const struct kx_pt_regs *regs = (const struct kx_pt_regs *)(uintptr_t)args->arg[0];
    if (!regs)
        return;

    int handled = 0;
    int64_t ret = kx_rpc_dispatch_prctl(regs->regs[0], regs->regs[1],
                                        regs->regs[2], regs->regs[3],
                                        regs->regs[4], &handled);
    if (handled) {
        args->ret = (uint64_t)ret;
        args->skip_origin = 1;
    }
}

int32_t kx_rpc_subsystem_init(void)
{
    kx_memset(&g_rpc, 0, sizeof(g_rpc));

    uint64_t prctl_addr = g_kx_hub.ksyms.prctl_addr;
    if (!prctl_addr) {
        prctl_addr = kx_kallsyms_lookup("__arm64_sys_prctl");
        if (!prctl_addr)
            prctl_addr = kx_kallsyms_lookup("sys_prctl");
        g_kx_hub.ksyms.prctl_addr = prctl_addr;
    }

    if (prctl_addr) {
        int32_t rc = kx_hook_add_impl(KX_CLIENT_ID_HUB, prctl_addr,
                                      prctl_hook_before, NULL, NULL,
                                      &g_rpc.prctl_hook_handle);
        if (rc != KX_OK)
            return rc;
        g_kx_hub.prctl_hook_handle = g_rpc.prctl_hook_handle;
    }
    return KX_OK;
}

void kx_rpc_subsystem_fini(void)
{
    if (g_rpc.prctl_hook_handle) {
        kx_hook_del_impl(KX_CLIENT_ID_HUB, g_rpc.prctl_hook_handle);
        g_rpc.prctl_hook_handle = 0;
        g_kx_hub.prctl_hook_handle = 0;
    }
    kx_memset(g_rpc.entries, 0, sizeof(g_rpc.entries));
}

int32_t kx_rpc_register_impl(uint32_t client_id, uint32_t option_magic,
                             kx_rpc_handler_t handler, void *ctx)
{
    if (!handler || option_magic == 0U)
        return -KX_EINVAL;

    if (option_magic == KX_PRCTL_DISCOVER ||
        option_magic == KX_PRCTL_ATTACH_KERN ||
        option_magic == KX_PRCTL_STATUS)
        return -KX_EPERM;

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_rpc.lock, &irq);

    int32_t free_idx = -1;
    for (uint32_t i = 0; i < KX_MAX_RPC_HANDLERS; i++) {
        if (kx_atomic_load_rlx(&g_rpc.entries[i].active)) {
            if (g_rpc.entries[i].option_magic == option_magic) {
                kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
                return -KX_EEXIST;
            }
        } else if (free_idx < 0) {
            free_idx = (int32_t)i;
        }
    }

    if (free_idx < 0) {
        kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
        return -KX_ENOSPC;
    }

    struct kx_rpc_entry *e = &g_rpc.entries[free_idx];
    e->client_id    = client_id;
    e->option_magic = option_magic;
    e->handler      = handler;
    e->ctx          = ctx;
    kx_atomic_store_rel(&e->active, 1U);

    kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
    return KX_OK;
}

int32_t kx_rpc_unregister_impl(uint32_t client_id, uint32_t option_magic)
{
    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_rpc.lock, &irq);

    for (uint32_t i = 0; i < KX_MAX_RPC_HANDLERS; i++) {
        if (kx_atomic_load_rlx(&g_rpc.entries[i].active) &&
            g_rpc.entries[i].option_magic == option_magic) {
            if (g_rpc.entries[i].client_id != client_id) {
                kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
                return -KX_EPERM;
            }
            kx_atomic_store_rel(&g_rpc.entries[i].active, 0U);
            g_rpc.entries[i].handler = NULL;
            g_rpc.entries[i].ctx = NULL;
            g_rpc.entries[i].option_magic = 0;
            g_rpc.entries[i].client_id = 0;
            kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
            return KX_OK;
        }
    }

    kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
    return -KX_ENOENT;
}

uint32_t kx_rpc_reclaim_client(uint32_t client_id)
{
    uint32_t reclaimed = 0;
    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_rpc.lock, &irq);

    for (uint32_t i = 0; i < KX_MAX_RPC_HANDLERS; i++) {
        if (kx_atomic_load_rlx(&g_rpc.entries[i].active) &&
            g_rpc.entries[i].client_id == client_id) {
            kx_atomic_store_rel(&g_rpc.entries[i].active, 0U);
            kx_memset(&g_rpc.entries[i], 0, sizeof(g_rpc.entries[i]));
            reclaimed++;
        }
    }

    kx_spin_unlock_irqrestore_impl(&g_rpc.lock, irq);
    return reclaimed;
}

uint32_t kx_rpc_count_total(void)
{
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < KX_MAX_RPC_HANDLERS; i++)
        if (kx_atomic_load_acq(&g_rpc.entries[i].active))
            cnt++;
    return cnt;
}

uint32_t kx_rpc_count_client(uint32_t client_id)
{
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < KX_MAX_RPC_HANDLERS; i++)
        if (kx_atomic_load_acq(&g_rpc.entries[i].active) &&
            g_rpc.entries[i].client_id == client_id)
            cnt++;
    return cnt;
}
