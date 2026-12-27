#include "internal.h"

struct kx_client_slot {
    uint32_t active;
    uint32_t client_id;
    uint16_t abi_major;
    uint16_t abi_minor;
    char     name[KX_MAX_CLIENT_NAME];
};

struct kx_client_mgr {
    kx_spinlock_t         lock;
    uint32_t              next_id;
    struct kx_client_slot clients[KX_MAX_CLIENTS];
};

static struct kx_client_mgr g_clients;

void kx_client_subsystem_init(void)
{
    kx_memset(&g_clients, 0, sizeof(g_clients));
    g_clients.next_id = 1U;
}

static int32_t attach_common(const char *name, uint16_t abi_major,
                             uint16_t abi_minor, int is_first,
                             uint32_t *out_client_id)
{
    if (!out_client_id)
        return -KX_EINVAL;

    if (abi_major != KX_ABI_MAJOR)
        return -KX_EPROTO;

    if (abi_minor > KX_ABI_MINOR)
        return -KX_EPROTO;

    if (!is_first) {
        if (!kx_atomic_inc_not_zero(&g_kx_hub.refcount))
            return -KX_EAGAIN;
    }

    uint64_t irq = 0;
    kx_spin_lock_irqsave_impl(&g_clients.lock, &irq);

    int32_t free_idx = -1;
    for (uint32_t i = 0; i < KX_MAX_CLIENTS; i++) {
        if (!g_clients.clients[i].active) {
            free_idx = (int32_t)i;
            break;
        }
    }

    if (free_idx < 0) {
        kx_spin_unlock_irqrestore_impl(&g_clients.lock, irq);
        if (!is_first)
            kx_atomic_sub_fetch(&g_kx_hub.refcount, 1);
        return -KX_ENOSPC;
    }

    uint32_t cid = g_clients.next_id++;
    if (cid == 0U)
        cid = g_clients.next_id++;

    struct kx_client_slot *c = &g_clients.clients[free_idx];
    c->active    = 1U;
    c->client_id = cid;
    c->abi_major = abi_major;
    c->abi_minor = abi_minor;
    kx_strlcpy(c->name, (name && name[0]) ? name : "unnamed", sizeof(c->name));

    kx_spin_unlock_irqrestore_impl(&g_clients.lock, irq);

    *out_client_id = cid;
    return KX_OK;
}

int32_t kx_client_attach_internal(const char *name, uint16_t abi_major,
                                  uint16_t abi_minor, uint32_t *out_client_id)
{
    return attach_common(name, abi_major, abi_minor, 0, out_client_id);
}

int32_t kx_client_attach_first(const char *name, uint16_t abi_major,
                               uint16_t abi_minor, uint32_t *out_client_id)
{
    kx_atomic_store_rel(&g_kx_hub.refcount, 1);
    int32_t rc = attach_common(name, abi_major, abi_minor, 1, out_client_id);
    if (rc != KX_OK)
        kx_atomic_store_rel(&g_kx_hub.refcount, 0);
    return rc;
}

int32_t kx_client_attach_impl(const char *name, uint16_t abi_major,
                              uint16_t abi_minor, uint64_t token,
                              uint32_t *out_client_id)
{
    if (token != g_kx_hub.session_token)
        return -KX_EACCES;
    return attach_common(name, abi_major, abi_minor, 0, out_client_id);
}

int32_t kx_client_detach_impl(uint32_t client_id,
                              struct kx_hub_teardown_info *out_teardown)
{
    if (client_id == KX_CLIENT_ID_HUB)
        return -KX_EINVAL;

    if (out_teardown)
        kx_memset(out_teardown, 0, sizeof(*out_teardown));

    uint64_t irq = 0;
    char cname[KX_MAX_CLIENT_NAME];
    kx_memset(cname, 0, sizeof(cname));
    int found = 0;

    kx_spin_lock_irqsave_impl(&g_clients.lock, &irq);
    for (uint32_t i = 0; i < KX_MAX_CLIENTS; i++) {
        if (g_clients.clients[i].active && g_clients.clients[i].client_id == client_id) {
            kx_strlcpy(cname, g_clients.clients[i].name, sizeof(cname));
            kx_memset(&g_clients.clients[i], 0, sizeof(g_clients.clients[i]));
            found = 1;
            break;
        }
    }
    kx_spin_unlock_irqrestore_impl(&g_clients.lock, irq);

    if (!found)
        return -KX_ENOENT;

    uint32_t leak_hooks = kx_hook_reclaim_client(client_id);
    uint32_t leak_hwbp  = kx_hwbp_reclaim_client(client_id);
    uint32_t leak_rpc   = kx_rpc_reclaim_client(client_id);
    uint32_t total_leaks = leak_hooks + leak_hwbp + leak_rpc;

    if (total_leaks > 0U) {
        kx_kutil_log(KX_LOG_WARN,
                     "kernex: client '%s' (id=%u) leaked %u resources (hooks=%u hwbp=%u rpc=%u), auto-reclaimed\n",
                     cname, client_id, total_leaks, leak_hooks, leak_hwbp, leak_rpc);
    }

    if (out_teardown)
        out_teardown->leaked_resources = total_leaks;

    int32_t rem = kx_atomic_sub_fetch(&g_kx_hub.refcount, 1);
    if (rem == 0) {
        kx_atomic_store_rel(&g_kx_hub.shutting_down, 1);
        kx_hub_teardown_all();

        if (out_teardown) {
            if (kx_hook_has_blocked_inflight()) {
                out_teardown->should_free_hub = 0U;
            } else {
                out_teardown->should_free_hub = 1U;
                out_teardown->alloc           = g_kx_hub.alloc;
            }
        }
    }

    return KX_OK;
}

void kx_hub_fill_discover_reply(struct kx_discover_reply *out)
{
    if (!out)
        return;

    kx_memset(out, 0, sizeof(*out));
    out->magic         = KX_API_MAGIC;
    out->abi_major     = KX_ABI_MAJOR;
    out->abi_minor     = KX_ABI_MINOR;
    out->struct_size   = (uint32_t)sizeof(struct kx_api);
    out->api_addr      = (uint64_t)(uintptr_t)&g_kx_hub.api;
    out->session_token = g_kx_hub.session_token;
    out->hub_base      = g_kx_hub.alloc.base;
    out->hub_size      = g_kx_hub.alloc.total_size;
    out->refcount      = kx_atomic_load_acq(&g_kx_hub.refcount);
    out->rpc_count     = kx_rpc_count_total();
    out->btf_ready     = (uint32_t)kx_btf_available_impl();

    uint32_t c_cnt = 0;
    for (uint32_t i = 0; i < KX_MAX_CLIENTS; i++)
        if (g_clients.clients[i].active)
            c_cnt++;
    out->client_count = c_cnt;

    uint32_t brp_tot = 0, wrp_tot = 0;
    kx_hwbp_caps_impl(&brp_tot, &wrp_tot);
    out->brp_total = brp_tot;
    out->wrp_total = wrp_tot;
}

int32_t kx_query_status_impl(struct kx_status_snapshot *out_status)
{
    if (!out_status)
        return -KX_EINVAL;

    kx_memset(out_status, 0, sizeof(*out_status));
    kx_hub_fill_discover_reply(&out_status->summary);

    uint64_t irq = 0;
    uint32_t nc = 0;
    kx_spin_lock_irqsave_impl(&g_clients.lock, &irq);
    for (uint32_t i = 0; i < KX_MAX_CLIENTS; i++) {
        if (!g_clients.clients[i].active)
            continue;
        uint32_t cid = g_clients.clients[i].client_id;
        struct kx_client_stat *cs = &out_status->clients[nc++];
        cs->client_id   = cid;
        cs->hooks_owned = kx_hook_count_client(cid);
        kx_hwbp_count_client(cid, &cs->brp_owned, &cs->wrp_owned, &cs->ss_owned);
        cs->rpc_owned   = kx_rpc_count_client(cid);
        kx_strlcpy(cs->name, g_clients.clients[i].name, sizeof(cs->name));
    }
    kx_spin_unlock_irqrestore_impl(&g_clients.lock, irq);

    out_status->num_clients = nc;
    out_status->summary.client_count = nc;

    kx_hook_fill_stats(out_status);
    kx_hwbp_fill_stats(out_status);
    return KX_OK;
}
