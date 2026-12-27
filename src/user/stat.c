#include "internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

int64_t kx_rpc_call(uint32_t option_magic, uint64_t arg2, uint64_t arg3,
                    uint64_t arg4, uint64_t arg5)
{
#if defined(__linux__)
    long rc = prctl((int)option_magic,
                    (unsigned long)arg2,
                    (unsigned long)arg3,
                    (unsigned long)arg4,
                    (unsigned long)arg5);
    if (rc < 0)
        return (int64_t)-errno;
    return (int64_t)rc;
#else
    (void)option_magic; (void)arg2; (void)arg3; (void)arg4; (void)arg5;
    return -ENOSYS;
#endif
}

int kx_user_discover(struct kx_discover_reply *out)
{
    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));

#if defined(__linux__)
    int rc = prctl((int)KX_PRCTL_DISCOVER,
                   (unsigned long)KX_PRCTL_COOKIE,
                   (unsigned long)out,
                   (unsigned long)sizeof(*out),
                   0UL);
    if (rc < 0)
        return -errno;
    if (out->magic != KX_API_MAGIC)
        return -ENOENT;
    return 0;
#else
    return -ENOSYS;
#endif
}

int kx_user_status(struct kx_status_snapshot *out)
{
    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));

#if defined(__linux__)
    int rc = prctl((int)KX_PRCTL_STATUS,
                   (unsigned long)KX_PRCTL_COOKIE,
                   (unsigned long)out,
                   (unsigned long)sizeof(*out),
                   0UL);
    if (rc < 0)
        return -errno;
    if (out->summary.magic != KX_API_MAGIC)
        return -ENOENT;
    return 0;
#else
    return -ENOSYS;
#endif
}

int kx_user_print_status(int concise)
{
    struct kx_status_snapshot *snap = (struct kx_status_snapshot *)calloc(1, sizeof(*snap));
    if (!snap)
        return -ENOMEM;

    int rc = kx_user_status(snap);
    if (rc != 0) {
        fprintf(stderr, "kernex: no live kx_hub detected (rc=%d)\n", rc);
        free(snap);
        return rc;
    }

    const struct kx_discover_reply *s = &snap->summary;
    printf("kx_hub v%u.%u  base=0x%016llx  size=0x%x  refcount=%d  btf=%s\n",
           s->abi_major, s->abi_minor,
           (unsigned long long)s->hub_base, s->hub_size,
           s->refcount, s->btf_ready ? "ready" : "absent");
    printf("clients=%u  hooks=%u  rpc=%u  BRP=%u/%u  WRP=%u/%u\n",
           s->client_count, s->hook_count, s->rpc_count,
           s->brp_used, s->brp_total, s->wrp_used, s->wrp_total);

    if (snap->num_clients > 0) {
        printf("\nClients:\n");
        printf("  %-4s %-24s %-6s %-4s %-4s %-4s %-4s\n",
               "ID", "NAME", "HOOKS", "BRP", "WRP", "SS", "RPC");
        for (uint32_t i = 0; i < snap->num_clients; i++) {
            const struct kx_client_stat *c = &snap->clients[i];
            printf("  %-4u %-24s %-6u %-4u %-4u %-4u %-4u\n",
                   c->client_id, c->name, c->hooks_owned,
                   c->brp_owned, c->wrp_owned, c->ss_owned, c->rpc_owned);
        }
    }

    if (!concise && snap->num_hooks > 0) {
        printf("\nInline Hooks:\n");
        printf("  %-18s %-8s %-10s %-8s\n", "TARGET_ADDR", "CHAIN", "INFLIGHT", "PATCH_B");
        for (uint32_t i = 0; i < snap->num_hooks; i++) {
            const struct kx_hook_stat *h = &snap->hooks[i];
            printf("  0x%016llx %-8u %-10u %-8u\n",
                   (unsigned long long)h->target_addr,
                   h->chain_len, h->inflight, h->patch_len);
        }
    }

    if (!concise && snap->num_hwbp_slots > 0) {
        printf("\nHardware Debug Slots:\n");
        printf("  %-5s %-5s %-8s %-8s %-8s %-18s\n",
               "KIND", "SLOT", "CLIENT", "TGID", "TID", "VA");
        for (uint32_t i = 0; i < snap->num_hwbp_slots; i++) {
            const struct kx_hwbp_slot_stat *d = &snap->hwbp_slots[i];
            printf("  %-5s %-5u %-8u %-8d %-8d 0x%016llx\n",
                   d->is_watchpoint ? "WRP" : "BRP",
                   d->slot, d->client_id, d->tgid, d->tid,
                   (unsigned long long)d->va);
        }
    }

    free(snap);
    return 0;
}
