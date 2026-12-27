#include "kernex.h"

KX_NAME("demo_hwbp");
KX_VERSION("1.0");
KX_LICENSE("GPL");

#define DEMO_HWBP_RPC 0x4B582001U

static uint64_t          g_brp;
static uint64_t          g_wrp;
static volatile uint64_t g_brp_hits;
static volatile uint64_t g_wrp_hits;

static int32_t on_step_done(const struct kx_hwbp_event *ev)
{
    struct kx_client *c = (struct kx_client *)ev->udata;
    kx_ss_disable(c, ev->handle);
    return 1;
}

static int32_t on_brp_hit(const struct kx_hwbp_event *ev)
{
    struct kx_client *c = (struct kx_client *)ev->udata;
    kx_atomic_add_fetch(&g_brp_hits, 1ULL);

    struct kx_ss_cfg ss = {
        .mm            = 0,
        .tid           = ev->tid,
        .flags         = 0,
        .mask_brp_bits = (1U << ev->slot),
        .mask_wrp_bits = 0,
        .callback      = on_step_done,
        .udata         = c,
    };
    uint64_t ss_handle = 0;
    kx_ss_enable(c, &ss, &ss_handle);
    return 1;
}

static int32_t on_wrp_hit(const struct kx_hwbp_event *ev)
{
    (void)ev;
    kx_atomic_add_fetch(&g_wrp_hits, 1ULL);
    return 1;
}

static int64_t on_hwbp_rpc(uint64_t cmd, uint64_t tgid, uint64_t va,
                           uint64_t len, void *ctx)
{
    struct kx_client *c = (struct kx_client *)ctx;
    if (c->api->auth_check(KX_AUTH_ROOT | KX_AUTH_CAP_SYS_PTRACE) != KX_OK)
        return -KX_EPERM;

    if (cmd == 1ULL) {
        if (g_brp)
            return -KX_EBUSY;
        struct kx_brp_cfg cfg = {
            .tgid     = (int32_t)tgid,
            .va       = va,
            .callback = on_brp_hit,
            .udata    = c,
        };
        return kx_brp_alloc(c, &cfg, &g_brp);
    }

    if (cmd == 2ULL) {
        if (g_wrp)
            return -KX_EBUSY;
        struct kx_wrp_cfg cfg = {
            .tgid     = (int32_t)tgid,
            .va       = va,
            .len      = len ? (uint32_t)len : 4U,
            .type     = KX_WP_WRITE,
            .callback = on_wrp_hit,
            .udata    = c,
        };
        return kx_wrp_alloc(c, &cfg, &g_wrp);
    }

    if (cmd == 0ULL) {
        if (g_brp) {
            kx_brp_free(c, g_brp);
            g_brp = 0;
        }
        if (g_wrp) {
            kx_wrp_free(c, g_wrp);
            g_wrp = 0;
        }
        return KX_OK;
    }

    return (int64_t)(kx_atomic_load_acq(&g_brp_hits) + kx_atomic_load_acq(&g_wrp_hits));
}

static int hwbp_init(struct kx_client *c)
{
    uint32_t brps = 0, wrps = 0;
    c->api->hwbp_caps(&brps, &wrps);
    c->api->log(KX_LOG_INFO, "demo_hwbp: caps brp=%u wrp=%u\n",
                (uint64_t)brps, (uint64_t)wrps);
    return kx_rpc_register(c, DEMO_HWBP_RPC, on_hwbp_rpc, c);
}

static void hwbp_exit(struct kx_client *c)
{
    kx_rpc_unregister(c, DEMO_HWBP_RPC);
    if (g_wrp)
        kx_wrp_free(c, g_wrp);
    if (g_brp)
        kx_brp_free(c, g_brp);
}

KX_INIT(hwbp_init);
KX_EXIT(hwbp_exit);
