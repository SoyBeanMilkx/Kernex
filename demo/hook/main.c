#include "kernex.h"
#include "syscall.h"

KX_NAME("demo_hook");
KX_VERSION("1.0");
KX_LICENSE("GPL");
KX_AUTHOR("kernex");
KX_DESCRIPTION("Inline hook chain demo");

static uint64_t          g_hook_primary;
static uint64_t          g_hook_secondary;
static volatile uint64_t g_hits;
static volatile uint64_t g_total_ns;

static void primary_before(struct kx_hook_args *args)
{
    struct kx_client *c = (struct kx_client *)args->udata;
    args->local[0] = c->api->time_ns();
    kx_atomic_add_fetch(&g_hits, 1ULL);
}

static void primary_after(struct kx_hook_args *args)
{
    struct kx_client *c = (struct kx_client *)args->udata;
    uint64_t dt = c->api->time_ns() - args->local[0];
    kx_atomic_add_fetch(&g_total_ns, dt);
}

static void secondary_before(struct kx_hook_args *args)
{
    struct kx_pt_regs *regs = kx_syscall_regs(args);
    args->local[0] = regs ? (uint64_t)(int64_t)regs->syscallno : args->lr;
}

static int hook_init(struct kx_client *c)
{
    uint64_t target = kx_lookup(c, KX_SYS_GETPID);
    if (!target)
        return -KX_ENOENT;

    struct kx_hook_cfg cfg1 = {
        .target_addr = target,
        .before      = primary_before,
        .after       = primary_after,
        .udata       = c,
        .priority    = 10,
        .flags       = KX_HOOK_F_NO_REENTER,
    };
    int32_t rc = kx_hook_add_ex(c, &cfg1, &g_hook_primary);
    if (rc != KX_OK)
        return rc;

    struct kx_hook_cfg cfg2 = {
        .target_addr = target,
        .before      = secondary_before,
        .after       = NULL,
        .udata       = c,
        .priority    = 20,
        .flags       = KX_HOOK_F_DISABLED,
    };
    rc = kx_hook_add_ex(c, &cfg2, &g_hook_secondary);
    if (rc != KX_OK) {
        kx_hook_del(c, g_hook_primary);
        g_hook_primary = 0;
        return rc;
    }

    kx_hook_set_enabled(c, g_hook_secondary, 1);
    c->api->log(KX_LOG_INFO, "demo_hook: stacked 2 hooks on 0x%llx\n", target);
    return 0;
}

static void hook_exit(struct kx_client *c)
{
    if (g_hook_secondary)
        kx_hook_del(c, g_hook_secondary);
    if (g_hook_primary)
        kx_hook_del(c, g_hook_primary);
    c->api->log(KX_LOG_INFO, "demo_hook: hits=%llu total_ns=%llu\n",
                kx_atomic_load_acq(&g_hits), kx_atomic_load_acq(&g_total_ns));
}

KX_INIT(hook_init);
KX_EXIT(hook_exit);
