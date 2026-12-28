#include "kernex.h"
#include "syscall.h"

#define DEMO_RPC_PING 0x4B581001U

#if defined(KX_FREESTANDING)

KX_NAME("demo_rpc");
KX_VERSION("1.0");
KX_LICENSE("GPL");

static uint64_t          g_hook;
static volatile uint64_t g_hits;

static void on_getpid(struct kx_hook_args *args)
{
    (void)args;
    kx_atomic_add_fetch(&g_hits, 1ULL);
}

static int64_t on_rpc_ping(uint64_t a2, uint64_t a3, uint64_t a4,
                           uint64_t a5, void *ctx)
{
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    struct kx_client *c = (struct kx_client *)ctx;
    if (c->api->auth_check(KX_AUTH_ROOT) != KX_OK)
        return -KX_EPERM;
    return (int64_t)kx_atomic_load_acq(&g_hits);
}

static int rpc_init(struct kx_client *c)
{
    int32_t rc = kx_hook_add_sym(c, KX_SYS_GETPID, on_getpid, NULL, c, &g_hook);
    if (rc != KX_OK)
        return rc;

    rc = kx_rpc_register(c, DEMO_RPC_PING, on_rpc_ping, c);
    if (rc != KX_OK) {
        kx_hook_del(c, g_hook);
        g_hook = 0;
    }
    return rc;
}

static void rpc_exit(struct kx_client *c)
{
    kx_rpc_unregister(c, DEMO_RPC_PING);
    if (g_hook)
        kx_hook_del(c, g_hook);
}

KX_INIT(rpc_init);
KX_EXIT(rpc_exit);

#else

#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static int rpc_app_main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    pid_t pid = (pid_t)syscall(__NR_getpid);
    (void)syscall(__NR_getpid);
    (void)syscall(__NR_getpid);

    int64_t hits = kx_rpc_call(DEMO_RPC_PING, 0, 0, 0, 0);
    if (hits < 0) {
        fprintf(stderr, "[demo_rpc] rpc failed: %lld\n", (long long)hits);
        return 1;
    }

    printf("[demo_rpc] module=%s pid=%d getpid_hits=%lld\n",
           kx_app_module_name(), (int)pid, (long long)hits);
    kx_user_print_status(1);
    return 0;
}

static void rpc_app_exit(void)
{
    printf("[demo_rpc] userspace cleanup done\n");
}

KX_APP_MAIN(rpc_app_main);
KX_APP_EXIT(rpc_app_exit);

#endif
