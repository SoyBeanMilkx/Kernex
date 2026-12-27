#include "kernex.h"
#include "syscall.h"

KX_NAME("demo_mini");
KX_VERSION("1.0");
KX_LICENSE("GPL");

static uint64_t g_hook;

static void on_getpid(struct kx_hook_args *args)
{
    (void)args;
}

static int mini_init(struct kx_client *c)
{
    c->api->log(KX_LOG_INFO, "demo_mini: loaded (cid=%u)\n", (uint64_t)c->client_id);
    return kx_hook_add_sym(c, KX_SYS_GETPID, on_getpid, NULL, c, &g_hook);
}

KX_INIT(mini_init);
