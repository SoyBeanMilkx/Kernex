#include "kernex.h"

KX_NAME("demo_probe");
KX_VERSION("1.0");
KX_LICENSE("GPL");

static volatile uint64_t g_online_cpus;

static void on_each_cpu_cb(void *udata)
{
    volatile uint64_t *cnt = (volatile uint64_t *)udata;
    kx_atomic_add_fetch(cnt, 1ULL);
}

static int probe_init(struct kx_client *c)
{
    uint32_t kver = c->api->kernel_version();
    int32_t has_btf = c->api->btf_available();

    int32_t task_sz = -1;
    int32_t mm_off  = -1;
    struct kx_btf_member_info pid_info;
    if (has_btf) {
        task_sz = c->api->btf_struct_size("task_struct");
        mm_off  = c->api->btf_member_offset("task_struct", "mm");
        c->api->btf_member_info("task_struct", "pid", &pid_info);
    }

    struct kx_pgtable_info pg;
    c->api->pgtable_info(&pg);

    uint64_t sym = kx_lookup(c, "init_task");
    uint64_t pa  = sym ? c->api->virt_to_phys(sym) : 0ULL;

    kx_atomic_store_rel(&g_online_cpus, 0ULL);
    kx_on_each_cpu(on_each_cpu_cb, (void *)&g_online_cpus, 1);

    c->api->log(KX_LOG_INFO,
                "demo_probe: kver=0x%x btf=%d task_sz=%d mm_off=%d\n",
                (uint64_t)kver, (uint64_t)(int64_t)has_btf,
                (uint64_t)(int64_t)task_sz, (uint64_t)(int64_t)mm_off);
    c->api->log(KX_LOG_INFO,
                "demo_probe: page=%u va=%u levels=%u cpus=%llu\n",
                (uint64_t)pg.page_size, (uint64_t)pg.va_bits_user,
                (uint64_t)pg.levels_user, kx_atomic_load_acq(&g_online_cpus));
    c->api->log(KX_LOG_INFO, "demo_probe: init_task=0x%llx pa=0x%llx\n", sym, pa);
    return 0;
}

KX_INIT(probe_init);
