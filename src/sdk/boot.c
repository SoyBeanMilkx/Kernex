#include "internal.h"

typedef uint64_t (*sdk_kallsyms_t)(const char *name);
typedef int64_t  (*sdk_prctl_t)(const struct kx_pt_regs *regs);
typedef void    *(*sdk_module_alloc_t)(uint64_t size);
typedef void    *(*sdk_execmem_alloc_t)(uint32_t type, uint64_t size);
typedef void     (*sdk_vfree_t)(const void *addr);
typedef void     (*sdk_execmem_free_t)(void *addr);
typedef int      (*sdk_set_mem_t)(uint64_t addr, int numpages);
typedef void     (*sdk_sync_rcu_t)(void);
typedef int      (*sdk_on_each_cpu_t)(void (*fn)(void *), void *info, int wait);
typedef void     (*sdk_on_each_cpu_cond_t)(void *cond, void (*fn)(void *), void *info, int wait, const void *mask);
typedef void     (*sdk_smp_call_fn_t)(void (*fn)(void *), void *info, int wait);
typedef int      (*sdk_task_work_add_t)(void *task, struct callback_head *work, int notify);
typedef int      (*sdk_uprobe_reg_t)(void *inode, int64_t offset, void *uc);
typedef void     (*sdk_uprobe_unreg_t)(void *inode, int64_t offset, void *uc);

static struct kx_client g_self_client;

struct kx_boot_blob __kx_boot_blob KX_USED KX_SECTION(".kx_boot") = {
    .magic   = KX_BOOT_MAGIC,
    .version = 1U,
    .flags   = 0U,
};

KX_WEAK const kx_client_exit_fn_t __kx_mod_exit = NULL;

static void sdk_memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--)
        *d++ = (uint8_t)c;
}

static void sdk_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--)
        *d++ = *s++;
}

KX_WEAK void *memcpy(void *dst, const void *src, size_t n)
{
    sdk_memcpy(dst, src, n);
    return dst;
}

KX_WEAK void *memset(void *dst, int c, size_t n)
{
    sdk_memset(dst, c, n);
    return dst;
}

KX_WEAK void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        while (n--)
            *d++ = *s++;
    } else if (d > s) {
        d += n;
        s += n;
        while (n--)
            *--d = *--s;
    }
    return dst;
}

KX_WEAK int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i])
            return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static void sdk_flush_icache(uint64_t start, uint64_t end)
{
#if defined(__aarch64__)
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
    uint64_t iline = 4ULL << (ctr & 0xf);

    uint64_t a = start & ~(dline - 1);
    for (; a < end; a += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");

    a = start & ~(iline - 1);
    for (; a < end; a += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
#else
    (void)start;
    (void)end;
#endif
}

#define KX_MAX_HOST_UPROBES  32U
#define KX_MAX_HOST_TW       64U

struct kx_smp_ctx {
    kx_smp_call_fn_t fn;
    void            *udata;
};

struct kx_tw_node {
    struct callback_head head;
    volatile uint32_t    in_use;
    kx_task_work_fn_t    fn;
    void                *udata;
};

struct kx_uprobe_handle {
    int  (*handler)(struct uprobe_consumer *, struct pt_regs *);
    int  (*ret_handler)(struct uprobe_consumer *, unsigned long, struct pt_regs *);
    void  *filter;
    void  *next;
    uint8_t kernel_pad[96];

    uint32_t           in_use;
    void              *inode;
    uint64_t           offset;
    kx_uprobe_fn_t     user_handler;
    kx_uprobe_ret_fn_t user_ret_handler;
    void              *udata;
};

static volatile uint32_t       g_cfi_inflight = 0;
static volatile uint32_t       g_cfi_draining = 0;
static kx_spinlock_t           g_cfi_lock     = KX_SPINLOCK_INIT;
static struct kx_tw_node       g_tw_pool[KX_MAX_HOST_TW];
static struct kx_uprobe_handle g_uprobe_pool[KX_MAX_HOST_UPROBES];

void kx_cfi_smp_dispatch(void *info)
{
    struct kx_smp_ctx *ctx = (struct kx_smp_ctx *)info;
    kx_atomic_add_fetch(&g_cfi_inflight, 1U);
    if (!kx_atomic_load_acq(&g_cfi_draining) && ctx && ctx->fn)
        ctx->fn(ctx->udata);
    kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
}

void kx_cfi_task_work_dispatch(struct callback_head *head)
{
    struct kx_tw_node *node = (struct kx_tw_node *)head;
    kx_atomic_add_fetch(&g_cfi_inflight, 1U);
    if (node) {
        kx_task_work_fn_t fn = node->fn;
        void *udata = node->udata;
        kx_atomic_store_rel(&node->in_use, 0U);
        if (!kx_atomic_load_acq(&g_cfi_draining) && fn)
            fn(udata);
    }
    kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
}

int kx_cfi_uprobe_dispatch(struct uprobe_consumer *self, struct pt_regs *regs)
{
    struct kx_uprobe_handle *h = (struct kx_uprobe_handle *)self;
    int ret = 0;
    kx_atomic_add_fetch(&g_cfi_inflight, 1U);
    if (!kx_atomic_load_acq(&g_cfi_draining) && h && h->user_handler)
        ret = h->user_handler((struct kx_pt_regs *)(void *)regs, h->udata);
    kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
    return ret;
}

int kx_cfi_uprobe_ret_dispatch(struct uprobe_consumer *self,
                               unsigned long func, struct pt_regs *regs)
{
    struct kx_uprobe_handle *h = (struct kx_uprobe_handle *)self;
    int ret = 0;
    kx_atomic_add_fetch(&g_cfi_inflight, 1U);
    if (!kx_atomic_load_acq(&g_cfi_draining) && h && h->user_ret_handler)
        ret = h->user_ret_handler((uint64_t)func, (struct kx_pt_regs *)(void *)regs, h->udata);
    kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
    return ret;
}

int32_t kx_on_each_cpu(kx_smp_call_fn_t fn, void *udata, int wait)
{
    if (!fn || !g_self_client.api)
        return -KX_EINVAL;

    struct kx_smp_ctx ctx = { .fn = fn, .udata = udata };

    sdk_on_each_cpu_t kfn = (sdk_on_each_cpu_t)(uintptr_t)g_self_client.api->lookup("on_each_cpu");
    if (kfn)
        return (int32_t)kfn(kx_cfi_smp_tramp, &ctx, wait ? 1 : 0);

    sdk_on_each_cpu_cond_t cfn = (sdk_on_each_cpu_cond_t)(uintptr_t)g_self_client.api->lookup("on_each_cpu_cond_mask");
    uint64_t online_mask = g_self_client.api->lookup("__cpu_online_mask");
    if (cfn && online_mask) {
        cfn(NULL, kx_cfi_smp_tramp, &ctx, wait ? 1 : 0, (const void *)(uintptr_t)online_mask);
        return KX_OK;
    }

    sdk_smp_call_fn_t sfn = (sdk_smp_call_fn_t)(uintptr_t)g_self_client.api->lookup("smp_call_function");
    if (sfn) {
        sfn(kx_cfi_smp_tramp, &ctx, wait ? 1 : 0);
        kx_cfi_smp_dispatch(&ctx);
        return KX_OK;
    }

    return -KX_ENOSYS;
}

int32_t kx_task_work_add(void *task_struct_ptr, kx_task_work_fn_t fn,
                         void *udata, int notify_mode)
{
    if (!task_struct_ptr || !fn || !g_self_client.api)
        return -KX_EINVAL;

    sdk_task_work_add_t kfn = (sdk_task_work_add_t)(uintptr_t)g_self_client.api->lookup("task_work_add");
    if (!kfn)
        return -KX_ENOSYS;

    struct kx_tw_node *node = NULL;
    kx_raw_spin_lock(&g_cfi_lock);
    for (uint32_t i = 0; i < KX_MAX_HOST_TW; i++) {
        if (!kx_atomic_load_rlx(&g_tw_pool[i].in_use)) {
            kx_atomic_store_rel(&g_tw_pool[i].in_use, 1U);
            node = &g_tw_pool[i];
            break;
        }
    }
    kx_raw_spin_unlock(&g_cfi_lock);

    if (!node)
        return -KX_ENOSPC;

    node->head.next = NULL;
    node->head.func = kx_cfi_task_work_tramp;
    node->fn        = fn;
    node->udata     = udata;

    int rc = kfn(task_struct_ptr, &node->head, notify_mode);
    if (rc != 0)
        kx_atomic_store_rel(&node->in_use, 0U);
    return (int32_t)rc;
}

int32_t kx_uprobe_register(void *inode_ptr, uint64_t offset,
                           kx_uprobe_fn_t handler,
                           kx_uprobe_ret_fn_t ret_handler,
                           void *udata,
                           struct kx_uprobe_handle **out_handle)
{
    if (!inode_ptr || (!handler && !ret_handler) || !g_self_client.api)
        return -KX_EINVAL;

    sdk_uprobe_reg_t kfn = (sdk_uprobe_reg_t)(uintptr_t)g_self_client.api->lookup("uprobe_register");
    if (!kfn)
        return -KX_ENOSYS;

    struct kx_uprobe_handle *h = NULL;
    kx_raw_spin_lock(&g_cfi_lock);
    for (uint32_t i = 0; i < KX_MAX_HOST_UPROBES; i++) {
        if (!g_uprobe_pool[i].in_use) {
            sdk_memset(&g_uprobe_pool[i], 0, sizeof(g_uprobe_pool[i]));
            g_uprobe_pool[i].in_use = 1U;
            h = &g_uprobe_pool[i];
            break;
        }
    }
    kx_raw_spin_unlock(&g_cfi_lock);

    if (!h)
        return -KX_ENOSPC;

    h->handler          = handler ? kx_cfi_uprobe_handler_tramp : NULL;
    h->ret_handler      = ret_handler ? kx_cfi_uprobe_ret_tramp : NULL;
    h->inode            = inode_ptr;
    h->offset           = offset;
    h->user_handler     = handler;
    h->user_ret_handler = ret_handler;
    h->udata            = udata;

    int rc = kfn(inode_ptr, (int64_t)offset, (void *)h);
    if (rc != 0) {
        h->in_use = 0U;
        return (int32_t)rc;
    }

    if (out_handle)
        *out_handle = h;
    return KX_OK;
}

void kx_uprobe_unregister(struct kx_uprobe_handle *handle)
{
    if (!handle || !handle->in_use || !g_self_client.api)
        return;

    sdk_uprobe_unreg_t kfn = (sdk_uprobe_unreg_t)(uintptr_t)g_self_client.api->lookup("uprobe_unregister");
    if (kfn)
        kfn(handle->inode, (int64_t)handle->offset, (void *)handle);

    handle->in_use = 0U;
}

static void kx_cfi_bridge_drain_all(void)
{
    kx_atomic_store_rel(&g_cfi_draining, 1U);

    for (uint32_t i = 0; i < KX_MAX_HOST_UPROBES; i++) {
        if (g_uprobe_pool[i].in_use)
            kx_uprobe_unregister(&g_uprobe_pool[i]);
    }

    if (g_self_client.api) {
        sdk_sync_rcu_t sync = (sdk_sync_rcu_t)(uintptr_t)g_self_client.api->lookup("synchronize_rcu");
        if (sync)
            sync();
    }

    for (uint32_t spins = 0; spins < 10000000U; spins++) {
        if (kx_atomic_load_acq(&g_cfi_inflight) == 0U)
            break;
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
    }
}

static int32_t try_attach_existing_hub(sdk_prctl_t prctl_fn,
                                       const char *client_name,
                                       const struct kx_api **out_api,
                                       uint32_t *out_cid)
{
    if (!prctl_fn)
        return -KX_ENOENT;

    for (int attempt = 0; attempt < 16; attempt++) {
        struct kx_kern_attach_req req;
        sdk_memset(&req, 0, sizeof(req));
        req.name      = client_name;
        req.abi_major = KX_ABI_MAJOR;
        req.abi_minor = KX_ABI_MINOR;

        struct kx_pt_regs regs;
        sdk_memset(&regs, 0, sizeof(regs));
        regs.regs[0] = (uint64_t)KX_PRCTL_ATTACH_KERN;
        regs.regs[1] = KX_PRCTL_COOKIE;
        regs.regs[2] = (uint64_t)(uintptr_t)&req;

        int64_t rc = prctl_fn(&regs);
        if (rc == KX_OK && req.out_api_addr != 0) {
            const struct kx_api *api = (const struct kx_api *)(uintptr_t)req.out_api_addr;
            if (api->magic != KX_API_MAGIC || api->abi_major != KX_ABI_MAJOR)
                return -KX_EPROTO;
            *out_api = api;
            *out_cid = req.out_client_id;
            return KX_OK;
        }
        if (rc == -KX_EPROTO || rc == -KX_ENOSPC)
            return (int32_t)rc;
        if (rc == -KX_EAGAIN) {
            for (volatile int s = 0; s < 50000; s++) {
#if defined(__aarch64__)
                __asm__ volatile("yield" ::: "memory");
#endif
            }
            continue;
        }
        return -KX_ENOENT;
    }

    return -KX_ENOENT;
}

static int32_t materialize_new_hub(const struct kx_boot_blob *boot,
                                   const char *client_name,
                                   const struct kx_api **out_api,
                                   uint32_t *out_cid)
{
    size_t blob_len = (size_t)(__kx_hub_blob_end - __kx_hub_blob_start);
    if (blob_len < sizeof(struct kx_hub_hdr))
        return -KX_ENOEXEC;

    struct kx_hub_hdr hdr;
    sdk_memcpy(&hdr, __kx_hub_blob_start, sizeof(hdr));
    if (hdr.magic != KX_HUB_MAGIC || hdr.abi_major != KX_ABI_MAJOR ||
        hdr.total_size == 0 || (hdr.text_size % KX_HUB_PAGE_ALIGN) != 0 ||
        hdr.entry_offset >= hdr.text_size)
        return -KX_ENOEXEC;

    sdk_kallsyms_t klookup = (sdk_kallsyms_t)(uintptr_t)boot->kallsyms_lookup_name;
    sdk_execmem_alloc_t exec_alloc = (sdk_execmem_alloc_t)(uintptr_t)boot->execmem_alloc_addr;
    sdk_module_alloc_t  mod_alloc  = (sdk_module_alloc_t)(uintptr_t)boot->module_alloc_addr;
    sdk_execmem_free_t  exec_free  = (sdk_execmem_free_t)(uintptr_t)boot->execmem_free_addr;
    sdk_vfree_t         vfree_fn   = (sdk_vfree_t)(uintptr_t)boot->vfree_addr;
    sdk_set_mem_t       set_rw     = (sdk_set_mem_t)(uintptr_t)boot->set_memory_rw_addr;
    sdk_set_mem_t       set_ro     = (sdk_set_mem_t)(uintptr_t)boot->set_memory_ro_addr;
    sdk_set_mem_t       set_x      = (sdk_set_mem_t)(uintptr_t)boot->set_memory_x_addr;

    if (klookup) {
        if (!exec_alloc) exec_alloc = (sdk_execmem_alloc_t)(uintptr_t)klookup("execmem_alloc");
        if (!mod_alloc)  mod_alloc  = (sdk_module_alloc_t)(uintptr_t)klookup("module_alloc");
        if (!exec_free)  exec_free  = (sdk_execmem_free_t)(uintptr_t)klookup("execmem_free");
        if (!vfree_fn)   vfree_fn   = (sdk_vfree_t)(uintptr_t)klookup("vfree");
        if (!set_rw)     set_rw     = (sdk_set_mem_t)(uintptr_t)klookup("set_memory_rw");
        if (!set_ro)     set_ro     = (sdk_set_mem_t)(uintptr_t)klookup("set_memory_ro");
        if (!set_x)      set_x      = (sdk_set_mem_t)(uintptr_t)klookup("set_memory_x");
    }

    struct kx_hub_alloc_desc alloc;
    sdk_memset(&alloc, 0, sizeof(alloc));

    void *hub_mem = NULL;
    if (exec_alloc) {
        hub_mem = exec_alloc(0, hdr.total_size);
        if (hub_mem) {
            alloc.alloc_kind = KX_HUB_ALLOC_EXECMEM;
            alloc.free_fn    = (uint64_t)(uintptr_t)(exec_free ? (void *)exec_free : (void *)vfree_fn);
        }
    }
    if (!hub_mem && mod_alloc) {
        hub_mem = mod_alloc(hdr.total_size);
        if (hub_mem) {
            alloc.alloc_kind = KX_HUB_ALLOC_MODULE_ALLOC;
            alloc.free_fn    = (uint64_t)(uintptr_t)vfree_fn;
        }
    }
    if (!hub_mem)
        return -KX_ENOMEM;

    alloc.base       = (uint64_t)(uintptr_t)hub_mem;
    alloc.text_size  = hdr.text_size;
    alloc.total_size = hdr.total_size;
    alloc.set_rw_fn  = (uint64_t)(uintptr_t)set_rw;

    uint32_t pg = boot->page_size ? boot->page_size : 4096U;
    int text_pages = (int)(hdr.text_size / pg);
    int total_pages = (int)(hdr.total_size / pg);

    if (set_rw)
        set_rw(alloc.base, total_pages);

    sdk_memset(hub_mem, 0, hdr.total_size);
    size_t copy_len = (blob_len <= hdr.total_size) ? blob_len : hdr.total_size;
    sdk_memcpy(hub_mem, __kx_hub_blob_start, copy_len);

    if (set_ro)
        set_ro(alloc.base, text_pages);
    if (set_x)
        set_x(alloc.base, text_pages);
    sdk_flush_icache(alloc.base, alloc.base + hdr.text_size);

    kx_hub_bootstrap_fn_t entry = (kx_hub_bootstrap_fn_t)(uintptr_t)(alloc.base + hdr.entry_offset);
    int32_t boot_err = 0;
    uint32_t first_cid = 0;
    struct kx_api *api = entry(boot, &alloc, client_name, &first_cid, &boot_err);
    if (!api || boot_err != KX_OK) {
        if (set_rw)
            set_rw(alloc.base, text_pages);
        if (alloc.alloc_kind == KX_HUB_ALLOC_EXECMEM && exec_free)
            exec_free(hub_mem);
        else if (vfree_fn)
            vfree_fn(hub_mem);
        return (boot_err != 0) ? boot_err : -KX_EIO;
    }

    *out_api = api;
    *out_cid = first_cid;
    return KX_OK;
}

static void free_hub_from_host(const struct kx_hub_teardown_info *td)
{
    if (!td || !td->should_free_hub || !td->alloc.base || !td->alloc.free_fn)
        return;

    uint32_t pg = __kx_boot_blob.page_size ? __kx_boot_blob.page_size : 4096U;
    if (td->alloc.set_rw_fn) {
        sdk_set_mem_t set_rw = (sdk_set_mem_t)(uintptr_t)td->alloc.set_rw_fn;
        set_rw(td->alloc.base, (int)(td->alloc.text_size / pg));
    }

    if (td->alloc.alloc_kind == KX_HUB_ALLOC_EXECMEM) {
        sdk_execmem_free_t fn = (sdk_execmem_free_t)(uintptr_t)td->alloc.free_fn;
        fn((void *)(uintptr_t)td->alloc.base);
    } else {
        sdk_vfree_t fn = (sdk_vfree_t)(uintptr_t)td->alloc.free_fn;
        fn((const void *)(uintptr_t)td->alloc.base);
    }
}

static void sdk_probe_hwbp_on_cpu(void *udata)
{
    const struct kx_api *api = (const struct kx_api *)udata;
    if (api && api->hwbp_probe_cpu)
        api->hwbp_probe_cpu();
}

static int kx_sdk_module_init_impl(const char *mod_name,
                                   kx_client_init_fn_t init_fn)
{
    if (!mod_name || !mod_name[0])
        return -KX_EINVAL;

    if (__kx_boot_blob.magic != KX_BOOT_MAGIC)
        return -KX_EINVAL;

    sdk_kallsyms_t klookup = (sdk_kallsyms_t)(uintptr_t)__kx_boot_blob.kallsyms_lookup_name;
    sdk_prctl_t prctl_fn = (sdk_prctl_t)(uintptr_t)__kx_boot_blob.prctl_addr;
    if (!prctl_fn && klookup) {
        uint64_t p = klookup("__arm64_sys_prctl");
        if (!p)
            p = klookup("sys_prctl");
        prctl_fn = (sdk_prctl_t)(uintptr_t)p;
    }

    const struct kx_api *api = NULL;
    uint32_t cid = 0;
    int bootstrapped_new = 0;

    int32_t rc = try_attach_existing_hub(prctl_fn, mod_name, &api, &cid);
    if (rc == -KX_EPROTO || rc == -KX_ENOSPC)
        return (int)rc;

    if (rc != KX_OK) {
        rc = materialize_new_hub(&__kx_boot_blob, mod_name, &api, &cid);
        if (rc != KX_OK)
            return (int)rc;
        bootstrapped_new = 1;
    }

    g_self_client.api       = api;
    g_self_client.client_id = cid;
    g_self_client.flags     = 0U;
    g_self_client.name      = mod_name;
    kx_atomic_store_rel(&g_cfi_draining, 0U);

    if (bootstrapped_new)
        kx_on_each_cpu(sdk_probe_hwbp_on_cpu, (void *)api, 1);

    if (init_fn) {
        int u_rc = init_fn(&g_self_client);
        if (u_rc != 0) {
            kx_cfi_bridge_drain_all();
            struct kx_hub_teardown_info td;
            sdk_memset(&td, 0, sizeof(td));
            api->client_detach(cid, &td);
            g_self_client.api = NULL;
            g_self_client.client_id = 0;
            free_hub_from_host(&td);
            return u_rc;
        }
    }

    return 0;
}

static void kx_sdk_module_exit_impl(kx_client_exit_fn_t exit_fn)
{
    if (!g_self_client.api)
        return;

    if (exit_fn)
        exit_fn(&g_self_client);

    kx_cfi_bridge_drain_all();

    const struct kx_api *api = g_self_client.api;
    uint32_t cid = g_self_client.client_id;

    struct kx_hub_teardown_info td;
    sdk_memset(&td, 0, sizeof(td));
    api->client_detach(cid, &td);

    g_self_client.api = NULL;
    g_self_client.client_id = 0;

    free_hub_from_host(&td);
}

int kx_sdk_init_entry(void)
{
    return kx_sdk_module_init_impl(__kx_mod_name, __kx_mod_init);
}

void kx_sdk_exit_entry(void)
{
    kx_sdk_module_exit_impl(__kx_mod_exit);
}
