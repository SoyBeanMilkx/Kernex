#include "internal.h"

_Static_assert(sizeof(struct kx_hub_hdr) == 48, "kx_hub_hdr size mismatch");

struct kx_hub_state g_kx_hub;

static uint32_t kx_kernel_version_impl(void)
{
    return g_kx_hub.kernel_version;
}

static void populate_api_vtable(void)
{
    struct kx_api *a = &g_kx_hub.api;
    kx_memset(a, 0, sizeof(*a));

    a->magic         = KX_API_MAGIC;
    a->abi_major     = KX_ABI_MAJOR;
    a->abi_minor     = KX_ABI_MINOR;
    a->struct_size   = (uint32_t)sizeof(struct kx_api);
    a->session_token = g_kx_hub.session_token;
    a->hub_base      = g_kx_hub.alloc.base;
    a->hub_size      = g_kx_hub.alloc.total_size;

    a->client_attach = kx_client_attach_impl;
    a->client_detach = kx_client_detach_impl;
    a->query_status  = kx_query_status_impl;

    a->hook_add         = kx_hook_add_impl;
    a->hook_del         = kx_hook_del_impl;
    a->hook_del_by_addr = kx_hook_del_by_addr_impl;
    a->hook_add_ex      = kx_hook_add_ex_impl;
    a->hook_set_enabled = kx_hook_set_enabled_impl;
    a->hook_replace     = kx_hook_replace_impl;

    a->hwbp_caps      = kx_hwbp_caps_impl;
    a->hwbp_probe_cpu = kx_hwbp_probe_cpu_impl;
    a->brp_alloc      = kx_brp_alloc_impl;
    a->brp_free   = kx_brp_free_impl;
    a->wrp_alloc  = kx_wrp_alloc_impl;
    a->wrp_free   = kx_wrp_free_impl;
    a->ss_enable  = kx_ss_enable_impl;
    a->ss_disable = kx_ss_disable_impl;

    a->rpc_register   = kx_rpc_register_impl;
    a->rpc_unregister = kx_rpc_unregister_impl;
    a->auth_check     = kx_kutil_auth_check;

    a->lookup         = kx_kallsyms_lookup;
    a->kernel_version = kx_kernel_version_impl;
    a->current_uid    = kx_kutil_current_uid;
    a->current_tid    = kx_kutil_current_tid;
    a->current_tgid   = kx_kutil_current_tgid;
    a->time_ns        = kx_kutil_time_ns;

    a->btf_available     = kx_btf_available_impl;
    a->btf_struct_size   = kx_btf_struct_size_impl;
    a->btf_member_offset = kx_btf_member_offset_impl;
    a->btf_member_info   = kx_btf_member_info_impl;
    a->btf_func_info     = kx_btf_func_info_impl;
    a->btf_enum_value    = kx_btf_enum_value_impl;

    a->pgtable_info  = kx_pgtable_info_impl;
    a->pgtable_entry = kx_pgtable_entry_impl;
    a->pgtable_phys  = kx_pgtable_phys_impl;
    a->virt_to_phys  = kx_virt_to_phys_impl;
    a->phys_to_virt  = kx_phys_to_virt_impl;

    a->copy_from_user         = kx_kutil_copy_from_user;
    a->copy_to_user           = kx_kutil_copy_to_user;
    a->copy_from_user_nofault = kx_kutil_copy_from_user_nofault;
    a->alloc                  = kx_kutil_alloc;
    a->free                   = kx_kutil_free;
    a->spin_lock_irqsave      = kx_spin_lock_irqsave_impl;
    a->spin_unlock_irqrestore = kx_spin_unlock_irqrestore_impl;
    a->log                    = kx_kutil_log;
}

static void resolve_kernel_symbols(const struct kx_boot_blob *boot)
{
    struct kx_ksyms *k = &g_kx_hub.ksyms;

    k->kallsyms_lookup_name    = (kfn_kallsyms_lookup_t)(uintptr_t)boot->kallsyms_lookup_name;
    k->kallsyms_on_each_symbol = (kfn_kallsyms_on_each_t)(uintptr_t)boot->kallsyms_on_each_symbol;
    k->prctl_addr              = boot->prctl_addr;
    k->module_alloc            = (kfn_module_alloc_t)(uintptr_t)boot->module_alloc_addr;
    k->execmem_alloc           = (kfn_execmem_alloc_t)(uintptr_t)boot->execmem_alloc_addr;
    k->vfree                   = (kfn_vfree_t)(uintptr_t)boot->vfree_addr;
    k->execmem_free            = (kfn_execmem_free_t)(uintptr_t)boot->execmem_free_addr;
    k->set_memory_x            = (kfn_set_memory_t)(uintptr_t)boot->set_memory_x_addr;
    k->set_memory_ro           = (kfn_set_memory_t)(uintptr_t)boot->set_memory_ro_addr;
    k->set_memory_rw           = (kfn_set_memory_t)(uintptr_t)boot->set_memory_rw_addr;
    k->aarch64_insn_patch_text        = (kfn_aarch64_patch_text_t)(uintptr_t)boot->aarch64_insn_patch_text_addr;
    k->aarch64_insn_patch_text_nosync = (kfn_aarch64_patch_nosync_t)(uintptr_t)boot->aarch64_insn_patch_text_nosync_addr;
    k->synchronize_rcu                = (kfn_synchronize_rcu_t)(uintptr_t)boot->synchronize_rcu_addr;
    k->start_btf               = boot->start_btf_addr;
    k->stop_btf                = boot->stop_btf_addr;
    k->breakpoint_handler_addr = boot->breakpoint_handler_addr;
    k->watchpoint_handler_addr = boot->watchpoint_handler_addr;
    k->single_step_handler_addr= boot->single_step_handler_addr;
    k->hw_bp_switch_addr       = boot->hw_bp_switch_addr;
    k->schedule_tail_addr      = boot->schedule_tail_addr;

    if (k->kallsyms_lookup_name) {
        if (!k->prctl_addr) {
            k->prctl_addr = kx_kallsyms_lookup("__arm64_sys_prctl");
            if (!k->prctl_addr)
                k->prctl_addr = kx_kallsyms_lookup("sys_prctl");
        }
        if (!k->module_alloc)
            k->module_alloc = (kfn_module_alloc_t)(uintptr_t)kx_kallsyms_lookup("module_alloc");
        if (!k->execmem_alloc)
            k->execmem_alloc = (kfn_execmem_alloc_t)(uintptr_t)kx_kallsyms_lookup("execmem_alloc");
        if (!k->vfree)
            k->vfree = (kfn_vfree_t)(uintptr_t)kx_kallsyms_lookup("vfree");
        if (!k->execmem_free)
            k->execmem_free = (kfn_execmem_free_t)(uintptr_t)kx_kallsyms_lookup("execmem_free");
        if (!k->set_memory_x)
            k->set_memory_x = (kfn_set_memory_t)(uintptr_t)kx_kallsyms_lookup("set_memory_x");
        if (!k->set_memory_ro)
            k->set_memory_ro = (kfn_set_memory_t)(uintptr_t)kx_kallsyms_lookup("set_memory_ro");
        if (!k->set_memory_rw)
            k->set_memory_rw = (kfn_set_memory_t)(uintptr_t)kx_kallsyms_lookup("set_memory_rw");
        if (!k->aarch64_insn_patch_text)
            k->aarch64_insn_patch_text = (kfn_aarch64_patch_text_t)(uintptr_t)kx_kallsyms_lookup("aarch64_insn_patch_text");
        if (!k->aarch64_insn_patch_text_nosync)
            k->aarch64_insn_patch_text_nosync = (kfn_aarch64_patch_nosync_t)(uintptr_t)kx_kallsyms_lookup("aarch64_insn_patch_text_nosync");
        k->kallsyms_lookup_size_offset = (kfn_kallsyms_size_off_t)(uintptr_t)kx_kallsyms_lookup("kallsyms_lookup_size_offset");
        k->msleep = (kfn_msleep_t)(uintptr_t)kx_kallsyms_lookup("msleep");
        if (!k->synchronize_rcu)
            k->synchronize_rcu = (kfn_synchronize_rcu_t)(uintptr_t)kx_kallsyms_lookup("synchronize_rcu");

        if (!k->start_btf)
            k->start_btf = kx_kallsyms_lookup("__start_BTF");
        if (!k->stop_btf)
            k->stop_btf = kx_kallsyms_lookup("__stop_BTF");

        uint64_t km = kx_kallsyms_lookup("__kmalloc_noprof");
        if (!km)
            km = kx_kallsyms_lookup("__kmalloc");
        k->kmalloc = (kfn_kmalloc_t)(uintptr_t)km;
        k->kfree   = (kfn_kfree_t)(uintptr_t)kx_kallsyms_lookup("kfree");

        uint64_t vm = kx_kallsyms_lookup("vmalloc_noprof");
        if (!vm)
            vm = kx_kallsyms_lookup("vmalloc");
        k->vmalloc = (kfn_vmalloc_t)(uintptr_t)vm;

        k->raw_copy_from_user = (kfn_copy_from_user_t)(uintptr_t)kx_kallsyms_lookup("__arch_copy_from_user");
        k->raw_copy_to_user   = (kfn_copy_to_user_t)(uintptr_t)kx_kallsyms_lookup("__arch_copy_to_user");
        k->copy_from_user_nofault = (kfn_copy_from_user_nofault_t)(uintptr_t)kx_kallsyms_lookup("copy_from_user_nofault");
        if (!k->copy_from_user_nofault)
            k->copy_from_user_nofault = (kfn_copy_from_user_nofault_t)(uintptr_t)kx_kallsyms_lookup("probe_user_read");

        k->ktime_get_ns = (kfn_ktime_get_ns_t)(uintptr_t)kx_kallsyms_lookup("ktime_get_ns");

        uint64_t pk = kx_kallsyms_lookup("_printk");
        if (!pk)
            pk = kx_kallsyms_lookup("printk");
        k->printk = (kfn_printk_t)(uintptr_t)pk;

        k->memstart_addr_sym  = kx_kallsyms_lookup("memstart_addr");
        k->kimage_voffset_sym = kx_kallsyms_lookup("kimage_voffset");
    }
}

void kx_hub_teardown_all(void)
{
    kx_hwbp_subsystem_fini();
    kx_rpc_subsystem_fini();
    kx_hook_subsystem_fini();
    kx_btf_reset();
}

struct kx_api *kx_hub_bootstrap(const struct kx_boot_blob *boot,
                                const struct kx_hub_alloc_desc *alloc,
                                const char *first_client_name,
                                uint32_t *out_first_client_id,
                                int32_t *out_err)
{
    if (!boot || !alloc || !out_first_client_id) {
        if (out_err)
            *out_err = -KX_EINVAL;
        return NULL;
    }

    kx_memset(&g_kx_hub, 0, sizeof(g_kx_hub));
    g_kx_hub.alloc          = *alloc;
    g_kx_hub.kernel_version = boot->kernel_version;
    g_kx_hub.page_size      = boot->page_size ? boot->page_size : 4096U;
    g_kx_hub.session_token  = kx_generate_token(alloc->base ^ boot->kallsyms_lookup_name);

    resolve_kernel_symbols(boot);

    if (g_kx_hub.ksyms.start_btf && g_kx_hub.ksyms.stop_btf &&
        g_kx_hub.ksyms.stop_btf > g_kx_hub.ksyms.start_btf &&
        !(boot->flags & KX_BOOT_F_NO_BTF)) {
        kx_btf_init_buf((const void *)(uintptr_t)g_kx_hub.ksyms.start_btf,
                        g_kx_hub.ksyms.stop_btf - g_kx_hub.ksyms.start_btf);
    }

    kx_kutil_init_offsets();

    kx_pgtable_init();

    kx_client_subsystem_init();

    int32_t rc = kx_hook_subsystem_init();
    if (rc != KX_OK) {
        kx_btf_reset();
        if (out_err)
            *out_err = rc;
        return NULL;
    }

    rc = kx_hwbp_subsystem_init();
    if (rc != KX_OK) {
        kx_hook_subsystem_fini();
        kx_btf_reset();
        if (out_err)
            *out_err = rc;
        return NULL;
    }

    rc = kx_rpc_subsystem_init();
    if (rc != KX_OK) {
        kx_hwbp_subsystem_fini();
        kx_hook_subsystem_fini();
        kx_btf_reset();
        if (out_err)
            *out_err = rc;
        return NULL;
    }

    populate_api_vtable();

    rc = kx_client_attach_first(first_client_name, KX_ABI_MAJOR, KX_ABI_MINOR,
                                out_first_client_id);
    if (rc != KX_OK) {
        kx_hub_teardown_all();
        if (out_err)
            *out_err = rc;
        return NULL;
    }

    if (out_err)
        *out_err = KX_OK;
    return &g_kx_hub.api;
}
