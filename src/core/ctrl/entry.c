#include "ctrl.h"

_Static_assert(sizeof(struct kx_hub_hdr) == KX_HUB_HDR_SIZE, "kx_hub_hdr size mismatch");

struct kx_hub_state g_kx_hub;

static uint32_t kx_kernel_version_impl(void) {
	return g_kx_hub.kernel_version;
}

static void populate_api_vtable(void) {
	struct kx_api *a = &g_kx_hub.api;
	kx_memset(a, 0, sizeof(*a));

	a->magic = KX_API_MAGIC;
	a->abi_major = KX_ABI_MAJOR;
	a->abi_minor = KX_ABI_MINOR;
	a->struct_size = (uint32_t)sizeof(struct kx_api);
	a->session_token = g_kx_hub.session_token;
	a->hub_base = g_kx_hub.alloc.base;
	a->hub_size = g_kx_hub.alloc.total_size;

	a->client_attach = kx_client_attach_impl;
	a->client_detach = kx_client_detach_impl;
	a->query_status = kx_query_status_impl;

	a->hook_add = kx_hook_add_impl;
	a->hook_del = kx_hook_del_impl;
	a->hook_del_by_addr = kx_hook_del_by_addr_impl;
	a->hook_add_ex = kx_hook_add_ex_impl;
	a->hook_set_enabled = kx_hook_set_enabled_impl;
	a->hook_replace = kx_hook_replace_impl;

	a->rpc_register = kx_rpc_register_impl;
	a->rpc_unregister = kx_rpc_unregister_impl;
	a->auth_check = kx_kutil_auth_check;

	a->lookup = kx_kallsyms_lookup;
	a->kernel_version = kx_kernel_version_impl;
	a->current_uid = kx_kutil_current_uid;
	a->current_tid = kx_kutil_current_tid;
	a->current_tgid = kx_kutil_current_tgid;
	a->time_ns = kx_kutil_time_ns;

	a->btf_available = kx_btf_available_impl;
	a->btf_struct_size = kx_btf_struct_size_impl;
	a->btf_member_offset = kx_btf_member_offset_impl;
	a->btf_member_info = kx_btf_member_info_impl;
	a->btf_func_info = kx_btf_func_info_impl;
	a->btf_enum_value = kx_btf_enum_value_impl;

	a->copy_from_user = kx_kutil_copy_from_user;
	a->copy_to_user = kx_kutil_copy_to_user;
	a->copy_from_user_nofault = kx_kutil_copy_from_user_nofault;
	a->alloc = kx_kutil_alloc;
	a->free = kx_kutil_free;
	a->spin_lock_irqsave = kx_spin_lock_irqsave_impl;
	a->spin_unlock_irqrestore = kx_spin_unlock_irqrestore_impl;
	a->log_raw = kx_kutil_log_raw;
}

void kx_hub_teardown_all(void) {
	kx_rpc_subsystem_fini();
	kx_hook_subsystem_fini();
	kx_btf_reset();
}

struct kx_api *kx_hub_bootstrap(const struct kx_boot_blob *boot,
	const struct kx_hub_alloc_desc *alloc, const char *first_client_name,
	uint32_t *out_first_client_id, int32_t *out_err) {
	if (!boot || !alloc || !out_first_client_id) {
		if (out_err)
			*out_err = -KX_EINVAL;
		return NULL;
	}

	kx_memset(&g_kx_hub, 0, sizeof(g_kx_hub));
	g_kx_hub.alloc = *alloc;
	g_kx_hub.kernel_version = boot->kernel_version;
	g_kx_hub.page_size = boot->page_size ? boot->page_size : 4096U;
	g_kx_hub.session_token = kx_generate_token(alloc->base ^ boot->kallsyms_lookup_name);

	kx_kabi_resolve_syms(boot);

	if (g_kx_hub.ksyms.start_btf && g_kx_hub.ksyms.stop_btf &&
		g_kx_hub.ksyms.stop_btf > g_kx_hub.ksyms.start_btf &&
		!(boot->flags & KX_BOOT_F_NO_BTF)) {
		kx_btf_init_buf((const void *)(uintptr_t)g_kx_hub.ksyms.start_btf,
			g_kx_hub.ksyms.stop_btf - g_kx_hub.ksyms.start_btf);
	}

	kx_kabi_init_offsets();
	kx_client_subsystem_init();

	int32_t rc = kx_hook_subsystem_init();
	if (rc != KX_OK) {
		kx_btf_reset();
		if (out_err)
			*out_err = rc;
		return NULL;
	}

	rc = kx_rpc_subsystem_init();
	if (rc != KX_OK) {
		kx_hook_subsystem_fini();
		kx_btf_reset();
		if (out_err)
			*out_err = rc;
		return NULL;
	}

	populate_api_vtable();

	rc = kx_client_attach_first(
		first_client_name, KX_ABI_MAJOR, KX_ABI_MINOR, out_first_client_id);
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
