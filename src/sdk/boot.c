#include "sdk.h"

struct kx_client g_self_client;

struct kx_boot_blob __kx_boot_blob KX_USED KX_SECTION(".kx_boot") = {
	.magic = KX_BOOT_MAGIC,
	.version = 1U,
	.flags = 0U,
};

KX_WEAK const kx_client_exit_fn_t __kx_mod_exit = NULL;

void kx_sdk_memset(void *dst, int c, size_t n) {
	uint8_t *d = (uint8_t *)dst;
	while (n--)
		*d++ = (uint8_t)c;
}

static void copy_bytes(void *dst, const void *src, size_t n) {
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
}

KX_WEAK void *memcpy(void *dst, const void *src, size_t n) {
	copy_bytes(dst, src, n);
	return dst;
}

KX_WEAK void *memset(void *dst, int c, size_t n) {
	kx_sdk_memset(dst, c, n);
	return dst;
}

KX_WEAK void *memmove(void *dst, const void *src, size_t n) {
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

KX_WEAK int memcmp(const void *a, const void *b, size_t n) {
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;
	for (size_t i = 0; i < n; i++) {
		if (pa[i] != pb[i])
			return (int)pa[i] - (int)pb[i];
	}
	return 0;
}

static void flush_icache(uint64_t start, uint64_t end) {
#if defined(__aarch64__)
	uint64_t ctr = 0;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
	uint64_t iline = 4ULL << (ctr & 0xf);

	uint64_t a = start & ~(dline - 1);
	for (; a < end; a += dline)
		__asm__ volatile("dc cvau, %0" ::"r"(a) : "memory");
	__asm__ volatile("dsb ish" ::: "memory");

	a = start & ~(iline - 1);
	for (; a < end; a += iline)
		__asm__ volatile("ic ivau, %0" ::"r"(a) : "memory");
	__asm__ volatile("dsb ish\nisb" ::: "memory");
#else
	(void)start;
	(void)end;
#endif
}

static int32_t try_attach_existing_hub(sdk_prctl_t prctl_fn, const char *client_name,
	const struct kx_api **out_api, uint32_t *out_cid) {
	if (!prctl_fn)
		return -KX_ENOENT;

	for (int attempt = 0; attempt < 16; attempt++) {
		struct kx_kern_attach_req req;
		kx_sdk_memset(&req, 0, sizeof(req));
		req.name = client_name;
		req.abi_major = KX_ABI_MAJOR;
		req.abi_minor = KX_ABI_MINOR;

		struct kx_pt_regs regs;
		kx_sdk_memset(&regs, 0, sizeof(regs));
		regs.regs[0] = (uint64_t)KX_PRCTL_ATTACH_KERN;
		regs.regs[1] = KX_PRCTL_COOKIE;
		regs.regs[2] = (uint64_t)(uintptr_t)&req;

		int64_t rc = prctl_fn(&regs);
		if (rc == KX_OK && req.out_api_addr != 0) {
			const struct kx_api *api =
				(const struct kx_api *)(uintptr_t)req.out_api_addr;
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

static void resolve_boot_mem_ops(const struct kx_boot_blob *boot, struct kx_boot_mem_ops *ops) {
	sdk_kallsyms_t klookup = (sdk_kallsyms_t)(uintptr_t)boot->kallsyms_lookup_name;
	ops->exec_alloc = (sdk_execmem_alloc_t)(uintptr_t)boot->execmem_alloc_addr;
	ops->mod_alloc = (sdk_module_alloc_t)(uintptr_t)boot->module_alloc_addr;
	ops->exec_free = (sdk_execmem_free_t)(uintptr_t)boot->execmem_free_addr;
	ops->vfree_fn = (sdk_vfree_t)(uintptr_t)boot->vfree_addr;
	ops->set_rw = (sdk_set_mem_t)(uintptr_t)boot->set_memory_rw_addr;
	ops->set_ro = (sdk_set_mem_t)(uintptr_t)boot->set_memory_ro_addr;
	ops->set_x = (sdk_set_mem_t)(uintptr_t)boot->set_memory_x_addr;

	if (!klookup)
		return;
	/* Linux 6.10+: execmem_alloc/free */
	if (!ops->exec_alloc)
		ops->exec_alloc = (sdk_execmem_alloc_t)(uintptr_t)klookup("execmem_alloc");
	if (!ops->exec_free)
		ops->exec_free = (sdk_execmem_free_t)(uintptr_t)klookup("execmem_free");
	/* Linux 5.10-6.9: module_alloc/vfree */
	if (!ops->mod_alloc)
		ops->mod_alloc = (sdk_module_alloc_t)(uintptr_t)klookup("module_alloc");
	if (!ops->vfree_fn)
		ops->vfree_fn = (sdk_vfree_t)(uintptr_t)klookup("vfree");
	if (!ops->set_rw)
		ops->set_rw = (sdk_set_mem_t)(uintptr_t)klookup("set_memory_rw");
	if (!ops->set_ro)
		ops->set_ro = (sdk_set_mem_t)(uintptr_t)klookup("set_memory_ro");
	if (!ops->set_x)
		ops->set_x = (sdk_set_mem_t)(uintptr_t)klookup("set_memory_x");
}

static void *boot_alloc_hub_mem(
	const struct kx_boot_mem_ops *ops, uint32_t size, struct kx_hub_alloc_desc *alloc) {
	/* Linux 6.10+ */
	if (ops->exec_alloc) {
		void *mem = ops->exec_alloc(0, size);
		if (mem) {
			alloc->alloc_kind = KX_HUB_ALLOC_EXECMEM;
			alloc->free_fn =
				(uint64_t)(uintptr_t)(ops->exec_free ? (void *)ops->exec_free
								     : (void *)ops->vfree_fn);
			return mem;
		}
	}
	/* Linux 5.10-6.9 */
	if (ops->mod_alloc) {
		void *mem = ops->mod_alloc(size);
		if (mem) {
			alloc->alloc_kind = KX_HUB_ALLOC_MODULE_ALLOC;
			alloc->free_fn = (uint64_t)(uintptr_t)ops->vfree_fn;
			return mem;
		}
	}
	return NULL;
}

static int32_t materialize_new_hub(const struct kx_boot_blob *boot, const char *client_name,
	const struct kx_api **out_api, uint32_t *out_cid) {
	size_t blob_len = (size_t)(__kx_hub_blob_end - __kx_hub_blob_start);
	if (blob_len < sizeof(struct kx_hub_hdr))
		return -KX_ENOEXEC;

	struct kx_hub_hdr hdr;
	copy_bytes(&hdr, __kx_hub_blob_start, sizeof(hdr));
	if (hdr.magic != KX_HUB_MAGIC || hdr.abi_major != KX_ABI_MAJOR || hdr.total_size == 0 ||
		(hdr.text_size % KX_HUB_PAGE_ALIGN) != 0 || hdr.entry_offset >= hdr.text_size)
		return -KX_ENOEXEC;

	struct kx_boot_mem_ops ops;
	resolve_boot_mem_ops(boot, &ops);

	struct kx_hub_alloc_desc alloc;
	kx_sdk_memset(&alloc, 0, sizeof(alloc));

	void *hub_mem = boot_alloc_hub_mem(&ops, hdr.total_size, &alloc);
	if (!hub_mem)
		return -KX_ENOMEM;

	alloc.base = (uint64_t)(uintptr_t)hub_mem;
	alloc.text_size = hdr.text_size;
	alloc.total_size = hdr.total_size;
	alloc.set_rw_fn = (uint64_t)(uintptr_t)ops.set_rw;

	uint32_t pg = boot->page_size ? boot->page_size : 4096U;
	int text_pages = (int)(hdr.text_size / pg);
	int total_pages = (int)(hdr.total_size / pg);

	if (ops.set_rw)
		ops.set_rw(alloc.base, total_pages);

	kx_sdk_memset(hub_mem, 0, hdr.total_size);
	size_t copy_len = (blob_len <= hdr.total_size) ? blob_len : hdr.total_size;
	copy_bytes(hub_mem, __kx_hub_blob_start, copy_len);

	if (ops.set_ro)
		ops.set_ro(alloc.base, text_pages);
	if (ops.set_x)
		ops.set_x(alloc.base, text_pages);
	flush_icache(alloc.base, alloc.base + hdr.text_size);

	kx_hub_bootstrap_fn_t entry =
		(kx_hub_bootstrap_fn_t)(uintptr_t)(alloc.base + hdr.entry_offset);
	int32_t boot_err = 0;
	uint32_t first_cid = 0;
	struct kx_api *api = entry(boot, &alloc, client_name, &first_cid, &boot_err);
	if (!api || boot_err != KX_OK) {
		if (ops.set_rw)
			ops.set_rw(alloc.base, text_pages);
		if (alloc.alloc_kind == KX_HUB_ALLOC_EXECMEM && ops.exec_free)
			ops.exec_free(hub_mem);
		else if (ops.vfree_fn)
			ops.vfree_fn(hub_mem);
		return (boot_err != 0) ? boot_err : -KX_EIO;
	}

	*out_api = api;
	*out_cid = first_cid;
	return KX_OK;
}

static void free_hub_from_host(const struct kx_hub_teardown_info *td) {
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

static void probe_hwbp_on_cpu(void *udata) {
	const struct kx_api *api = (const struct kx_api *)udata;
	if (api && api->hwbp_probe_cpu)
		api->hwbp_probe_cpu();
}

static int module_init_impl(const char *mod_name, kx_client_init_fn_t init_fn) {
	if (!mod_name || !mod_name[0])
		return -KX_EINVAL;

	if (__kx_boot_blob.magic != KX_BOOT_MAGIC)
		return -KX_EINVAL;

	sdk_kallsyms_t klookup = (sdk_kallsyms_t)(uintptr_t)__kx_boot_blob.kallsyms_lookup_name;
	sdk_prctl_t prctl_fn = (sdk_prctl_t)(uintptr_t)__kx_boot_blob.prctl_addr;
	/* Linux 4.17+ arm64 syscall wrapper; fallback to legacy sys_prctl */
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

	g_self_client.api = api;
	g_self_client.client_id = cid;
	g_self_client.flags = 0U;
	g_self_client.name = mod_name;
	kx_cfi_bridge_reset();

	if (bootstrapped_new)
		kx_on_each_cpu(probe_hwbp_on_cpu, (void *)api, 1);

	if (init_fn) {
		int u_rc = init_fn(&g_self_client);
		if (u_rc != 0) {
			kx_cfi_bridge_drain_all();
			struct kx_hub_teardown_info td;
			kx_sdk_memset(&td, 0, sizeof(td));
			api->client_detach(cid, &td);
			g_self_client.api = NULL;
			g_self_client.client_id = 0;
			free_hub_from_host(&td);
			return u_rc;
		}
	}

	return 0;
}

static void module_exit_impl(kx_client_exit_fn_t exit_fn) {
	if (!g_self_client.api)
		return;

	if (exit_fn)
		exit_fn(&g_self_client);

	kx_cfi_bridge_drain_all();

	const struct kx_api *api = g_self_client.api;
	uint32_t cid = g_self_client.client_id;

	struct kx_hub_teardown_info td;
	kx_sdk_memset(&td, 0, sizeof(td));
	api->client_detach(cid, &td);

	g_self_client.api = NULL;
	g_self_client.client_id = 0;

	free_hub_from_host(&td);
}

int kx_sdk_init_entry(void) {
	return module_init_impl(__kx_mod_name, __kx_mod_init);
}

void kx_sdk_exit_entry(void) {
	module_exit_impl(__kx_mod_exit);
}
