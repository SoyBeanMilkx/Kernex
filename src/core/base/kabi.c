#include "base.h"

static uint64_t lookup_pair(const char *primary, const char *fallback) {
	uint64_t addr = kx_kallsyms_lookup(primary);
	return addr ? addr : kx_kallsyms_lookup(fallback);
}

static void seed_syms_from_boot(struct kx_ksyms *k, const struct kx_boot_blob *boot) {
	k->kallsyms_lookup_name = (kfn_kallsyms_lookup_t)(uintptr_t)boot->kallsyms_lookup_name;
	k->kallsyms_on_each_symbol =
		(kfn_kallsyms_on_each_t)(uintptr_t)boot->kallsyms_on_each_symbol;
	k->prctl_addr = boot->prctl_addr;
	k->module_alloc = (kfn_module_alloc_t)(uintptr_t)boot->module_alloc_addr;
	k->execmem_alloc = (kfn_execmem_alloc_t)(uintptr_t)boot->execmem_alloc_addr;
	k->vfree = (kfn_vfree_t)(uintptr_t)boot->vfree_addr;
	k->execmem_free = (kfn_execmem_free_t)(uintptr_t)boot->execmem_free_addr;
	k->set_memory_x = (kfn_set_memory_t)(uintptr_t)boot->set_memory_x_addr;
	k->set_memory_ro = (kfn_set_memory_t)(uintptr_t)boot->set_memory_ro_addr;
	k->set_memory_rw = (kfn_set_memory_t)(uintptr_t)boot->set_memory_rw_addr;
	k->aarch64_insn_patch_text =
		(kfn_aarch64_patch_text_t)(uintptr_t)boot->aarch64_insn_patch_text_addr;
	k->aarch64_insn_patch_text_nosync =
		(kfn_aarch64_patch_nosync_t)(uintptr_t)boot->aarch64_insn_patch_text_nosync_addr;
	k->synchronize_rcu = (kfn_synchronize_rcu_t)(uintptr_t)boot->synchronize_rcu_addr;
	k->start_btf = boot->start_btf_addr;
	k->stop_btf = boot->stop_btf_addr;
}

static void resolve_common_syms(struct kx_ksyms *k) {
	if (!k->vfree)
		k->vfree = (kfn_vfree_t)(uintptr_t)kx_kallsyms_lookup("vfree");
	if (!k->set_memory_x)
		k->set_memory_x = (kfn_set_memory_t)(uintptr_t)kx_kallsyms_lookup("set_memory_x");
	if (!k->set_memory_ro)
		k->set_memory_ro = (kfn_set_memory_t)(uintptr_t)kx_kallsyms_lookup("set_memory_ro");
	if (!k->set_memory_rw)
		k->set_memory_rw = (kfn_set_memory_t)(uintptr_t)kx_kallsyms_lookup("set_memory_rw");
	if (!k->aarch64_insn_patch_text)
		k->aarch64_insn_patch_text =
			(kfn_aarch64_patch_text_t)(uintptr_t)kx_kallsyms_lookup(
				"aarch64_insn_patch_text");
	if (!k->aarch64_insn_patch_text_nosync)
		k->aarch64_insn_patch_text_nosync =
			(kfn_aarch64_patch_nosync_t)(uintptr_t)kx_kallsyms_lookup(
				"aarch64_insn_patch_text_nosync");
	k->kallsyms_lookup_size_offset = (kfn_kallsyms_size_off_t)(uintptr_t)kx_kallsyms_lookup(
		"kallsyms_lookup_size_offset");
	k->msleep = (kfn_msleep_t)(uintptr_t)kx_kallsyms_lookup("msleep");
	if (!k->synchronize_rcu)
		k->synchronize_rcu =
			(kfn_synchronize_rcu_t)(uintptr_t)kx_kallsyms_lookup("synchronize_rcu");

	if (!k->start_btf)
		k->start_btf = kx_kallsyms_lookup("__start_BTF");
	if (!k->stop_btf)
		k->stop_btf = kx_kallsyms_lookup("__stop_BTF");

	k->kfree = (kfn_kfree_t)(uintptr_t)kx_kallsyms_lookup("kfree");
	k->raw_copy_from_user =
		(kfn_copy_from_user_t)(uintptr_t)kx_kallsyms_lookup("__arch_copy_from_user");
	k->raw_copy_to_user =
		(kfn_copy_to_user_t)(uintptr_t)kx_kallsyms_lookup("__arch_copy_to_user");
	k->ktime_get_ns = (kfn_ktime_get_ns_t)(uintptr_t)kx_kallsyms_lookup("ktime_get_ns");
}

static void resolve_compat_syms(struct kx_ksyms *k) {
	/* Linux 4.17+ arm64 syscall wrapper; fallback to legacy sys_prctl */
	if (!k->prctl_addr)
		k->prctl_addr = lookup_pair("__arm64_sys_prctl", "sys_prctl");

	/* Linux 6.10+: execmem_alloc/free replaced module_alloc (5.10-6.9) */
	if (!k->execmem_alloc)
		k->execmem_alloc =
			(kfn_execmem_alloc_t)(uintptr_t)kx_kallsyms_lookup("execmem_alloc");
	if (!k->execmem_free)
		k->execmem_free = (kfn_execmem_free_t)(uintptr_t)kx_kallsyms_lookup("execmem_free");
	if (!k->module_alloc)
		k->module_alloc = (kfn_module_alloc_t)(uintptr_t)kx_kallsyms_lookup("module_alloc");

	/* Linux 6.10+: CONFIG_MEM_ALLOC_PROFILING renamed __kmalloc/vmalloc to *_noprof */
	k->kmalloc = (kfn_kmalloc_t)(uintptr_t)lookup_pair("__kmalloc_noprof", "__kmalloc");
	k->vmalloc = (kfn_vmalloc_t)(uintptr_t)lookup_pair("vmalloc_noprof", "vmalloc");

	/* Linux 5.8+: copy_from_user_nofault replaced probe_user_read */
	k->copy_from_user_nofault = (kfn_copy_from_user_nofault_t)(uintptr_t)lookup_pair(
		"copy_from_user_nofault", "probe_user_read");

	/* Linux 5.15+: printk renamed to _printk (5.10 uses printk) */
	k->printk = (kfn_printk_t)(uintptr_t)lookup_pair("_printk", "printk");
}

void kx_kabi_resolve_syms(const struct kx_boot_blob *boot) {
	struct kx_ksyms *k = &g_kx_hub.ksyms;

	seed_syms_from_boot(k, boot);
	if (!k->kallsyms_lookup_name)
		return;

	resolve_common_syms(k);
	resolve_compat_syms(k);
}

void kx_kabi_init_offsets(void) {
	struct kx_kern_offsets *o = &g_kx_hub.offs;
	kx_memset(o, 0, sizeof(*o));
	o->task_pid = -1;
	o->task_tgid = -1;
	o->task_cred = -1;
	o->cred_uid = -1;
	o->cred_euid = -1;
	o->cred_cap_effective = -1;

	if (kx_btf_available_impl()) {
		o->task_pid = kx_btf_member_offset_impl("task_struct", "pid");
		o->task_tgid = kx_btf_member_offset_impl("task_struct", "tgid");
		o->task_cred = kx_btf_member_offset_impl("task_struct", "cred");
		o->cred_uid = kx_btf_member_offset_impl("cred", "uid");
		o->cred_euid = kx_btf_member_offset_impl("cred", "euid");
		o->cred_cap_effective = kx_btf_member_offset_impl("cred", "cap_effective");
		if (o->task_pid >= 0 && o->task_tgid >= 0 && o->task_cred >= 0 &&
			o->cred_uid >= 0) {
			o->valid = 1;
			return;
		}
	}

	/* No-BTF fallback: Linux 6.12+ widened cred.usage from atomic_t (4B) to atomic_long_t (8B)
	 */
	int is_k612 = (g_kx_hub.kernel_version >= 0x060c00U);
	if (o->cred_uid < 0)
		o->cred_uid = is_k612 ? 8 : 4;
	if (o->cred_euid < 0)
		o->cred_euid = is_k612 ? 24 : 20;
	if (o->cred_cap_effective < 0)
		o->cred_cap_effective = is_k612 ? 64 : 56;
	o->valid = (o->task_pid >= 0 && o->task_tgid >= 0 && o->task_cred >= 0) ? 1 : 0;
}

#ifndef KX_HOST_TEST
void *kx_alloc_exec_mem(uint64_t size, uint32_t *out_kind) {
	/* Linux 6.10+ */
	if (g_kx_hub.ksyms.execmem_alloc) {
		void *p = g_kx_hub.ksyms.execmem_alloc(0, size);
		if (p) {
			if (out_kind)
				*out_kind = KX_HUB_ALLOC_EXECMEM;
			return p;
		}
	}
	/* Linux 5.10-6.9 */
	if (g_kx_hub.ksyms.module_alloc) {
		void *p = g_kx_hub.ksyms.module_alloc(size);
		if (p) {
			if (out_kind)
				*out_kind = KX_HUB_ALLOC_MODULE_ALLOC;
			return p;
		}
	}
	return NULL;
}

void kx_free_exec_mem(void *ptr, uint32_t kind) {
	if (!ptr)
		return;
	/* Linux 6.10+ */
	if (kind == KX_HUB_ALLOC_EXECMEM && g_kx_hub.ksyms.execmem_free) {
		g_kx_hub.ksyms.execmem_free(ptr);
		return;
	}
	/* Linux 5.10-6.9 */
	if (g_kx_hub.ksyms.vfree)
		g_kx_hub.ksyms.vfree(ptr);
}

int kx_set_mem_rw(uint64_t addr, uint64_t size) {
	uint64_t pg = g_kx_hub.page_size ? g_kx_hub.page_size : 4096U;
	uint64_t aligned = KX_ALIGN_DOWN(addr, pg);
	int npages = (int)((KX_ALIGN_UP(addr + size, pg) - aligned) / pg);
	if (g_kx_hub.ksyms.set_memory_rw)
		return g_kx_hub.ksyms.set_memory_rw(aligned, npages);
	return 0;
}

int kx_set_mem_rx(uint64_t addr, uint64_t size) {
	uint64_t pg = g_kx_hub.page_size ? g_kx_hub.page_size : 4096U;
	uint64_t aligned = KX_ALIGN_DOWN(addr, pg);
	int npages = (int)((KX_ALIGN_UP(addr + size, pg) - aligned) / pg);
	int rc = 0;
	if (g_kx_hub.ksyms.set_memory_ro)
		rc = g_kx_hub.ksyms.set_memory_ro(aligned, npages);
	if (g_kx_hub.ksyms.set_memory_x) {
		int rc2 = g_kx_hub.ksyms.set_memory_x(aligned, npages);
		if (rc == 0)
			rc = rc2;
	}
	kx_flush_icache_range(addr, addr + size);
	return rc;
}
#endif
