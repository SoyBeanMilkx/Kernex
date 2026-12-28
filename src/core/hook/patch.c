#include "hook.h"

void kx_hook_patch_lock(void) {
	uint32_t exp = 0;
	while (!kx_atomic_cmpxchg(&g_hooks.patch_mutex, &exp, 1U)) {
		exp = 0;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
		__asm__ volatile("yield" ::: "memory");
#endif
	}
}

void kx_hook_patch_unlock(void) {
	kx_atomic_store_rel(&g_hooks.patch_mutex, 0U);
}

#ifndef KX_HOST_TEST
void kx_hook_sync_rcu(void) {
	if (g_kx_hub.ksyms.synchronize_rcu)
		g_kx_hub.ksyms.synchronize_rcu();
}

void kx_hook_sleep_1ms(void) {
	if (g_kx_hub.ksyms.msleep) {
		g_kx_hub.ksyms.msleep(1U);
	} else {
		for (volatile uint32_t s = 0; s < 50000U; s++) {
#if defined(__aarch64__)
			__asm__ volatile("yield" ::: "memory");
#endif
		}
	}
}

int32_t kx_hook_patch_text(uint64_t addr, const uint32_t *insns, uint32_t cnt) {
	if (cnt == 0U || cnt > KX_MAX_PATCH_INSNS)
		return -KX_EINVAL;

	if (cnt == 1U && g_kx_hub.ksyms.aarch64_insn_patch_text_nosync) {
		int rc = g_kx_hub.ksyms.aarch64_insn_patch_text_nosync(
			(void *)(uintptr_t)addr, insns[0]);
		if (rc == 0)
			return KX_OK;
	}
	if (!g_kx_hub.ksyms.aarch64_insn_patch_text)
		return -KX_ENOSYS;

	void *addrs[KX_MAX_PATCH_INSNS];
	uint32_t words[KX_MAX_PATCH_INSNS];
	for (uint32_t i = 0; i < cnt; i++) {
		addrs[i] = (void *)(uintptr_t)(addr + (uint64_t)i * 4ULL);
		words[i] = insns[i];
	}
	int rc = g_kx_hub.ksyms.aarch64_insn_patch_text(addrs, words, (int)cnt);
	return (rc == 0) ? KX_OK : rc;
}

int32_t kx_hook_write_rx(uint64_t dst_addr, const uint32_t *words, uint32_t cnt) {
	if (cnt == 0U || cnt > KX_TRAMP_MAX_INSNS)
		return -KX_EINVAL;

	if (g_kx_hub.ksyms.aarch64_insn_patch_text_nosync) {
		int all_ok = 1;
		for (uint32_t i = 0; i < cnt; i++) {
			int rc = g_kx_hub.ksyms.aarch64_insn_patch_text_nosync(
				(void *)(uintptr_t)(dst_addr + (uint64_t)i * 4ULL), words[i]);
			if (rc != 0) {
				all_ok = 0;
				break;
			}
		}
		if (all_ok)
			return KX_OK;
	}

	if (g_kx_hub.ksyms.aarch64_insn_patch_text) {
		void *addrs[16];
		uint32_t batch[16];
		uint32_t off = 0;
		int all_ok = 1;
		while (off < cnt) {
			uint32_t n = KX_MIN(cnt - off, 16U);
			for (uint32_t i = 0; i < n; i++) {
				addrs[i] =
					(void *)(uintptr_t)(dst_addr + (uint64_t)(off + i) * 4ULL);
				batch[i] = words[off + i];
			}
			if (g_kx_hub.ksyms.aarch64_insn_patch_text(addrs, batch, (int)n) != 0) {
				all_ok = 0;
				break;
			}
			off += n;
		}
		if (all_ok)
			return KX_OK;
	}

	uint64_t pool_base = (uint64_t)(uintptr_t)g_hooks.exec_pool;
	kx_set_mem_rw(pool_base, g_hooks.exec_pool_size);
	kx_memcpy((void *)(uintptr_t)dst_addr, words, (size_t)cnt * 4U);
	kx_set_mem_rx(pool_base, g_hooks.exec_pool_size);
	return KX_OK;
}

uint32_t kx_hook_sym_avail_bytes(uint64_t addr) {
	uint64_t sym_size = 0, sym_off = 0;
	if (g_kx_hub.ksyms.kallsyms_lookup_size_offset &&
		g_kx_hub.ksyms.kallsyms_lookup_size_offset(addr, &sym_size, &sym_off) != 0 &&
		sym_size > sym_off) {
		uint64_t rem = sym_size - sym_off;
		return (rem > 0xffffffffULL) ? 0xffffffffU : (uint32_t)rem;
	}
	return 0U;
}
#endif

static int is_existing_hook_addr(uint64_t addr) {
	for (uint32_t i = 0; i < KX_MAX_HOOK_SLOTS; i++) {
		if (kx_atomic_load_acq(&g_hooks.slots[i].state) == KX_SLOT_ACTIVE &&
			kx_atomic_load_acq(&g_hooks.slots[i].target_addr) == addr)
			return 1;
	}
	return 0;
}

uint64_t kx_hook_resolve_thunk(uint64_t addr, uint32_t flags) {
	if (flags & KX_HOOK_F_NO_FOLLOW_B)
		return addr;

	uint64_t cur = addr;
	for (int hop = 0; hop < 8; hop++) {
		if (is_existing_hook_addr(cur))
			break;

		const uint32_t *code = (const uint32_t *)(uintptr_t)cur;
		uint32_t insn0 = code[0];
		uint64_t next = cur;

		if ((insn0 & 0xfc000000U) == 0x14000000U) {
			int64_t imm = (int64_t)((uint64_t)(insn0 & 0x03ffffffU) << 38) >> 36;
			next = (uint64_t)((int64_t)cur + imm);
		} else if ((insn0 & 0xffffff3fU) == 0xd503241fU) {
			uint32_t insn1 = code[1];
			if ((insn1 & 0xfc000000U) == 0x14000000U) {
				int64_t imm =
					(int64_t)((uint64_t)(insn1 & 0x03ffffffU) << 38) >> 36;
				next = (uint64_t)((int64_t)(cur + 4ULL) + imm);
			}
		}

		if (next == cur || (next & 3ULL) != 0ULL)
			break;
#ifndef KX_HOST_TEST
		if ((next >> 63) == 0ULL)
			break;
#endif
		cur = next;
	}
	return cur;
}

void kx_hook_build_stub(uint32_t *stub_buf, uint32_t slot_idx, uint64_t common_entry) {
	stub_buf[0] = INSN_BTI_C;
	stub_buf[1] = 0x52800010U | ((slot_idx & 0xffffU) << 5);
	stub_buf[2] = 0x58000051U;
	stub_buf[3] = 0xd61f0220U;
	stub_buf[4] = (uint32_t)(common_entry & 0xffffffffULL);
	stub_buf[5] = (uint32_t)(common_entry >> 32);
	stub_buf[6] = INSN_NOP;
	stub_buf[7] = INSN_NOP;
}
