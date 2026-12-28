#ifndef KERNEX_HOOK_H
#define KERNEX_HOOK_H

#include "core.h"

#if !defined(KX_HOST_TEST)
#pragma GCC visibility push(hidden)
#endif

#define KX_SLOT_STUB_SIZE   32U
#define KX_SLOT_ORIGIN_OFF  32U
#define KX_SLOT_ORIGIN_SIZE (KX_TRAMP_MAX_INSNS * 4U)
#define KX_SLOT_EXEC_STRIDE (KX_SLOT_STUB_SIZE + KX_SLOT_ORIGIN_SIZE)

#define KX_SLOT_FREE     0U
#define KX_SLOT_ACTIVE   1U
#define KX_SLOT_DRAINING 2U

#define KX_REENTER_SLOTS 8U

#define INSN_NOP     0xd503201fU
#define INSN_BTI_C   0xd503245fU
#define INSN_BTI_JC  0xd50324dfU
#define INSN_PACIASP 0xd503233fU
#define INSN_PACIBSP 0xd503237fU

struct tramp_emitter {
	uint32_t *buf;
	uint32_t cap;
	uint32_t count;
	uint64_t base_addr;
};

struct internal_branch_fixup {
	uint32_t target_orig_idx;
	uint32_t quad_tramp_idx;
};

struct kx_hook_node {
	volatile uint32_t active;
	volatile uint32_t enabled;
	uint32_t client_id;
	int32_t priority;
	uint32_t flags;
	uint32_t reserved;
	uint64_t handle;
	kx_hook_cb_t before;
	kx_hook_cb_t after;
	void *udata;
	volatile uint64_t active_tasks[KX_REENTER_SLOTS];
};

struct kx_hook_slot {
	volatile uint32_t state;
	volatile uint32_t inflight;
	uint32_t chain_count;
	uint32_t is_replace;
	uint64_t target_addr;
	uint64_t stub_addr;
	uint64_t origin_addr;
	struct kx_reloc_result reloc;
	struct kx_hook_node nodes[KX_MAX_HOOK_CHAIN];
};

struct kx_hook_mgr {
	kx_spinlock_t lock;
	volatile uint32_t patch_mutex;
	uint8_t *exec_pool;
	uint64_t exec_pool_size;
	uint32_t exec_pool_kind;
	volatile uint32_t blocked_slots;
	uint64_t next_handle;
	struct kx_hook_slot slots[KX_MAX_HOOK_SLOTS];
};

extern struct kx_hook_mgr g_hooks;

void kx_hook_patch_lock(void);
void kx_hook_patch_unlock(void);
void kx_hook_sync_rcu(void);
void kx_hook_sleep_1ms(void);
int32_t kx_hook_patch_text(uint64_t addr, const uint32_t *insns, uint32_t cnt);
int32_t kx_hook_write_rx(uint64_t dst_addr, const uint32_t *words, uint32_t cnt);
uint32_t kx_hook_sym_avail_bytes(uint64_t addr);
uint64_t kx_hook_resolve_thunk(uint64_t addr, uint32_t flags);
void kx_hook_build_stub(uint32_t *stub_buf, uint32_t slot_idx, uint64_t common_entry);

#ifdef KX_HOST_TEST
typedef int (*kx_test_patch_fn_t)(uint64_t addr, const uint32_t *insns, uint32_t cnt);
typedef void (*kx_test_origin_fn_t)(uint64_t target_addr, struct kx_hook_args *args);
typedef int (*kx_test_sym_size_fn_t)(uint64_t addr, uint64_t *size, uint64_t *offset);
#endif

#if !defined(KX_HOST_TEST)
#pragma GCC visibility pop
#endif

#endif
