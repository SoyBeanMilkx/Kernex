#ifndef KERNEX_HOOK_H
#define KERNEX_HOOK_H

#define KX_HA_ARG_OFF    0
#define KX_HA_ARG8_OFF   64
#define KX_HA_ARG10_OFF  80
#define KX_HA_X8_OFF     96
#define KX_HA_LR_OFF     104
#define KX_HA_RET_OFF    112
#define KX_HA_RET1_OFF   120
#define KX_HA_ORIGIN_OFF 128
#define KX_HA_LOCAL_OFF  136
#define KX_HA_SKIP_OFF   200
#define KX_HA_FLAGS_OFF  204
#define KX_HA_UDATA_OFF  208
#define KX_HA_SIZE       216

#define KX_TRAMP_ARGS_OFF 16
#define KX_TRAMP_FRAME    240

#ifndef __ASSEMBLER__

#include "core.h"

#if !defined(KX_HOST_TEST)
#pragma GCC visibility push(hidden)
#endif

#define KX_MAX_PATCH_INSNS 6U
#define KX_TRAMP_MAX_INSNS 64U

#define KX_SLOT_STUB_SIZE   32U
#define KX_SLOT_ORIGIN_OFF  32U
#define KX_SLOT_ORIGIN_SIZE (KX_TRAMP_MAX_INSNS * 4U)
#define KX_SLOT_EXEC_STRIDE (KX_SLOT_STUB_SIZE + KX_SLOT_ORIGIN_SIZE)

struct kx_reloc_result {
	uint32_t orig_insns[KX_MAX_PATCH_INSNS];
	uint32_t patch_insns[KX_MAX_PATCH_INSNS];
	uint32_t patch_count;        /* Number of instructions patched at target */
	uint32_t patch_offset_insns; /* 0 or 1 (if preserving BTI at offset 0) */
	uint32_t tramp_insns[KX_TRAMP_MAX_INSNS];
	uint32_t tramp_count; /* Instructions emitted for relocated origin */
	uint32_t has_entry_bti;
	uint32_t has_entry_pac;
	uint32_t scratch_reg; /* 17 or 16 */
};

#define KX_SLOT_FREE     0U
#define KX_SLOT_ACTIVE   1U
#define KX_SLOT_DRAINING 2U

#define KX_NODE_FREE     0U
#define KX_NODE_ACTIVE   1U
#define KX_NODE_DRAINING 2U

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
	volatile uint64_t target_addr;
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

int32_t kx_arm64_reloc_prologue(uint64_t target_addr, const uint32_t *orig_code,
	uint32_t orig_avail_insns, uint32_t target_func_size, uint64_t hook_stub_addr,
	uint64_t origin_tramp_addr, struct kx_reloc_result *out);
void kx_hook_common_entry(void);
void kx_hook_invoke_origin(uint64_t origin_addr, struct kx_hook_args *args);
void kx_hook_dispatch_c(uint32_t slot_idx, struct kx_hook_args *args);

void kx_hook_patch_lock(void);
void kx_hook_patch_unlock(void);
void kx_hook_sync_rcu(void);
void kx_hook_sleep_1ms(void);
int32_t kx_hook_patch_text(uint64_t addr, const uint32_t *insns, uint32_t cnt);
int32_t kx_hook_write_rx(uint64_t dst_addr, const uint32_t *words, uint32_t cnt);
uint32_t kx_hook_sym_avail_bytes(uint64_t addr);
uint64_t kx_hook_resolve_thunk(uint64_t addr, uint32_t flags);
void kx_hook_build_stub(uint32_t *stub_buf, uint32_t slot_idx, uint64_t common_entry);

#if !defined(KX_HOST_TEST)
#pragma GCC visibility pop
#endif

#endif

#endif
