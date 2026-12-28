#ifndef KERNEX_HWBP_H
#define KERNEX_HWBP_H

#include "core.h"

#if !defined(KX_HOST_TEST)
#pragma GCC visibility push(hidden)
#endif

#define ARM64_MDSCR_SS          (1ULL << 0)
#define ARM64_MDSCR_MDE         (1ULL << 15)
#define ARM64_PSR_SS_BIT        (1ULL << 21)
#define ARM64_DBGBCR_EL0_ENABLE ((1ULL << 0) | (2ULL << 1) | (0xfULL << 5))

struct kx_brp_slot {
	uint32_t in_use;
	uint32_t client_id;
	uint64_t handle;
	uint64_t mm;
	int32_t tgid;
	int32_t tid;
	uint64_t va;
	uint64_t bcr;
	uint32_t flags;
	kx_hwbp_cb_t callback;
	void *udata;
};

struct kx_wrp_slot {
	uint32_t in_use;
	uint32_t client_id;
	uint64_t handle;
	uint64_t mm;
	int32_t tgid;
	int32_t tid;
	uint64_t va;
	uint64_t wvr;
	uint64_t wcr;
	uint32_t len;
	uint32_t type;
	uint32_t flags;
	kx_hwbp_cb_t callback;
	void *udata;
};

struct kx_ss_slot {
	uint32_t in_use;
	uint32_t client_id;
	uint64_t handle;
	uint64_t mm;
	int32_t tid;
	uint32_t flags;
	uint32_t mask_brp_bits;
	uint32_t mask_wrp_bits;
	kx_hwbp_cb_t callback;
	void *udata;
};

struct kx_hwbp_mgr {
	kx_spinlock_t lock;
	uint32_t num_brp;
	uint32_t num_wrp;
	uint32_t hooks_installed;
	uint32_t active_total;
	uint64_t next_handle;
	struct kx_brp_slot brps[KX_MAX_HWBP_BRP];
	struct kx_wrp_slot wrps[KX_MAX_HWBP_WRP];
	struct kx_ss_slot ss[KX_MAX_SS_TASKS];
};

struct kx_hwbp_hook_handles {
	uint64_t h_bp;
	uint64_t h_wp;
	uint64_t h_ss;
	uint64_t h_switch;
	uint64_t h_sched_tail;
};

extern struct kx_hwbp_mgr g_hwbp;

void kx_dbg_probe_caps_local(uint32_t *out_brps, uint32_t *out_wrps);
void kx_dbg_write_brp(uint32_t idx, uint64_t bvr, uint64_t bcr);
void kx_dbg_write_wrp(uint32_t idx, uint64_t wvr, uint64_t wcr);
uint64_t kx_dbg_read_mdscr(void);
void kx_dbg_write_mdscr(uint64_t val);

void kx_hwbp_on_switch_to(
	uint64_t next_mm, int32_t next_tgid, int32_t next_tid, struct kx_pt_regs *next_regs);
int32_t kx_hwbp_on_breakpoint(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs);
int32_t kx_hwbp_on_watchpoint(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs);
int32_t kx_hwbp_on_single_step(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs);
int32_t kx_hwbp_install_hooks(void);
void kx_hwbp_remove_hooks(void);

int kx_hwbp_task_matches(uint64_t target_mm, int32_t target_tgid, int32_t target_tid,
	uint32_t flags, uint64_t cur_mm, int32_t cur_tgid, int32_t cur_tid);
int32_t kx_hwbp_ensure_lazy_locked(int *out_need_install);
void kx_hwbp_maybe_activate(int need_install);
void kx_hwbp_maybe_deactivate(int need_remove);

#if !defined(KX_HOST_TEST)
#pragma GCC visibility pop
#endif

#endif
