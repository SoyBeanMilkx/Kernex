#include "hwbp.h"

int32_t kx_ss_enable_impl(uint32_t client_id, const struct kx_ss_cfg *cfg, uint64_t *out_handle) {
	if (!cfg || cfg->tid <= 0 || !cfg->callback)
		return -KX_EINVAL;

	uint64_t irq = 0;
	int need_install = 0;
	kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

	int32_t free_idx = -1;
	for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
		if (g_hwbp.ss[i].in_use) {
			if (g_hwbp.ss[i].tid == cfg->tid && (cfg->mm == 0 || g_hwbp.ss[i].mm == 0 ||
								    g_hwbp.ss[i].mm == cfg->mm)) {
				kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
				return -KX_EBUSY;
			}
		} else if (free_idx < 0) {
			free_idx = (int32_t)i;
		}
	}
	if (free_idx < 0) {
		kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
		return -KX_ENOSPC;
	}

	kx_hwbp_ensure_lazy_locked(&need_install);

	uint64_t handle = g_hwbp.next_handle++;
	struct kx_ss_slot *s = &g_hwbp.ss[free_idx];
	s->in_use = 1U;
	s->client_id = client_id;
	s->handle = handle;
	s->mm = cfg->mm;
	s->tid = cfg->tid;
	s->flags = cfg->flags;
	s->mask_brp_bits = cfg->mask_brp_bits;
	s->mask_wrp_bits = cfg->mask_wrp_bits;
	s->callback = cfg->callback;
	s->udata = cfg->udata;
	g_hwbp.active_total++;

	kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

	kx_hwbp_maybe_activate(need_install);
	if (out_handle)
		*out_handle = handle;
	return KX_OK;
}

int32_t kx_ss_disable_impl(uint32_t client_id, uint64_t handle) {
	if (handle == 0ULL)
		return -KX_EINVAL;

	uint64_t irq = 0;
	int need_remove = 0;
	kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

	for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
		if (g_hwbp.ss[i].in_use && g_hwbp.ss[i].handle == handle) {
			if (g_hwbp.ss[i].client_id != client_id) {
				kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
				return -KX_EPERM;
			}
			kx_memset(&g_hwbp.ss[i], 0, sizeof(g_hwbp.ss[i]));
			if (g_hwbp.active_total > 0U)
				g_hwbp.active_total--;
			if (g_hwbp.active_total == 0U && g_hwbp.hooks_installed)
				need_remove = 1;
			kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
			kx_hwbp_maybe_deactivate(need_remove);
			return KX_OK;
		}
	}

	kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
	return -KX_ENOENT;
}

void kx_hwbp_on_switch_to(
	uint64_t next_mm, int32_t next_tgid, int32_t next_tid, struct kx_pt_regs *next_regs) {
	uint64_t irq = 0;
	uint32_t mask_brp = 0;
	uint32_t mask_wrp = 0;
	int want_ss = 0;
	int any_hw = 0;

	kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);

	for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
		const struct kx_ss_slot *ss = &g_hwbp.ss[i];
		if (!ss->in_use)
			continue;
		if (ss->tid == next_tid && (ss->mm == 0 || next_mm == 0 || ss->mm == next_mm)) {
			want_ss = 1;
			mask_brp = ss->mask_brp_bits;
			mask_wrp = ss->mask_wrp_bits;
			break;
		}
	}

	for (uint32_t i = 0; i < g_hwbp.num_brp; i++) {
		const struct kx_brp_slot *s = &g_hwbp.brps[i];
		int masked = (mask_brp & (1U << i)) != 0U;
		if (s->in_use && !masked &&
			kx_hwbp_task_matches(
				s->mm, s->tgid, s->tid, s->flags, next_mm, next_tgid, next_tid)) {
			kx_dbg_write_brp(i, s->va, s->bcr);
			any_hw = 1;
		} else {
			kx_dbg_write_brp(i, 0, 0);
		}
	}

	for (uint32_t i = 0; i < g_hwbp.num_wrp; i++) {
		const struct kx_wrp_slot *s = &g_hwbp.wrps[i];
		int masked = (mask_wrp & (1U << i)) != 0U;
		if (s->in_use && !masked &&
			kx_hwbp_task_matches(
				s->mm, s->tgid, s->tid, s->flags, next_mm, next_tgid, next_tid)) {
			kx_dbg_write_wrp(i, s->wvr, s->wcr);
			any_hw = 1;
		} else {
			kx_dbg_write_wrp(i, 0, 0);
		}
	}

	uint64_t mdscr = kx_dbg_read_mdscr();
	if (any_hw)
		mdscr |= ARM64_MDSCR_MDE;
	else
		mdscr &= ~ARM64_MDSCR_MDE;

	if (want_ss) {
		mdscr |= ARM64_MDSCR_SS;
		if (next_regs)
			next_regs->pstate |= ARM64_PSR_SS_BIT;
	} else {
		mdscr &= ~ARM64_MDSCR_SS;
		if (next_regs)
			next_regs->pstate &= ~ARM64_PSR_SS_BIT;
	}
	kx_dbg_write_mdscr(mdscr);

	kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);
}

int32_t kx_hwbp_on_single_step(uint64_t addr, uint64_t esr, struct kx_pt_regs *regs) {
	uint64_t cur_mm = kx_kutil_current_mm();
	int32_t cur_tgid = kx_kutil_current_tgid();
	int32_t cur_tid = kx_kutil_current_tid();
	uint64_t pc = regs ? regs->pc : addr;

	kx_hwbp_cb_t cb = NULL;
	struct kx_hwbp_event ev;
	kx_memset(&ev, 0, sizeof(ev));

	uint64_t irq = 0;
	kx_spin_lock_irqsave_impl(&g_hwbp.lock, &irq);
	for (uint32_t i = 0; i < KX_MAX_SS_TASKS; i++) {
		const struct kx_ss_slot *s = &g_hwbp.ss[i];
		if (!s->in_use)
			continue;
		if (s->tid != cur_tid)
			continue;
		if (s->mm != 0 && cur_mm != 0 && s->mm != cur_mm)
			continue;
		cb = s->callback;
		ev.handle = s->handle;
		ev.addr = pc;
		ev.pc = pc;
		ev.esr = esr;
		ev.pt_regs = regs;
		ev.tgid = cur_tgid;
		ev.tid = cur_tid;
		ev.slot = i;
		ev.is_watchpoint = 2U;
		ev.udata = s->udata;
		break;
	}
	kx_spin_unlock_irqrestore_impl(&g_hwbp.lock, irq);

	return cb ? cb(&ev) : 0;
}
