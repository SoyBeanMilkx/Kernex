#include "internal.h"

struct kx_hwbp_hook_handles {
    uint64_t h_bp;
    uint64_t h_wp;
    uint64_t h_ss;
    uint64_t h_switch;
    uint64_t h_sched_tail;
};

static struct kx_hwbp_hook_handles g_hwbp_hooks;

static void sync_task_struct_hw(uint64_t task_ptr)
{
    if (!task_ptr)
        return;

    uint64_t mm = 0;
    int32_t tgid = 0;
    int32_t tid = 0;
    struct kx_pt_regs *next_regs = NULL;

    if (g_kx_hub.offs.task_mm >= 0)
        mm = *(const volatile uint64_t *)(uintptr_t)(task_ptr + (uint64_t)g_kx_hub.offs.task_mm);
    if (g_kx_hub.offs.task_tgid >= 0)
        tgid = *(const volatile int32_t *)(uintptr_t)(task_ptr + (uint64_t)g_kx_hub.offs.task_tgid);
    if (g_kx_hub.offs.task_pid >= 0)
        tid = *(const volatile int32_t *)(uintptr_t)(task_ptr + (uint64_t)g_kx_hub.offs.task_pid);
    if (mm && g_kx_hub.offs.task_stack >= 0 && g_kx_hub.offs.pt_regs_size > 0) {
        uint64_t stack_ptr = *(const volatile uint64_t *)(uintptr_t)(task_ptr + (uint64_t)g_kx_hub.offs.task_stack);
        if (stack_ptr) {
            next_regs = (struct kx_pt_regs *)(uintptr_t)(stack_ptr + 16384ULL - (uint64_t)g_kx_hub.offs.pt_regs_size);
        }
    }

    kx_hwbp_on_switch_to(mm, tgid, tid, next_regs);
}

static void on_bp_before(struct kx_hook_args *args)
{
    uint64_t addr = args->arg[0];
    uint64_t esr  = args->arg[1];
    struct kx_pt_regs *regs = (struct kx_pt_regs *)(uintptr_t)args->arg[2];
    if (kx_hwbp_on_breakpoint(addr, esr, regs) != 0) {
        args->ret = 0;
        args->skip_origin = 1;
    }
}

static void on_wp_before(struct kx_hook_args *args)
{
    uint64_t addr = args->arg[0];
    uint64_t esr  = args->arg[1];
    struct kx_pt_regs *regs = (struct kx_pt_regs *)(uintptr_t)args->arg[2];
    if (kx_hwbp_on_watchpoint(addr, esr, regs) != 0) {
        args->ret = 0;
        args->skip_origin = 1;
    }
}

static void on_ss_before(struct kx_hook_args *args)
{
    uint64_t addr = args->arg[0];
    uint64_t esr  = args->arg[1];
    struct kx_pt_regs *regs = (struct kx_pt_regs *)(uintptr_t)args->arg[2];
    if (kx_hwbp_on_single_step(addr, esr, regs) != 0) {
        args->ret = 0;
        args->skip_origin = 1;
    }
}

static void on_hw_bp_switch_after(struct kx_hook_args *args)
{
    sync_task_struct_hw(args->arg[0]);
}

static void on_switch_to_before(struct kx_hook_args *args)
{
    sync_task_struct_hw(args->arg[1]);
}

static void on_sched_tail_after(struct kx_hook_args *args)
{
    (void)args;
    sync_task_struct_hw(kx_get_current_task());
}

int32_t kx_hwbp_install_hooks(void)
{
    kx_memset(&g_hwbp_hooks, 0, sizeof(g_hwbp_hooks));

    uint64_t bp_addr = g_kx_hub.ksyms.breakpoint_handler_addr;
    if (!bp_addr)
        bp_addr = kx_kallsyms_lookup("breakpoint_handler");

    uint64_t wp_addr = g_kx_hub.ksyms.watchpoint_handler_addr;
    if (!wp_addr)
        wp_addr = kx_kallsyms_lookup("watchpoint_handler");

    uint64_t ss_addr = g_kx_hub.ksyms.single_step_handler_addr;
    if (!ss_addr)
        ss_addr = kx_kallsyms_lookup("single_step_handler");

    uint64_t sw_addr = g_kx_hub.ksyms.hw_bp_switch_addr;
    int sw_is_hw_bp_switch = 1;
    if (!sw_addr) {
        sw_addr = kx_kallsyms_lookup("hw_breakpoint_thread_switch");
        if (!sw_addr) {
            sw_addr = kx_kallsyms_lookup("__switch_to");
            sw_is_hw_bp_switch = 0;
        }
    }

    uint64_t st_addr = g_kx_hub.ksyms.schedule_tail_addr;
    if (!st_addr)
        st_addr = kx_kallsyms_lookup("schedule_tail");

    if (bp_addr)
        kx_hook_add_impl(KX_CLIENT_ID_HUB, bp_addr, on_bp_before, NULL,
                         NULL, &g_hwbp_hooks.h_bp);
    if (wp_addr)
        kx_hook_add_impl(KX_CLIENT_ID_HUB, wp_addr, on_wp_before, NULL,
                         NULL, &g_hwbp_hooks.h_wp);
    if (ss_addr)
        kx_hook_add_impl(KX_CLIENT_ID_HUB, ss_addr, on_ss_before, NULL,
                         NULL, &g_hwbp_hooks.h_ss);

    if (sw_addr) {
        if (sw_is_hw_bp_switch) {
            kx_hook_add_impl(KX_CLIENT_ID_HUB, sw_addr, NULL, on_hw_bp_switch_after,
                             NULL, &g_hwbp_hooks.h_switch);
        } else {
            kx_hook_add_impl(KX_CLIENT_ID_HUB, sw_addr, on_switch_to_before, NULL,
                             NULL, &g_hwbp_hooks.h_switch);
        }
    }

    if (st_addr)
        kx_hook_add_impl(KX_CLIENT_ID_HUB, st_addr, NULL, on_sched_tail_after,
                         NULL, &g_hwbp_hooks.h_sched_tail);

    return KX_OK;
}

void kx_hwbp_remove_hooks(void)
{
    if (g_hwbp_hooks.h_sched_tail)
        kx_hook_del_impl(KX_CLIENT_ID_HUB, g_hwbp_hooks.h_sched_tail);
    if (g_hwbp_hooks.h_switch)
        kx_hook_del_impl(KX_CLIENT_ID_HUB, g_hwbp_hooks.h_switch);
    if (g_hwbp_hooks.h_ss)
        kx_hook_del_impl(KX_CLIENT_ID_HUB, g_hwbp_hooks.h_ss);
    if (g_hwbp_hooks.h_wp)
        kx_hook_del_impl(KX_CLIENT_ID_HUB, g_hwbp_hooks.h_wp);
    if (g_hwbp_hooks.h_bp)
        kx_hook_del_impl(KX_CLIENT_ID_HUB, g_hwbp_hooks.h_bp);
    kx_memset(&g_hwbp_hooks, 0, sizeof(g_hwbp_hooks));
}
