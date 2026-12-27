#include "internal.h"

int init_module(void)
{
    return kx_sdk_init_entry();
}

void cleanup_module(void)
{
    kx_sdk_exit_entry();
}

void kx_cfi_smp_tramp(void *info)
{
    kx_cfi_smp_dispatch(info);
}

void kx_cfi_task_work_tramp(struct callback_head *head)
{
    kx_cfi_task_work_dispatch(head);
}

int kx_cfi_uprobe_handler_tramp(struct uprobe_consumer *self,
                                struct pt_regs *regs)
{
    return kx_cfi_uprobe_dispatch(self, regs);
}

int kx_cfi_uprobe_ret_tramp(struct uprobe_consumer *self,
                            unsigned long func,
                            struct pt_regs *regs)
{
    return kx_cfi_uprobe_ret_dispatch(self, func, regs);
}

static const struct kx_cfi_alt_entry __kx_cfi_alt_table[]
    KX_USED KX_SECTION(".kx_cfi_alt") = {
    { (uint64_t)(uintptr_t)init_module,                 0x36b1c5a6U, 0x6fbb3035U },
    { (uint64_t)(uintptr_t)cleanup_module,              0xa540670cU, 0xe5c47d60U },
    { (uint64_t)(uintptr_t)kx_cfi_smp_tramp,            0xa488ebfcU, 0x0ef81b7dU },
    { (uint64_t)(uintptr_t)kx_cfi_task_work_tramp,      0xadbc9538U, 0xd45d8feaU },
    { (uint64_t)(uintptr_t)kx_cfi_uprobe_handler_tramp, 0xa55d0eaaU, 0xc7fa21e5U },
    { (uint64_t)(uintptr_t)kx_cfi_uprobe_ret_tramp,     0x7f099db8U, 0xced7b3e8U },
};
