#ifndef KERNEX_SDK_INTERNAL_H
#define KERNEX_SDK_INTERNAL_H

#include "kernex.h"
#include "../core/proto.h"

struct callback_head {
    struct callback_head *next;
    void (*func)(struct callback_head *head);
};

struct uprobe_consumer;
struct pt_regs;

extern const uint8_t __kx_hub_blob_start[];
extern const uint8_t __kx_hub_blob_end[];

extern void __cfi_check(uint64_t id, void *ptr, void *diag);

extern int  init_module(void);
extern void cleanup_module(void);
extern void kx_cfi_smp_tramp(void *info);
extern void kx_cfi_task_work_tramp(struct callback_head *head);
extern int  kx_cfi_uprobe_handler_tramp(struct uprobe_consumer *self,
                                        struct pt_regs *regs);
extern int  kx_cfi_uprobe_ret_tramp(struct uprobe_consumer *self,
                                    unsigned long func,
                                    struct pt_regs *regs);

int  kx_sdk_init_entry(void);
void kx_sdk_exit_entry(void);
void kx_cfi_smp_dispatch(void *info);
void kx_cfi_task_work_dispatch(struct callback_head *head);
int  kx_cfi_uprobe_dispatch(struct uprobe_consumer *self, struct pt_regs *regs);
int  kx_cfi_uprobe_ret_dispatch(struct uprobe_consumer *self,
                                unsigned long func, struct pt_regs *regs);

#endif
