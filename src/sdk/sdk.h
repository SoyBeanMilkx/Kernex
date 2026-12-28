#ifndef KERNEX_SDK_H
#define KERNEX_SDK_H

#include "../core/proto.h"
#include "kernex.h"

#define KX_MAX_HOST_UPROBES 32U
#define KX_MAX_HOST_TW      64U

struct callback_head {
	struct callback_head *next;
	void (*func)(struct callback_head *head);
};

struct uprobe_consumer;
struct pt_regs;

typedef uint64_t (*sdk_kallsyms_t)(const char *name);
typedef int64_t (*sdk_prctl_t)(const struct kx_pt_regs *regs);
typedef void *(*sdk_module_alloc_t)(uint64_t size);
typedef void *(*sdk_execmem_alloc_t)(uint32_t type, uint64_t size);
typedef void (*sdk_vfree_t)(const void *addr);
typedef void (*sdk_execmem_free_t)(void *addr);
typedef int (*sdk_set_mem_t)(uint64_t addr, int numpages);
typedef void (*sdk_sync_rcu_t)(void);
typedef int (*sdk_on_each_cpu_t)(void (*fn)(void *), void *info, int wait);
typedef void (*sdk_on_each_cpu_cond_t)(
	void *cond, void (*fn)(void *), void *info, int wait, const void *mask);
typedef void (*sdk_smp_call_fn_t)(void (*fn)(void *), void *info, int wait);
typedef int (*sdk_task_work_add_t)(void *task, struct callback_head *work, int notify);
typedef int (*sdk_uprobe_reg_t)(void *inode, int64_t offset, void *uc);
typedef void (*sdk_uprobe_unreg_t)(void *inode, int64_t offset, void *uc);
typedef void *(*sdk_uprobe_reg_v2_t)(void *inode, int64_t offset, int64_t ref_ctr_offset, void *uc);
typedef void (*sdk_uprobe_unreg_nosync_t)(void *uprobe, void *uc);
typedef void (*sdk_uprobe_unreg_sync_t)(void);

struct kx_boot_mem_ops {
	sdk_execmem_alloc_t exec_alloc;
	sdk_module_alloc_t mod_alloc;
	sdk_execmem_free_t exec_free;
	sdk_vfree_t vfree_fn;
	sdk_set_mem_t set_rw;
	sdk_set_mem_t set_ro;
	sdk_set_mem_t set_x;
};

enum kx_smp_abi {
	KX_SMP_NONE = 0,        /* No SMP call symbol available */
	KX_SMP_ON_EACH_CPU = 1, /* Linux 5.10: direct on_each_cpu symbol */
	KX_SMP_COND_MASK = 2,   /* Linux 5.15-6.12: on_each_cpu_cond_mask + __cpu_online_mask */
	KX_SMP_CALL_FN = 3,     /* Fallback: smp_call_function + local dispatch */
};

enum kx_uprobe_abi {
	KX_UPROBE_NONE = 0, /* No uprobe_register symbol available */
	KX_UPROBE_V1 = 1,   /* Linux 5.10-6.6: 3-arg uprobe_register + uprobe_unregister */
	KX_UPROBE_V2 = 2,   /* Linux 6.12+: 4-arg uprobe_register + nosync/sync */
};

struct kx_sdk_compat {
	uint32_t resolved;
	enum kx_smp_abi smp_abi;
	enum kx_uprobe_abi uprobe_abi;
	sdk_on_each_cpu_t on_each_cpu;
	sdk_on_each_cpu_cond_t on_each_cpu_cond_mask;
	const void *cpu_online_mask;
	sdk_smp_call_fn_t smp_call_function;
	sdk_task_work_add_t task_work_add;
	sdk_uprobe_reg_t uprobe_reg_v1;
	sdk_uprobe_reg_v2_t uprobe_reg_v2;
	sdk_uprobe_unreg_t uprobe_unreg_v1;
	sdk_uprobe_unreg_nosync_t uprobe_unreg_nosync;
	sdk_uprobe_unreg_sync_t uprobe_unreg_sync;
	sdk_sync_rcu_t synchronize_rcu;
};

struct kx_smp_ctx {
	kx_smp_call_fn_t fn;
	void *udata;
};

struct kx_tw_node {
	struct callback_head head;
	volatile uint32_t in_use;
	kx_task_work_fn_t fn;
	void *udata;
};

struct kx_uprobe_handle {
	int (*handler)(struct uprobe_consumer *, struct pt_regs *);
	int (*ret_handler)(struct uprobe_consumer *, unsigned long, struct pt_regs *);
	void *filter;
	void *cons_node[2]; /* Linux 5.10-6.6: *next (8B); Linux 6.12+: list_head
			       cons_node (16B) */
	uint8_t kernel_pad[88];
	uint32_t in_use;
	uint32_t is_v2;   /* 1 = Linux 6.12+ uprobe v2 ABI */
	void *uprobe_obj; /* Linux 6.12+: struct uprobe * returned by uprobe_register */
	void *inode;
	uint64_t offset;
	kx_uprobe_fn_t user_handler;
	kx_uprobe_ret_fn_t user_ret_handler;
	void *udata;
};

struct kx_modversion_info {
	uint64_t crc;
	char name[56];
};

struct kx_this_module_template {
	uint8_t pad0[0x18];
	char name[56];
	uint8_t pad1[0x140 - 0x18 - 56];
	int (*init)(void);
	uint8_t pad2[0x380 - 0x140 - 8];
	void (*exit)(void);
	uint8_t pad3[0x3c0 - 0x380 - 8];
	void (*cfi_check)(uint64_t, void *, void *);
	uint8_t pad4[0x400 - 0x3c0 - 8];
} KX_ALIGNED(64);

extern const uint8_t __kx_hub_blob_start[];
extern const uint8_t __kx_hub_blob_end[];
extern struct kx_client g_self_client;

extern void __cfi_check(uint64_t id, void *ptr, void *diag);

extern int init_module(void);
extern void cleanup_module(void);
extern void kx_cfi_smp_tramp(void *info);
extern void kx_cfi_task_work_tramp(struct callback_head *head);
extern int kx_cfi_uprobe_handler_tramp(struct uprobe_consumer *self, struct pt_regs *regs);
extern int kx_cfi_uprobe_ret_tramp(
	struct uprobe_consumer *self, unsigned long func, struct pt_regs *regs);

void kx_sdk_memset(void *dst, int c, size_t n);
void kx_cfi_bridge_reset(void);
void kx_cfi_bridge_drain_all(void);

int kx_sdk_init_entry(void);
void kx_sdk_exit_entry(void);
void kx_cfi_smp_dispatch(void *info);
void kx_cfi_task_work_dispatch(struct callback_head *head);
int kx_cfi_uprobe_dispatch(struct uprobe_consumer *self, struct pt_regs *regs);
int kx_cfi_uprobe_ret_dispatch(
	struct uprobe_consumer *self, unsigned long func, struct pt_regs *regs);

#endif
