#ifndef KERNEX_SDK_H
#define KERNEX_SDK_H

#include "../core/proto.h"
#include "kernex.h"

typedef uint64_t (*sdk_kallsyms_t)(const char *name);
typedef int64_t (*sdk_prctl_t)(const struct kx_pt_regs *regs);
typedef void *(*sdk_module_alloc_t)(uint64_t size);
typedef void *(*sdk_execmem_alloc_t)(uint32_t type, uint64_t size);
typedef void (*sdk_vfree_t)(const void *addr);
typedef void (*sdk_execmem_free_t)(void *addr);
typedef int (*sdk_set_mem_t)(uint64_t addr, int numpages);

struct kx_boot_mem_ops {
	sdk_execmem_alloc_t exec_alloc;
	sdk_module_alloc_t mod_alloc;
	sdk_execmem_free_t exec_free;
	sdk_vfree_t vfree_fn;
	sdk_set_mem_t set_rw;
	sdk_set_mem_t set_ro;
	sdk_set_mem_t set_x;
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

int kx_sdk_init_entry(void);
void kx_sdk_exit_entry(void);

#endif
