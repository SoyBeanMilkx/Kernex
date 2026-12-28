#ifndef KERNEX_CTRL_H
#define KERNEX_CTRL_H

#define KX_HUB_MAGIC_VAL 0x4255485F584B3031
#define KX_ABI_MAJOR_VAL 1
#define KX_ABI_MINOR_VAL 0
#define KX_HUB_HDR_SIZE  48

#ifndef __ASSEMBLER__

#include "core.h"

#if !defined(KX_HOST_TEST)
#pragma GCC visibility push(hidden)
#endif

struct kx_client_slot {
	uint32_t active;
	uint32_t client_id;
	uint16_t abi_major;
	uint16_t abi_minor;
	char name[KX_MAX_CLIENT_NAME];
};

struct kx_client_mgr {
	kx_spinlock_t lock;
	uint32_t next_id;
	struct kx_client_slot clients[KX_MAX_CLIENTS];
};

struct kx_rpc_entry {
	volatile uint32_t active;
	uint32_t client_id;
	uint32_t option_magic;
	uint32_t reserved;
	kx_rpc_handler_t handler;
	void *ctx;
};

struct kx_rpc_mgr {
	kx_spinlock_t lock;
	uint64_t prctl_hook_handle;
	struct kx_rpc_entry entries[KX_MAX_RPC_HANDLERS];
};

#if !defined(KX_HOST_TEST)
#pragma GCC visibility pop
#endif

#endif

#endif
