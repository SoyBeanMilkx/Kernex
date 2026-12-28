#ifndef KERNEX_PROTO_H
#define KERNEX_PROTO_H

#include "kernex.h"

#ifdef __ASSEMBLER__
#define KX_U64_C(v) v
#else
#define KX_U64_C(v) v##ULL
#endif

#define KX_HUB_MAGIC      KX_U64_C(0x4255485F584B3031)
#define KX_HUB_HDR_SIZE   48
#define KX_HUB_PAGE_ALIGN 0x4000

#ifndef __ASSEMBLER__

#include "common.h"

#define KX_API_MAGIC  0x58454E52454B584BULL
#define KX_BOOT_MAGIC 0x544F4F425F584B31ULL

#define KX_MAX_CLIENTS      32U
#define KX_MAX_CLIENT_NAME  32U
#define KX_MAX_HOOK_SLOTS   128U
#define KX_MAX_HOOK_CHAIN   8U
#define KX_MAX_RPC_HANDLERS 64U

#define KX_PRCTL_DISCOVER    0x4B580001U
#define KX_PRCTL_ATTACH_KERN 0x4B580002U
#define KX_PRCTL_STATUS      0x4B580003U
#define KX_PRCTL_COOKIE      0x584B4E584552454BULL

struct kx_discover_reply {
	uint64_t magic;
	uint16_t abi_major;
	uint16_t abi_minor;
	uint32_t struct_size;
	uint64_t api_addr;
	uint64_t session_token;
	uint64_t hub_base;
	uint32_t hub_size;
	int32_t refcount;
	uint32_t client_count;
	uint32_t hook_count;
	uint32_t rpc_count;
	uint32_t btf_ready;
};

struct kx_client_stat {
	uint32_t client_id;
	uint32_t hooks_owned;
	uint32_t rpc_owned;
	char name[KX_MAX_CLIENT_NAME];
};

struct kx_hook_stat {
	uint64_t target_addr;
	uint32_t chain_len;
	uint32_t inflight;
	uint32_t patch_len;
	uint32_t reserved;
};

struct kx_status_snapshot {
	struct kx_discover_reply summary;
	uint32_t num_clients;
	uint32_t num_hooks;
	struct kx_client_stat clients[KX_MAX_CLIENTS];
	struct kx_hook_stat hooks[KX_MAX_HOOK_SLOTS];
};

struct kx_hub_hdr {
	uint64_t magic; /* KX_HUB_MAGIC */
	uint16_t abi_major;
	uint16_t abi_minor;
	uint32_t hdr_size;     /* sizeof(struct kx_hub_hdr) */
	uint32_t text_size;    /* RX region bytes (16KB aligned) */
	uint32_t data_offset;  /* RW region offset == text_size (16KB aligned) */
	uint32_t data_filesz;  /* Initialized .data bytes present in kx_hub.bin */
	uint32_t total_size;   /* Total allocated bytes including .bss (16KB aligned) */
	uint32_t entry_offset; /* Offset of kx_hub_bootstrap() in .text */
	uint32_t flags;
	uint64_t build_id;
};

#define KX_BOOT_F_KALLSYMS_VALID (1U << 0)
#define KX_BOOT_F_HUB_HINT       (1U << 1)
#define KX_BOOT_F_NO_BTF         (1U << 2)

struct kx_boot_blob {
	uint64_t magic;   /* KX_BOOT_MAGIC */
	uint32_t version; /* 1 */
	uint32_t flags;
	uint64_t kallsyms_lookup_name;
	uint64_t kallsyms_on_each_symbol;
	uint64_t prctl_addr; /* __arm64_sys_prctl or sys_prctl */
	uint64_t module_alloc_addr;
	uint64_t execmem_alloc_addr;
	uint64_t vfree_addr;
	uint64_t execmem_free_addr;
	uint64_t set_memory_x_addr;
	uint64_t set_memory_ro_addr;
	uint64_t set_memory_rw_addr;
	uint64_t aarch64_insn_patch_text_addr;
	uint64_t aarch64_insn_patch_text_nosync_addr;
	uint64_t synchronize_rcu_addr;
	uint64_t start_btf_addr;
	uint64_t stop_btf_addr;
	uint64_t discovered_api_addr; /* Optional userspace hint */
	uint64_t discovered_token;
	uint32_t kernel_version; /* (maj<<16)|(min<<8)|patch */
	uint32_t page_size;      /* 4096 or 16384 */
	uint64_t reserved[8];
};

struct kx_cfi_alt_entry {
	uint64_t func_addr;    /* Relocated address of callback function in .text */
	uint32_t default_hash; /* Standard Clang KCFI hash */
	uint32_t norm_hash;    /* CONFIG_CFI_ICALL_NORMALIZE_INTEGERS KCFI hash */
};

#define KX_HUB_ALLOC_MODULE_ALLOC 1U
#define KX_HUB_ALLOC_EXECMEM      2U

struct kx_hub_alloc_desc {
	uint64_t base;
	uint32_t text_size;
	uint32_t total_size;
	uint32_t alloc_kind; /* KX_HUB_ALLOC_* */
	uint32_t reserved;
	uint64_t free_fn;   /* vfree or execmem_free */
	uint64_t set_rw_fn; /* set_memory_rw (optional) */
};

struct kx_hub_teardown_info {
	uint32_t should_free_hub;  /* 1 if refcount reached 0 and caller must free */
	uint32_t leaked_resources; /* Count of auto-reclaimed leaked resources */
	struct kx_hub_alloc_desc alloc;
};

struct kx_kern_attach_req {
	const char *name;
	uint16_t abi_major;
	uint16_t abi_minor;
	uint32_t out_client_id;
	uint64_t out_api_addr;
	uint64_t out_token;
};

struct kx_api {
	uint64_t magic;
	uint16_t abi_major;
	uint16_t abi_minor;
	uint32_t struct_size;
	uint64_t session_token;
	uint64_t hub_base;
	uint32_t hub_size;
	uint32_t reserved0;

	int32_t (*client_attach)(const char *name, uint16_t abi_major, uint16_t abi_minor,
		uint64_t token, uint32_t *out_client_id);
	int32_t (*client_detach)(uint32_t client_id, struct kx_hub_teardown_info *out_teardown);
	int32_t (*query_status)(struct kx_status_snapshot *out_status);

	int32_t (*hook_add)(uint32_t client_id, uint64_t target_addr, kx_hook_cb_t before,
		kx_hook_cb_t after, void *udata, uint64_t *out_handle);
	int32_t (*hook_del)(uint32_t client_id, uint64_t handle);
	int32_t (*hook_del_by_addr)(
		uint32_t client_id, uint64_t target_addr, kx_hook_cb_t before, kx_hook_cb_t after);
	int32_t (*hook_add_ex)(
		uint32_t client_id, const struct kx_hook_cfg *cfg, uint64_t *out_handle);
	int32_t (*hook_set_enabled)(uint32_t client_id, uint64_t handle, int32_t enabled);
	int32_t (*hook_replace)(uint32_t client_id, uint64_t target_addr, void *replace_fn,
		uint64_t *out_origin, uint64_t *out_handle);

	int32_t (*rpc_register)(
		uint32_t client_id, uint32_t option_magic, kx_rpc_handler_t handler, void *ctx);
	int32_t (*rpc_unregister)(uint32_t client_id, uint32_t option_magic);
	int32_t (*auth_check)(uint32_t req_flags);

	uint64_t (*lookup)(const char *name);
	uint32_t (*kernel_version)(void);
	uint32_t (*current_uid)(void);
	int32_t (*current_tid)(void);
	int32_t (*current_tgid)(void);
	uint64_t (*time_ns)(void);

	int32_t (*btf_available)(void);
	int32_t (*btf_struct_size)(const char *struct_name);
	int32_t (*btf_member_offset)(const char *struct_name, const char *member_name);
	int32_t (*btf_member_info)(
		const char *struct_name, const char *member_name, struct kx_btf_member_info *out);
	int32_t (*btf_func_info)(const char *func_name, struct kx_btf_func_info *out);
	int32_t (*btf_enum_value)(const char *enum_name, const char *item_name, int64_t *out_val);

	int64_t (*copy_from_user)(void *dst, const void *usrc, uint64_t len);
	int64_t (*copy_to_user)(void *udst, const void *src, uint64_t len);
	int64_t (*copy_from_user_nofault)(void *dst, const void *usrc, uint64_t len);
	void *(*alloc)(uint64_t size, uint32_t flags);
	void (*free)(void *ptr, uint32_t flags);
	void (*spin_lock_irqsave)(kx_spinlock_t *lock, uint64_t *irq_flags);
	void (*spin_unlock_irqrestore)(kx_spinlock_t *lock, uint64_t irq_flags);
	void (*log_raw)(uint32_t level, const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2,
		uint64_t a3, uint64_t a4, uint64_t a5);
};

struct kx_client {
	const struct kx_api *api;
	uint32_t client_id;
	uint32_t flags;
	const char *name;
};

typedef struct kx_api *(*kx_hub_bootstrap_fn_t)(const struct kx_boot_blob *boot,
	const struct kx_hub_alloc_desc *alloc, const char *first_client_name,
	uint32_t *out_first_client_id, int32_t *out_err);

#endif

#endif
