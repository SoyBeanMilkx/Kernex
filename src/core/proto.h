#ifndef KERNEX_PROTO_H
#define KERNEX_PROTO_H

#include "kernex.h"

#define KX_HUB_MAGIC        0x4255485F584B3031ULL
#define KX_BOOT_MAGIC       0x544F4F425F584B31ULL

#define KX_MAX_HOOK_CHAIN   8U
#define KX_MAX_SS_TASKS     64U
#define KX_MAX_RPC_HANDLERS 64U

#define KX_HUB_PAGE_ALIGN   0x4000U

#define KX_PRCTL_DISCOVER       0x4B580001U
#define KX_PRCTL_ATTACH_KERN    0x4B580002U
#define KX_PRCTL_STATUS         0x4B580003U
#define KX_PRCTL_COOKIE         0x584B4E584552454BULL

struct kx_hub_hdr {
    uint64_t magic;        /* KX_HUB_MAGIC */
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

#define KX_BOOT_F_KALLSYMS_VALID  (1U << 0)
#define KX_BOOT_F_HUB_HINT        (1U << 1)
#define KX_BOOT_F_NO_BTF          (1U << 2)

struct kx_boot_blob {
    uint64_t magic;                         /* KX_BOOT_MAGIC */
    uint32_t version;                       /* 1 */
    uint32_t flags;
    uint64_t kallsyms_lookup_name;
    uint64_t kallsyms_on_each_symbol;
    uint64_t prctl_addr;                    /* __arm64_sys_prctl or sys_prctl */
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
    uint64_t discovered_api_addr;           /* Optional userspace hint */
    uint64_t discovered_token;
    uint32_t kernel_version;                /* (maj<<16)|(min<<8)|patch */
    uint32_t page_size;                     /* 4096 or 16384 */
    uint64_t breakpoint_handler_addr;       /* Optional LTO .llvm.* static sym */
    uint64_t watchpoint_handler_addr;
    uint64_t single_step_handler_addr;
    uint64_t hw_bp_switch_addr;             /* hw_breakpoint_thread_switch / __switch_to */
    uint64_t schedule_tail_addr;
    uint64_t reserved[3];
};

struct kx_cfi_alt_entry {
    uint64_t func_addr;     /* Relocated address of callback function in .text */
    uint32_t default_hash;  /* Standard Clang KCFI hash */
    uint32_t norm_hash;     /* CONFIG_CFI_ICALL_NORMALIZE_INTEGERS KCFI hash */
};

#define KX_HUB_ALLOC_MODULE_ALLOC  1U
#define KX_HUB_ALLOC_EXECMEM       2U

struct kx_hub_alloc_desc {
    uint64_t base;
    uint32_t text_size;
    uint32_t total_size;
    uint32_t alloc_kind;    /* KX_HUB_ALLOC_* */
    uint32_t reserved;
    uint64_t free_fn;       /* vfree or execmem_free */
    uint64_t set_rw_fn;     /* set_memory_rw (optional) */
};

struct kx_hub_teardown_info {
    uint32_t should_free_hub;  /* 1 if refcount reached 0 and caller must free */
    uint32_t leaked_resources; /* Count of auto-reclaimed leaked resources */
    struct kx_hub_alloc_desc alloc;
};

struct kx_kern_attach_req {
    const char *name;
    uint16_t    abi_major;
    uint16_t    abi_minor;
    uint32_t    out_client_id;
    uint64_t    out_api_addr;
    uint64_t    out_token;
};

typedef struct kx_api *(*kx_hub_bootstrap_fn_t)(
    const struct kx_boot_blob *boot,
    const struct kx_hub_alloc_desc *alloc,
    const char *first_client_name,
    uint32_t *out_first_client_id,
    int32_t *out_err);

static inline int kx_atomic_inc_not_zero(volatile int32_t *ptr)
{
    int32_t cur = kx_atomic_load_acq(ptr);
    while (cur > 0) {
        if (kx_atomic_cmpxchg(ptr, &cur, cur + 1))
            return 1;
    }
    return 0;
}

static inline void kx_raw_spin_lock(kx_spinlock_t *l)
{
    uint32_t expected = 0;
    while (!__atomic_compare_exchange_n(&l->locked, &expected, 1, 1,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        expected = 0;
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
    }
}

static inline void kx_raw_spin_unlock(kx_spinlock_t *l)
{
    __atomic_store_n(&l->locked, 0, __ATOMIC_RELEASE);
}

#endif
