#ifndef KERNEX_H
#define KERNEX_H

#define KX_ABI_MAJOR 1
#define KX_ABI_MINOR 0

#ifndef __ASSEMBLER__

#if defined(__STDC_HOSTED__) && __STDC_HOSTED__ == 1 && !defined(KX_FREESTANDING)
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#else
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef unsigned long uintptr_t;
typedef long intptr_t;
typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned long ptrdiff_t;
#ifndef __cplusplus
#if !defined(__bool_true_false_are_defined)
typedef _Bool bool;
#define true                          1
#define false                         0
#define __bool_true_false_are_defined 1
#endif
#endif
#ifndef NULL
#define NULL ((void *)0)
#endif
#endif

/* Return codes: APIs return KX_OK (0) on success or negative -KX_E* on failure. */
#define KX_OK         0
#define KX_EPERM      1
#define KX_ENOENT     2
#define KX_EIO        5
#define KX_ENOEXEC    8
#define KX_EAGAIN     11
#define KX_ENOMEM     12
#define KX_EACCES     13
#define KX_EFAULT     14
#define KX_EBUSY      16
#define KX_EEXIST     17
#define KX_ENODEV     19
#define KX_EINVAL     22
#define KX_ENOSPC     28
#define KX_ERANGE     34
#define KX_ENOSYS     38
#define KX_EPROTO     71
#define KX_EOPNOTSUPP 95

typedef struct {
	volatile uint32_t locked;
} kx_spinlock_t;

#define KX_SPINLOCK_INIT {0}

#define KX_AUTH_ROOT           (1U << 0)
#define KX_AUTH_CAP_SYS_PTRACE (1U << 1)
#define KX_AUTH_CAP_SYS_ADMIN  (1U << 2)

#define KX_LOG_ERR   3U
#define KX_LOG_WARN  4U
#define KX_LOG_INFO  6U
#define KX_LOG_DEBUG 7U

#define KX_ALLOC_KERNEL  (0U)
#define KX_ALLOC_ATOMIC  (1U << 0)
#define KX_ALLOC_VMALLOC (1U << 1)
#define KX_ALLOC_ZERO    (1U << 2)

#define KX_HOOK_F_NO_REENTER  (1U << 0)
#define KX_HOOK_F_DISABLED    (1U << 1)
#define KX_HOOK_F_NO_FOLLOW_B (1U << 2)
#define KX_HOOK_F_SKIP_CHAIN  (1U << 3)

struct kx_pt_regs {
	uint64_t regs[31]; /* x0..x30 (x0..x5 hold syscall args 0..5) */
	uint64_t sp;       /* EL0/EL1 stack pointer */
	uint64_t pc;       /* Program counter */
	uint64_t pstate;   /* Processor state (SPSR) */
	uint64_t orig_x0;  /* Original x0 before syscall return */
	int32_t syscallno; /* Syscall number (w8) */
	uint32_t unused2;
	uint64_t sdei_ttbr1;
	uint64_t pmr_save;
	uint64_t stackframe[2];
	uint64_t lockdep_hardirqs;
	uint64_t exit_rcu;
};

struct kx_hook_args {
	uint64_t arg[12];    /* arg[0..7]=x0..x7; arg[8..11]=caller stack args */
	uint64_t x8;         /* Indirect result location register (structs > 16B) */
	uint64_t lr;         /* Original caller return address (x30) */
	uint64_t ret;        /* x0 return value */
	uint64_t ret1;       /* x1 return value (for 128-bit returns) */
	uint64_t origin;     /* Relocated original function entry point */
	uint64_t local[8];   /* Per-client, per-invocation local storage */
	int32_t skip_origin; /* Non-zero: skip default original call */
	uint32_t flags;      /* Runtime flags (e.g. KX_HOOK_F_SKIP_CHAIN) */
	void *udata;         /* Registered client context pointer */
};

typedef void (*kx_hook_cb_t)(struct kx_hook_args *args);

struct kx_hook_cfg {
	uint64_t target_addr;
	kx_hook_cb_t before;
	kx_hook_cb_t after;
	void *udata;
	int32_t priority; /* Lower runs earlier in before & later in after */
	uint32_t flags;   /* KX_HOOK_F_* */
};

typedef int64_t (*kx_rpc_handler_t)(
	uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, void *ctx);

struct kx_btf_member_info {
	uint32_t offset_bits;
	uint32_t offset_bytes;
	uint32_t bitfield_size;
	uint32_t type_id;
	uint32_t type_size;
	uint32_t kind;
};

struct kx_btf_func_info {
	uint32_t func_id;
	uint32_t proto_id;
	uint32_t ret_type_id;
	uint32_t vlen;
	uint32_t linkage;
	uint32_t reserved;
};

#if defined(KX_FREESTANDING) || defined(KX_KERNEL)

/* Opaque handle representing the current loaded module inside kx_hub. */
struct kx_client;

typedef int (*kx_client_init_fn_t)(struct kx_client *ctx);
typedef void (*kx_client_exit_fn_t)(struct kx_client *ctx);

extern const char __kx_mod_name[];
extern const kx_client_init_fn_t __kx_mod_init;
extern const kx_client_exit_fn_t __kx_mod_exit;

#define KX_NAME(_name)                                                                             \
	const char __kx_mod_name[] = (_name);                                                      \
	static const char __kx_modinfo_name[] __attribute__((used, section(".modinfo"))) =         \
		"name=" _name

#define KX_VERSION(_ver)                                                                           \
	static const char __kx_modinfo_ver[] __attribute__((used, section(".modinfo"))) =          \
		"version=" _ver

#define KX_LICENSE(_lic)                                                                           \
	static const char __kx_modinfo_license[] __attribute__((used, section(".modinfo"))) =      \
		"license=" _lic

#define KX_AUTHOR(_author)                                                                         \
	static const char __kx_modinfo_author[] __attribute__((used, section(".modinfo"))) =       \
		"author=" _author

#define KX_DESCRIPTION(_desc)                                                                      \
	static const char __kx_modinfo_desc[] __attribute__((used, section(".modinfo"))) =         \
		"description=" _desc

/*
 * Kernel module entrypoints: KX_NAME and KX_INIT are required; KX_EXIT is optional
 * (all owned hooks and RPC handlers are auto-reclaimed on module unload).
 */
#define KX_INIT(_init_fn) const kx_client_init_fn_t __kx_mod_init = (_init_fn)
#define KX_EXIT(_exit_fn) const kx_client_exit_fn_t __kx_mod_exit = (_exit_fn)

/*
 * Marks a callback in KCFI_SOURCES: preserves its 4-byte KCFI callee hash preamble
 * while suppressing KCFI caller checks (brk #0x8xxx) on indirect calls inside the body.
 */
#define KX_KCFI_CALLBACK __attribute__((no_sanitize("kcfi")))

/*
 * Fallback macro for registering a KCFI callback's dual hashes (default + normalize-integers)
 * in .kx_cfi_alt when automatic extraction via KCFI_SOURCES is unavailable or for static callbacks.
 */
#define KX_CFI_ALT_ENTRY(_fn, _def_hash, _norm_hash)                                               \
	static const struct {                                                                      \
		uint64_t func_addr;                                                                \
		uint32_t default_hash;                                                             \
		uint32_t norm_hash;                                                                \
	} __kx_cfi_alt_##_fn __attribute__((used, aligned(8), section(".kx_cfi_alt"))) = {         \
		(uint64_t)(uintptr_t)(_fn),                                                        \
		(uint32_t)(_def_hash),                                                             \
		(uint32_t)(_norm_hash),                                                            \
	}

/* Extracts struct kx_pt_regs * from an ARM64 __arm64_sys_* hook callback's args. */
static inline struct kx_pt_regs *kx_syscall_regs(struct kx_hook_args *args) {
	return (struct kx_pt_regs *)(uintptr_t)args->arg[0];
}

/* Client identity accessors; return 0 or NULL if c is NULL. */
uint32_t kx_client_id(struct kx_client *c);
const char *kx_client_name(struct kx_client *c);

/*
 * Multi-client inline hook chain.
 * - before/after: at least one must be non-NULL; udata and out_handle may be NULL.
 * - Callbacks run in target function context (do not sleep in atomic/IRQ targets).
 * - Owned handles are auto-reclaimed on module exit.
 * - Returns KX_OK, -KX_EINVAL, -KX_ENOENT, -KX_ENOSPC, or -KX_EBUSY.
 */
int32_t kx_hook_add(struct kx_client *c, uint64_t target_addr, kx_hook_cb_t before,
	kx_hook_cb_t after, void *udata, uint64_t *out_handle);
int32_t kx_hook_add_sym(struct kx_client *c, const char *sym_name, kx_hook_cb_t before,
	kx_hook_cb_t after, void *udata, uint64_t *out_handle);
int32_t kx_hook_add_ex(struct kx_client *c, const struct kx_hook_cfg *cfg, uint64_t *out_handle);
int32_t kx_hook_set_enabled(struct kx_client *c, uint64_t handle, int32_t enabled);
int32_t kx_hook_replace(struct kx_client *c, uint64_t target_addr, void *replace_fn,
	uint64_t *out_origin, uint64_t *out_handle);
int32_t kx_hook_del(struct kx_client *c, uint64_t handle);

/*
 * Unified prctl RPC multiplexer.
 * - handler must be non-NULL; ctx may be NULL. Duplicate option_magic returns -KX_EEXIST.
 * - Handler runs in prctl syscall context; kx_auth_check(c, 0) checks root or CAP_SYS_PTRACE.
 * - Registered handlers are auto-unregistered on module exit.
 */
int32_t kx_rpc_register(
	struct kx_client *c, uint32_t option_magic, kx_rpc_handler_t handler, void *ctx);
int32_t kx_rpc_unregister(struct kx_client *c, uint32_t option_magic);
int32_t kx_auth_check(struct kx_client *c, uint32_t req_flags);

/* Shared BTF engine. Returns -KX_ENODEV if BTF is unavailable, -KX_ENOENT if missing. */
int32_t kx_btf_available(struct kx_client *c);
int32_t kx_btf_struct_size(struct kx_client *c, const char *struct_name);
int32_t kx_btf_member_offset(struct kx_client *c, const char *struct_name, const char *member_name);
int32_t kx_btf_member_info(struct kx_client *c, const char *struct_name, const char *member_name,
	struct kx_btf_member_info *out);
int32_t kx_btf_func_info(struct kx_client *c, const char *func_name, struct kx_btf_func_info *out);
int32_t kx_btf_enum_value(
	struct kx_client *c, const char *enum_name, const char *item_name, int64_t *out_val);

/*
 * Kernel primitives for hook callbacks.
 * - kx_lookup() returns 0 if symbol is not found.
 * - kx_copy_* return 0 on success or -KX_EFAULT/-KX_ENOSYS.
 * - kx_alloc() returns caller-owned buffer or NULL on failure/size==0; kx_free(c, NULL, ...) is
 * safe.
 * - kx_log() supports up to 6 format arguments.
 */
uint64_t kx_lookup(struct kx_client *c, const char *sym);
uint32_t kx_kernel_version(struct kx_client *c);
uint32_t kx_current_uid(struct kx_client *c);
int32_t kx_current_tid(struct kx_client *c);
int32_t kx_current_tgid(struct kx_client *c);
uint64_t kx_time_ns(struct kx_client *c);
int64_t kx_copy_from_user(struct kx_client *c, void *dst, const void *usrc, uint64_t len);
int64_t kx_copy_to_user(struct kx_client *c, void *udst, const void *src, uint64_t len);
int64_t kx_copy_from_user_nofault(struct kx_client *c, void *dst, const void *usrc, uint64_t len);
void *kx_alloc(struct kx_client *c, uint64_t size, uint32_t flags);
void kx_free(struct kx_client *c, void *ptr, uint32_t flags);
void kx_spin_lock_irqsave(struct kx_client *c, kx_spinlock_t *lock, uint64_t *irq_flags);
void kx_spin_unlock_irqrestore(struct kx_client *c, kx_spinlock_t *lock, uint64_t irq_flags);
void kx_log(struct kx_client *c, uint32_t level, const char *fmt, ...);

#else

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*kx_app_main_fn_t)(int argc, char **argv);
typedef void (*kx_app_exit_fn_t)(void);

extern const kx_app_main_fn_t __kx_app_main;
extern const kx_app_exit_fn_t __kx_app_exit;

/*
 * Optional userspace entrypoints for single-binary mode:
 * - KX_APP_MAIN: called after module load (or attach if already loaded); omit for pure-module mode.
 * - KX_APP_EXIT: paired with KX_APP_MAIN; guaranteed to run at most once whenever KX_APP_MAIN was
 *   entered (including --kx-keep and already-loaded -EEXIST runs), independently of module unload.
 *   May run from SIGINT/SIGTERM handlers if terminated by signal.
 */
#define KX_APP_MAIN(_fn) const kx_app_main_fn_t __kx_app_main = (_fn)
#define KX_APP_EXIT(_fn) const kx_app_exit_fn_t __kx_app_exit = (_fn)

/* Returns static non-NULL embedded module name owned by runtime. */
const char *kx_app_module_name(void);
/* Invokes registered kernel RPC handler via prctl; returns handler value or negative -errno. */
int64_t kx_rpc_call(
	uint32_t option_magic, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5);
/* Prints live kx_hub status to stdout; returns 0 on success or negative -errno if unavailable. */
int kx_user_print_status(int concise);

#ifdef __cplusplus
}
#endif

#endif

#endif

#endif
