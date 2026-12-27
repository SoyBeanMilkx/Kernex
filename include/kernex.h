#ifndef KERNEX_H
#define KERNEX_H

#if defined(__STDC_HOSTED__) && __STDC_HOSTED__ == 1 && !defined(KX_FREESTANDING)
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#else
typedef signed char        int8_t;
typedef short              int16_t;
typedef int                int32_t;
typedef long long          int64_t;
typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
typedef unsigned long      uintptr_t;
typedef long               intptr_t;
typedef unsigned long      size_t;
typedef long               ssize_t;
typedef unsigned long      ptrdiff_t;
#ifndef __cplusplus
#if !defined(__bool_true_false_are_defined)
typedef _Bool bool;
#define true  1
#define false 0
#define __bool_true_false_are_defined 1
#endif
#endif
#ifndef NULL
#define NULL ((void *)0)
#endif
#endif

#define KX_OK           0
#define KX_EPERM        1
#define KX_ENOENT       2
#define KX_EIO          5
#define KX_ENOEXEC      8
#define KX_EAGAIN       11
#define KX_ENOMEM       12
#define KX_EACCES       13
#define KX_EFAULT       14
#define KX_EBUSY        16
#define KX_EEXIST       17
#define KX_ENODEV       19
#define KX_EINVAL       22
#define KX_ENOSPC       28
#define KX_ERANGE       34
#define KX_ENOSYS       38
#define KX_EPROTO       71
#define KX_EOPNOTSUPP   95

#define KX_ARRAY_SIZE(a)    (sizeof(a) / sizeof((a)[0]))
#define KX_ALIGN_UP(x, a)   (((x) + ((a) - 1)) & ~((a) - 1))
#define KX_ALIGN_DOWN(x, a) ((x) & ~((a) - 1))
#define KX_MIN(a, b)        ((a) < (b) ? (a) : (b))

#define KX_LIKELY(x)   __builtin_expect(!!(x), 1)
#define KX_UNLIKELY(x) __builtin_expect(!!(x), 0)

#define KX_SECTION(s)  __attribute__((section(s)))
#define KX_USED        __attribute__((used))
#define KX_ALIGNED(n)  __attribute__((aligned(n)))
#define KX_WEAK        __attribute__((weak))

#define kx_atomic_load_acq(ptr)          __atomic_load_n((ptr), __ATOMIC_ACQUIRE)
#define kx_atomic_load_rlx(ptr)          __atomic_load_n((ptr), __ATOMIC_RELAXED)
#define kx_atomic_store_rel(ptr, val)    __atomic_store_n((ptr), (val), __ATOMIC_RELEASE)
#define kx_atomic_add_fetch(ptr, val)    __atomic_add_fetch((ptr), (val), __ATOMIC_ACQ_REL)
#define kx_atomic_sub_fetch(ptr, val)    __atomic_sub_fetch((ptr), (val), __ATOMIC_ACQ_REL)
#define kx_atomic_cmpxchg(ptr, exp, des) \
    __atomic_compare_exchange_n((ptr), (exp), (des), 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)

typedef struct {
    volatile uint32_t locked;
} kx_spinlock_t;

#define KX_SPINLOCK_INIT { 0 }

#define KX_API_MAGIC        0x58454E52454B584BULL
#define KX_ABI_MAJOR        1U
#define KX_ABI_MINOR        0U

#define KX_MAX_CLIENTS      32U
#define KX_MAX_CLIENT_NAME  32U
#define KX_MAX_HOOK_SLOTS   128U
#define KX_MAX_HWBP_BRP     16U
#define KX_MAX_HWBP_WRP     16U

#define KX_AUTH_ROOT            (1U << 0)
#define KX_AUTH_CAP_SYS_PTRACE  (1U << 1)
#define KX_AUTH_CAP_SYS_ADMIN   (1U << 2)

#define KX_LOG_ERR   3U
#define KX_LOG_WARN  4U
#define KX_LOG_INFO  6U
#define KX_LOG_DEBUG 7U

#define KX_ALLOC_KERNEL   (0U)
#define KX_ALLOC_ATOMIC   (1U << 0)
#define KX_ALLOC_VMALLOC  (1U << 1)
#define KX_ALLOC_ZERO     (1U << 2)

#define KX_HOOK_F_NO_REENTER   (1U << 0)
#define KX_HOOK_F_DISABLED     (1U << 1)
#define KX_HOOK_F_NO_FOLLOW_B  (1U << 2)
#define KX_HOOK_F_SKIP_CHAIN   (1U << 3)

struct kx_pt_regs {
    uint64_t regs[31];      /* x0..x30 (x0..x5 hold syscall args 0..5) */
    uint64_t sp;            /* EL0/EL1 stack pointer */
    uint64_t pc;            /* Program counter */
    uint64_t pstate;        /* Processor state (SPSR) */
    uint64_t orig_x0;       /* Original x0 before syscall return */
    int32_t  syscallno;     /* Syscall number (w8) */
    uint32_t unused2;
    uint64_t sdei_ttbr1;
    uint64_t pmr_save;
    uint64_t stackframe[2];
    uint64_t lockdep_hardirqs;
    uint64_t exit_rcu;
};

struct kx_hook_args {
    uint64_t arg[12];       /* arg[0..7]=x0..x7; arg[8..11]=caller stack args */
    uint64_t x8;            /* Indirect result location register (structs > 16B) */
    uint64_t lr;            /* Original caller return address (x30) */
    uint64_t ret;           /* x0 return value */
    uint64_t ret1;          /* x1 return value (for 128-bit returns) */
    uint64_t origin;        /* Relocated original function entry point */
    uint64_t local[8];      /* Per-client, per-invocation local storage */
    int32_t  skip_origin;   /* Non-zero: skip default original call */
    uint32_t flags;         /* Runtime flags (e.g. KX_HOOK_F_SKIP_CHAIN) */
    void    *udata;         /* Registered client context pointer */
};

typedef void (*kx_hook_cb_t)(struct kx_hook_args *args);

struct kx_hook_cfg {
    uint64_t     target_addr;
    kx_hook_cb_t before;
    kx_hook_cb_t after;
    void        *udata;
    int32_t      priority;  /* Lower runs earlier in before & later in after */
    uint32_t     flags;     /* KX_HOOK_F_* */
};

#define KX_WP_READ         (1U << 0)
#define KX_WP_WRITE        (1U << 1)
#define KX_WP_RW           (KX_WP_READ | KX_WP_WRITE)
#define KX_HWBP_F_PER_TID  (1U << 0)

struct kx_hwbp_event {
    uint64_t handle;
    uint64_t addr;          /* Breakpoint VA or watchpoint FAR */
    uint64_t pc;            /* Faulting EL0 PC */
    uint64_t           esr;           /* Raw ESR_EL1 */
    struct kx_pt_regs *pt_regs;       /* Kernel pt_regs pointer */
    int32_t            tgid;
    int32_t  tid;
    uint32_t slot;          /* Physical BRP or WRP index */
    uint32_t is_watchpoint; /* 0 = BRP, 1 = WRP, 2 = SingleStep */
    void    *udata;
};

typedef int32_t (*kx_hwbp_cb_t)(const struct kx_hwbp_event *ev);

struct kx_brp_cfg {
    uint64_t     mm;        /* Target mm_struct * (0 => match by tgid) */
    int32_t      tgid;      /* Target process tgid (0 => match by mm) */
    int32_t      tid;       /* Optional tid when KX_HWBP_F_PER_TID is set */
    uint64_t     va;        /* Userspace instruction VA (4-byte aligned) */
    uint32_t     flags;
    uint32_t     reserved;
    kx_hwbp_cb_t callback;
    void        *udata;
};

struct kx_wrp_cfg {
    uint64_t     mm;        /* Target mm_struct * (0 => match by tgid) */
    int32_t      tgid;      /* Target process tgid */
    int32_t      tid;       /* Optional tid when KX_HWBP_F_PER_TID is set */
    uint64_t     va;        /* Target watchpoint VA */
    uint32_t     len;       /* 1, 2, 4, 8 (or power-of-2 mask) */
    uint32_t     type;      /* KX_WP_READ / KX_WP_WRITE / KX_WP_RW */
    uint32_t     flags;
    uint32_t     reserved;
    kx_hwbp_cb_t callback;
    void        *udata;
};

struct kx_ss_cfg {
    uint64_t     mm;            /* Target mm_struct * (0 => match by tid only) */
    int32_t      tid;           /* Target thread tid */
    uint32_t     flags;
    uint32_t     mask_brp_bits; /* Physical BRP slots to temporarily mask */
    uint32_t     mask_wrp_bits; /* Physical WRP slots to temporarily mask */
    kx_hwbp_cb_t callback;
    void        *udata;
};

typedef int64_t (*kx_rpc_handler_t)(uint64_t arg2, uint64_t arg3,
                                    uint64_t arg4, uint64_t arg5,
                                    void *ctx);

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

struct kx_pgtable_info {
    uint64_t tcr_el1;
    uint64_t mair_el1;
    uint32_t page_size;
    uint32_t page_shift;
    uint32_t va_bits_user;
    uint32_t va_bits_kern;
    uint32_t levels_user;
    uint32_t levels_kern;
    uint32_t normal_mair_mask;
    uint32_t at_verified;
    uint64_t page_offset;
    uint64_t phys_offset;
};

struct kx_pte_result {
    uint64_t desc;
    uint64_t pte_addr;
    uint64_t phys_addr;
    uint32_t level;
    uint32_t is_block;
    uint32_t valid;
    uint32_t reserved;
};

struct kx_discover_reply {
    uint64_t magic;
    uint16_t abi_major;
    uint16_t abi_minor;
    uint32_t struct_size;
    uint64_t api_addr;
    uint64_t session_token;
    uint64_t hub_base;
    uint32_t hub_size;
    int32_t  refcount;
    uint32_t client_count;
    uint32_t hook_count;
    uint32_t brp_used;
    uint32_t brp_total;
    uint32_t wrp_used;
    uint32_t wrp_total;
    uint32_t rpc_count;
    uint32_t btf_ready;
};

struct kx_client_stat {
    uint32_t client_id;
    uint32_t hooks_owned;
    uint32_t brp_owned;
    uint32_t wrp_owned;
    uint32_t rpc_owned;
    uint32_t ss_owned;
    char     name[KX_MAX_CLIENT_NAME];
};

struct kx_hook_stat {
    uint64_t target_addr;
    uint32_t chain_len;
    uint32_t inflight;
    uint32_t patch_len;
    uint32_t reserved;
};

struct kx_hwbp_slot_stat {
    uint32_t slot;
    uint32_t client_id;
    uint32_t is_watchpoint;
    uint32_t type_or_len;
    int32_t  tgid;
    int32_t  tid;
    uint64_t va;
};

struct kx_status_snapshot {
    struct kx_discover_reply summary;
    uint32_t num_clients;
    uint32_t num_hooks;
    uint32_t num_hwbp_slots;
    uint32_t reserved;
    struct kx_client_stat    clients[KX_MAX_CLIENTS];
    struct kx_hook_stat      hooks[KX_MAX_HOOK_SLOTS];
    struct kx_hwbp_slot_stat hwbp_slots[KX_MAX_HWBP_BRP + KX_MAX_HWBP_WRP];
};

struct kx_hub_teardown_info;

struct kx_api {
    /* Header */
    uint64_t magic;
    uint16_t abi_major;
    uint16_t abi_minor;
    uint32_t struct_size;
    uint64_t session_token;
    uint64_t hub_base;
    uint32_t hub_size;
    uint32_t reserved0;

    /* Client lifecycle & introspection */
    int32_t (*client_attach)(const char *name, uint16_t abi_major,
                             uint16_t abi_minor, uint64_t token,
                             uint32_t *out_client_id);
    int32_t (*client_detach)(uint32_t client_id,
                             struct kx_hub_teardown_info *out_teardown);
    int32_t (*query_status)(struct kx_status_snapshot *out_status);

    /* Multi-client inline hook chain */
    int32_t (*hook_add)(uint32_t client_id, uint64_t target_addr,
                        kx_hook_cb_t before, kx_hook_cb_t after,
                        void *udata, uint64_t *out_handle);
    int32_t (*hook_del)(uint32_t client_id, uint64_t handle);
    int32_t (*hook_del_by_addr)(uint32_t client_id, uint64_t target_addr,
                                kx_hook_cb_t before, kx_hook_cb_t after);
    int32_t (*hook_add_ex)(uint32_t client_id, const struct kx_hook_cfg *cfg,
                           uint64_t *out_handle);
    int32_t (*hook_set_enabled)(uint32_t client_id, uint64_t handle, int32_t enabled);
    int32_t (*hook_replace)(uint32_t client_id, uint64_t target_addr,
                            void *replace_fn, uint64_t *out_origin,
                            uint64_t *out_handle);

    /* HWBP / Watchpoint / Single-step arbiter */
    int32_t (*hwbp_caps)(uint32_t *out_brp_count, uint32_t *out_wrp_count);
    void    (*hwbp_probe_cpu)(void);
    int32_t (*brp_alloc)(uint32_t client_id, const struct kx_brp_cfg *cfg,
                         uint64_t *out_handle);
    int32_t (*brp_free)(uint32_t client_id, uint64_t handle);
    int32_t (*wrp_alloc)(uint32_t client_id, const struct kx_wrp_cfg *cfg,
                         uint64_t *out_handle);
    int32_t (*wrp_free)(uint32_t client_id, uint64_t handle);
    int32_t (*ss_enable)(uint32_t client_id, const struct kx_ss_cfg *cfg,
                         uint64_t *out_handle);
    int32_t (*ss_disable)(uint32_t client_id, uint64_t handle);

    /* Unified prctl RPC multiplexer */
    int32_t (*rpc_register)(uint32_t client_id, uint32_t option_magic,
                            kx_rpc_handler_t handler, void *ctx);
    int32_t (*rpc_unregister)(uint32_t client_id, uint32_t option_magic);
    int32_t (*auth_check)(uint32_t req_flags);

    /* Shared kernel probing & primitives */
    uint64_t (*lookup)(const char *name);
    uint32_t (*kernel_version)(void);
    uint32_t (*current_uid)(void);
    int32_t  (*current_tid)(void);
    int32_t  (*current_tgid)(void);
    uint64_t (*time_ns)(void);

    /* Shared BTF engine */
    int32_t (*btf_available)(void);
    int32_t (*btf_struct_size)(const char *struct_name);
    int32_t (*btf_member_offset)(const char *struct_name, const char *member_name);
    int32_t (*btf_member_info)(const char *struct_name, const char *member_name,
                               struct kx_btf_member_info *out);
    int32_t (*btf_func_info)(const char *func_name, struct kx_btf_func_info *out);
    int32_t (*btf_enum_value)(const char *enum_name, const char *item_name,
                              int64_t *out_val);

    /* ARM64 page table & address translation */
    int32_t  (*pgtable_info)(struct kx_pgtable_info *out);
    int32_t  (*pgtable_entry)(uint64_t pgd_virt, uint64_t va,
                              struct kx_pte_result *out);
    uint64_t (*pgtable_phys)(uint64_t pgd_virt, uint64_t va);
    uint64_t (*virt_to_phys)(uint64_t va);
    uint64_t (*phys_to_virt)(uint64_t pa);

    /* Safe memory, user copy, sync, logging */
    int64_t (*copy_from_user)(void *dst, const void *usrc, uint64_t len);
    int64_t (*copy_to_user)(void *udst, const void *src, uint64_t len);
    int64_t (*copy_from_user_nofault)(void *dst, const void *usrc, uint64_t len);
    void   *(*alloc)(uint64_t size, uint32_t flags);
    void    (*free)(void *ptr, uint32_t flags);
    void    (*spin_lock_irqsave)(kx_spinlock_t *lock, uint64_t *irq_flags);
    void    (*spin_unlock_irqrestore)(kx_spinlock_t *lock, uint64_t irq_flags);
    void    (*log)(uint32_t level, const char *fmt, ...);
};

#if defined(KX_FREESTANDING) || defined(KX_KERNEL)

struct kx_client {
    const struct kx_api *api;
    uint32_t             client_id;
    uint32_t             flags;
    const char          *name;
};

typedef int  (*kx_client_init_fn_t)(struct kx_client *ctx);
typedef void (*kx_client_exit_fn_t)(struct kx_client *ctx);

extern const char                __kx_mod_name[];
extern const kx_client_init_fn_t __kx_mod_init;
extern const kx_client_exit_fn_t __kx_mod_exit;

#define KX_NAME(_name)                                                  \
    const char __kx_mod_name[] = (_name);                               \
    static const char __kx_modinfo_name[]                               \
        KX_USED KX_SECTION(".modinfo") = "name=" _name

#define KX_VERSION(_ver)                                                \
    static const char __kx_modinfo_ver[]                                \
        KX_USED KX_SECTION(".modinfo") = "version=" _ver

#define KX_LICENSE(_lic)                                                \
    static const char __kx_modinfo_license[]                            \
        KX_USED KX_SECTION(".modinfo") = "license=" _lic

#define KX_AUTHOR(_author)                                              \
    static const char __kx_modinfo_author[]                             \
        KX_USED KX_SECTION(".modinfo") = "author=" _author

#define KX_DESCRIPTION(_desc)                                           \
    static const char __kx_modinfo_desc[]                               \
        KX_USED KX_SECTION(".modinfo") = "description=" _desc

#define KX_INIT(_init_fn)                                               \
    const kx_client_init_fn_t __kx_mod_init = (_init_fn)

#define KX_EXIT(_exit_fn)                                               \
    const kx_client_exit_fn_t __kx_mod_exit = (_exit_fn)

typedef void (*kx_smp_call_fn_t)(void *udata);
typedef void (*kx_task_work_fn_t)(void *udata);
typedef int  (*kx_uprobe_fn_t)(struct kx_pt_regs *regs, void *udata);
typedef int  (*kx_uprobe_ret_fn_t)(uint64_t func_addr, struct kx_pt_regs *regs, void *udata);

struct kx_uprobe_handle;

int32_t kx_on_each_cpu(kx_smp_call_fn_t fn, void *udata, int wait);
int32_t kx_task_work_add(void *task_struct_ptr, kx_task_work_fn_t fn,
                         void *udata, int notify_mode);
int32_t kx_uprobe_register(void *inode_ptr, uint64_t offset,
                           kx_uprobe_fn_t handler,
                           kx_uprobe_ret_fn_t ret_handler,
                           void *udata,
                           struct kx_uprobe_handle **out_handle);
void    kx_uprobe_unregister(struct kx_uprobe_handle *handle);

static inline struct kx_pt_regs *kx_syscall_regs(struct kx_hook_args *args)
{
    return (struct kx_pt_regs *)(uintptr_t)args->arg[0];
}

static inline int32_t kx_hook_add(struct kx_client *c, uint64_t target_addr,
                                  kx_hook_cb_t before, kx_hook_cb_t after,
                                  void *udata, uint64_t *out_handle)
{
    return c->api->hook_add(c->client_id, target_addr, before, after,
                            udata, out_handle);
}

static inline int32_t kx_hook_add_ex(struct kx_client *c,
                                     const struct kx_hook_cfg *cfg,
                                     uint64_t *out_handle)
{
    return c->api->hook_add_ex(c->client_id, cfg, out_handle);
}

static inline int32_t kx_hook_add_sym(struct kx_client *c, const char *sym_name,
                                      kx_hook_cb_t before, kx_hook_cb_t after,
                                      void *udata, uint64_t *out_handle)
{
    uint64_t addr = c->api->lookup(sym_name);
    if (!addr)
        return -KX_ENOENT;
    return c->api->hook_add(c->client_id, addr, before, after, udata, out_handle);
}

static inline int32_t kx_hook_set_enabled(struct kx_client *c, uint64_t handle,
                                          int32_t enabled)
{
    return c->api->hook_set_enabled(c->client_id, handle, enabled);
}

static inline int32_t kx_hook_replace(struct kx_client *c, uint64_t target_addr,
                                      void *replace_fn, uint64_t *out_origin,
                                      uint64_t *out_handle)
{
    return c->api->hook_replace(c->client_id, target_addr, replace_fn,
                                out_origin, out_handle);
}

static inline int32_t kx_hook_del(struct kx_client *c, uint64_t handle)
{
    return c->api->hook_del(c->client_id, handle);
}

static inline int32_t kx_brp_alloc(struct kx_client *c,
                                   const struct kx_brp_cfg *cfg,
                                   uint64_t *out_handle)
{
    return c->api->brp_alloc(c->client_id, cfg, out_handle);
}

static inline int32_t kx_brp_free(struct kx_client *c, uint64_t handle)
{
    return c->api->brp_free(c->client_id, handle);
}

static inline int32_t kx_wrp_alloc(struct kx_client *c,
                                   const struct kx_wrp_cfg *cfg,
                                   uint64_t *out_handle)
{
    return c->api->wrp_alloc(c->client_id, cfg, out_handle);
}

static inline int32_t kx_wrp_free(struct kx_client *c, uint64_t handle)
{
    return c->api->wrp_free(c->client_id, handle);
}

static inline int32_t kx_ss_enable(struct kx_client *c,
                                   const struct kx_ss_cfg *cfg,
                                   uint64_t *out_handle)
{
    return c->api->ss_enable(c->client_id, cfg, out_handle);
}

static inline int32_t kx_ss_disable(struct kx_client *c, uint64_t handle)
{
    return c->api->ss_disable(c->client_id, handle);
}

static inline int32_t kx_rpc_register(struct kx_client *c, uint32_t magic,
                                      kx_rpc_handler_t handler, void *ctx)
{
    return c->api->rpc_register(c->client_id, magic, handler, ctx);
}

static inline int32_t kx_rpc_unregister(struct kx_client *c, uint32_t magic)
{
    return c->api->rpc_unregister(c->client_id, magic);
}

static inline uint64_t kx_lookup(struct kx_client *c, const char *sym)
{
    return c->api->lookup(sym);
}

#else

#ifdef __cplusplus
extern "C" {
#endif

typedef int  (*kx_app_main_fn_t)(int argc, char **argv);
typedef void (*kx_app_exit_fn_t)(void);

extern const kx_app_main_fn_t __kx_app_main;
extern const kx_app_exit_fn_t __kx_app_exit;

#define KX_APP_MAIN(_fn)  const kx_app_main_fn_t __kx_app_main = (_fn)
#define KX_APP_EXIT(_fn)  const kx_app_exit_fn_t __kx_app_exit = (_fn)

const char *kx_app_module_name(void);
int64_t     kx_rpc_call(uint32_t option_magic, uint64_t arg2, uint64_t arg3,
                        uint64_t arg4, uint64_t arg5);
int         kx_user_status(struct kx_status_snapshot *out);
int         kx_user_print_status(int concise);

#ifdef __cplusplus
}
#endif

#endif

#endif
