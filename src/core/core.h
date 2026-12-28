#ifndef KERNEX_CORE_H
#define KERNEX_CORE_H

#include "proto.h"

#if !defined(KX_HOST_TEST)
#pragma GCC visibility push(hidden)
#endif

#define kx_atomic_load_acq(ptr)       __atomic_load_n((ptr), __ATOMIC_ACQUIRE)
#define kx_atomic_load_rlx(ptr)       __atomic_load_n((ptr), __ATOMIC_RELAXED)
#define kx_atomic_store_rel(ptr, val) __atomic_store_n((ptr), (val), __ATOMIC_RELEASE)
#define kx_atomic_add_fetch(ptr, val) __atomic_add_fetch((ptr), (val), __ATOMIC_ACQ_REL)
#define kx_atomic_sub_fetch(ptr, val) __atomic_sub_fetch((ptr), (val), __ATOMIC_ACQ_REL)
#define kx_atomic_cmpxchg(ptr, exp, des)                                                           \
	__atomic_compare_exchange_n((ptr), (exp), (des), 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)

static inline int kx_atomic_inc_not_zero(volatile int32_t *ptr) {
	int32_t cur = kx_atomic_load_acq(ptr);
	while (cur > 0) {
		if (kx_atomic_cmpxchg(ptr, &cur, cur + 1))
			return 1;
	}
	return 0;
}

static inline void kx_raw_spin_lock(kx_spinlock_t *l) {
	uint32_t expected = 0;
	while (!__atomic_compare_exchange_n(
		&l->locked, &expected, 1, 1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
		expected = 0;
#if defined(__aarch64__)
		__asm__ volatile("yield" ::: "memory");
#endif
	}
}

static inline void kx_raw_spin_unlock(kx_spinlock_t *l) {
	__atomic_store_n(&l->locked, 0, __ATOMIC_RELEASE);
}

typedef uint64_t (*kfn_kallsyms_lookup_t)(const char *name);
typedef int (*kfn_kallsyms_on_each_t)(
	int (*fn)(void *, const char *, void *, uint64_t), void *data);
typedef void *(*kfn_module_alloc_t)(uint64_t size);
typedef void *(*kfn_execmem_alloc_t)(uint32_t type, uint64_t size);
typedef void (*kfn_vfree_t)(const void *addr);
typedef void (*kfn_execmem_free_t)(void *addr);
typedef int (*kfn_set_memory_t)(uint64_t addr, int numpages);
typedef int (*kfn_aarch64_patch_text_t)(void *addrs[], uint32_t insns[], int cnt);
typedef int (*kfn_aarch64_patch_nosync_t)(void *addr, uint32_t insn);
typedef int (*kfn_kallsyms_size_off_t)(uint64_t addr, uint64_t *symbolsize, uint64_t *offset);
typedef void (*kfn_msleep_t)(uint32_t msecs);
typedef void (*kfn_synchronize_rcu_t)(void);
typedef void *(*kfn_kmalloc_t)(uint64_t size, uint32_t gfp);
typedef void (*kfn_kfree_t)(const void *ptr);
typedef void *(*kfn_vmalloc_t)(uint64_t size);
typedef uint64_t (*kfn_copy_from_user_t)(void *to, const void *from, uint64_t n);
typedef uint64_t (*kfn_copy_to_user_t)(void *to, const void *from, uint64_t n);
typedef int64_t (*kfn_copy_from_user_nofault_t)(void *dst, const void *src, uint64_t size);
typedef uint64_t (*kfn_ktime_get_ns_t)(void);
typedef int (*kfn_printk_t)(const char *fmt, ...);

struct kx_kern_offsets {
	int32_t task_pid;           /* task_struct->pid */
	int32_t task_tgid;          /* task_struct->tgid */
	int32_t task_cred;          /* task_struct->cred */
	int32_t cred_uid;           /* cred->uid (kuid_t) */
	int32_t cred_euid;          /* cred->euid */
	int32_t cred_cap_effective; /* cred->cap_effective (kernel_cap_t, 8B) */
	int32_t valid;
};

struct kx_ksyms {
	kfn_kallsyms_lookup_t kallsyms_lookup_name;
	kfn_kallsyms_on_each_t kallsyms_on_each_symbol;
	kfn_module_alloc_t module_alloc;
	kfn_execmem_alloc_t execmem_alloc;
	kfn_vfree_t vfree;
	kfn_execmem_free_t execmem_free;
	kfn_set_memory_t set_memory_x;
	kfn_set_memory_t set_memory_ro;
	kfn_set_memory_t set_memory_rw;
	kfn_aarch64_patch_text_t aarch64_insn_patch_text;
	kfn_aarch64_patch_nosync_t aarch64_insn_patch_text_nosync;
	kfn_kallsyms_size_off_t kallsyms_lookup_size_offset;
	kfn_msleep_t msleep;
	kfn_synchronize_rcu_t synchronize_rcu;
	kfn_kmalloc_t kmalloc;
	kfn_kfree_t kfree;
	kfn_vmalloc_t vmalloc;
	kfn_copy_from_user_t raw_copy_from_user;
	kfn_copy_to_user_t raw_copy_to_user;
	kfn_copy_from_user_nofault_t copy_from_user_nofault;
	kfn_ktime_get_ns_t ktime_get_ns;
	kfn_printk_t printk;
	uint64_t prctl_addr;
	uint64_t start_btf;
	uint64_t stop_btf;
};

struct kx_hub_state {
	struct kx_api api;
	struct kx_ksyms ksyms;
	struct kx_kern_offsets offs;
	struct kx_hub_alloc_desc alloc;
	uint32_t kernel_version;
	uint32_t page_size;
	volatile int32_t refcount;
	uint64_t session_token;
};

extern struct kx_hub_state g_kx_hub;

void *kx_memcpy(void *dst, const void *src, size_t n);
void *kx_memset(void *dst, int c, size_t n);
int kx_memcmp(const void *a, const void *b, size_t n);
size_t kx_strlen(const char *s);
int kx_strcmp(const char *a, const char *b);
int kx_strncmp(const char *a, const char *b, size_t n);
size_t kx_strlcpy(char *dst, const char *src, size_t size);

void kx_spin_lock_irqsave_impl(kx_spinlock_t *lock, uint64_t *irq_flags);
void kx_spin_unlock_irqrestore_impl(kx_spinlock_t *lock, uint64_t irq_flags);
void kx_flush_icache_range(uint64_t start, uint64_t end);
uint64_t kx_get_current_task(void);
uint64_t kx_read_cntvct(void);
uint64_t kx_generate_token(uint64_t seed);

void kx_kabi_resolve_syms(const struct kx_boot_blob *boot);
void kx_kabi_init_offsets(void);
void *kx_alloc_exec_mem(uint64_t size, uint32_t *out_kind);
void kx_free_exec_mem(void *ptr, uint32_t kind);
int kx_set_mem_rw(uint64_t addr, uint64_t size);
int kx_set_mem_rx(uint64_t addr, uint64_t size);

uint32_t kx_kutil_current_uid(void);
int32_t kx_kutil_current_tid(void);
int32_t kx_kutil_current_tgid(void);
uint64_t kx_kutil_time_ns(void);
int32_t kx_kutil_auth_check(uint32_t req_flags);
int64_t kx_kutil_copy_from_user(void *dst, const void *usrc, uint64_t len);
int64_t kx_kutil_copy_to_user(void *udst, const void *src, uint64_t len);
int64_t kx_kutil_copy_from_user_nofault(void *dst, const void *usrc, uint64_t len);
void *kx_kutil_alloc(uint64_t size, uint32_t flags);
void kx_kutil_free(void *ptr, uint32_t flags);
const char *kx_kutil_prepend_level(uint32_t level, const char *fmt, char *buf, size_t cap);
void kx_kutil_log_raw(uint32_t level, const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2,
	uint64_t a3, uint64_t a4, uint64_t a5);
void kx_kutil_log(uint32_t level, const char *fmt, ...);

uint64_t kx_kallsyms_lookup(const char *name);
uint64_t kx_kallsyms_lookup_fuzzy(const char *base_name);

int32_t kx_btf_init_buf(const void *btf_data, uint64_t btf_len);
void kx_btf_reset(void);
int32_t kx_btf_available_impl(void);
int32_t kx_btf_struct_size_impl(const char *struct_name);
int32_t kx_btf_member_offset_impl(const char *struct_name, const char *member_name);
int32_t kx_btf_member_info_impl(
	const char *struct_name, const char *member_name, struct kx_btf_member_info *out);
int32_t kx_btf_func_info_impl(const char *func_name, struct kx_btf_func_info *out);
int32_t kx_btf_enum_value_impl(const char *enum_name, const char *item_name, int64_t *out_val);

int32_t kx_hook_subsystem_init(void);
void kx_hook_subsystem_fini(void);
int32_t kx_hook_has_blocked_inflight(void);
int32_t kx_hook_add_impl(uint32_t client_id, uint64_t target_addr, kx_hook_cb_t before,
	kx_hook_cb_t after, void *udata, uint64_t *out_handle);
int32_t kx_hook_add_ex_impl(
	uint32_t client_id, const struct kx_hook_cfg *cfg, uint64_t *out_handle);
int32_t kx_hook_set_enabled_impl(uint32_t client_id, uint64_t handle, int32_t enabled);
int32_t kx_hook_replace_impl(uint32_t client_id, uint64_t target_addr, void *replace_fn,
	uint64_t *out_origin, uint64_t *out_handle);
int32_t kx_hook_del_impl(uint32_t client_id, uint64_t handle);
int32_t kx_hook_del_by_addr_impl(
	uint32_t client_id, uint64_t target_addr, kx_hook_cb_t before, kx_hook_cb_t after);
uint32_t kx_hook_reclaim_client(uint32_t client_id);
void kx_hook_fill_stats(struct kx_status_snapshot *snap);
uint32_t kx_hook_count_client(uint32_t client_id);

int32_t kx_rpc_subsystem_init(void);
void kx_rpc_subsystem_fini(void);
int32_t kx_rpc_register_impl(
	uint32_t client_id, uint32_t option_magic, kx_rpc_handler_t handler, void *ctx);
int32_t kx_rpc_unregister_impl(uint32_t client_id, uint32_t option_magic);
uint32_t kx_rpc_reclaim_client(uint32_t client_id);
uint32_t kx_rpc_count_total(void);
uint32_t kx_rpc_count_client(uint32_t client_id);
int64_t kx_rpc_dispatch_prctl(uint64_t option, uint64_t arg2, uint64_t arg3, uint64_t arg4,
	uint64_t arg5, int *out_handled);

void kx_client_subsystem_init(void);
int32_t kx_client_attach_impl(const char *name, uint16_t abi_major, uint16_t abi_minor,
	uint64_t token, uint32_t *out_client_id);
int32_t kx_client_attach_internal(
	const char *name, uint16_t abi_major, uint16_t abi_minor, uint32_t *out_client_id);
int32_t kx_client_attach_first(
	const char *name, uint16_t abi_major, uint16_t abi_minor, uint32_t *out_client_id);
int32_t kx_client_detach_impl(uint32_t client_id, struct kx_hub_teardown_info *out_teardown);
int32_t kx_query_status_impl(struct kx_status_snapshot *out_status);
void kx_hub_fill_discover_reply(struct kx_discover_reply *out);
void kx_hub_teardown_all(void);

#ifndef KX_HOST_TEST
void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
void *memmove(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
#endif

#define KX_CLIENT_ID_HUB 0U

#if !defined(KX_HOST_TEST)
#pragma GCC visibility pop
#endif

#endif
