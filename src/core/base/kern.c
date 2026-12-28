#include "base.h"

#ifdef KX_HOST_TEST
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static uint32_t g_mock_uid = 0;
static int32_t g_mock_tid = 1001;
static int32_t g_mock_tgid = 1000;
static uint64_t g_mock_mm = 0xffff000010000000ULL;
static uint64_t g_mock_cap_eff = (1ULL << 19) | (1ULL << 21);

void kx_test_set_mock_task(uint32_t uid, int32_t tgid, int32_t tid, uint64_t mm, uint64_t cap_eff) {
	g_mock_uid = uid;
	g_mock_tgid = tgid;
	g_mock_tid = tid;
	g_mock_mm = mm;
	g_mock_cap_eff = cap_eff;
}
#endif

void kx_kutil_init_offsets(void) {
	struct kx_kern_offsets *o = &g_kx_hub.offs;
	kx_memset(o, 0, sizeof(*o));
	o->task_pid = -1;
	o->task_tgid = -1;
	o->task_mm = -1;
	o->task_active_mm = -1;
	o->task_cred = -1;
	o->task_real_cred = -1;
	o->task_stack = -1;
	o->pt_regs_size = -1;
	o->mm_pgd = -1;
	o->cred_uid = -1;
	o->cred_euid = -1;
	o->cred_cap_effective = -1;

	if (kx_btf_available_impl()) {
		o->task_pid = kx_btf_member_offset_impl("task_struct", "pid");
		o->task_tgid = kx_btf_member_offset_impl("task_struct", "tgid");
		o->task_mm = kx_btf_member_offset_impl("task_struct", "mm");
		o->task_active_mm = kx_btf_member_offset_impl("task_struct", "active_mm");
		o->task_cred = kx_btf_member_offset_impl("task_struct", "cred");
		o->task_real_cred = kx_btf_member_offset_impl("task_struct", "real_cred");
		o->task_stack = kx_btf_member_offset_impl("task_struct", "stack");
		o->pt_regs_size = kx_btf_struct_size_impl("pt_regs");
		o->mm_pgd = kx_btf_member_offset_impl("mm_struct", "pgd");
		o->cred_uid = kx_btf_member_offset_impl("cred", "uid");
		o->cred_euid = kx_btf_member_offset_impl("cred", "euid");
		o->cred_cap_effective = kx_btf_member_offset_impl("cred", "cap_effective");
		if (o->task_pid >= 0 && o->task_tgid >= 0 && o->task_cred >= 0 &&
			o->cred_uid >= 0) {
			o->valid = 1;
			return;
		}
	}

	if (o->cred_uid < 0)
		o->cred_uid = 4;
	if (o->cred_euid < 0)
		o->cred_euid = 20;
	if (o->cred_cap_effective < 0)
		o->cred_cap_effective = 56;
	o->valid = (o->task_pid >= 0 && o->task_tgid >= 0 && o->task_cred >= 0) ? 1 : 0;
}

uint32_t kx_kutil_current_uid(void) {
#ifdef KX_HOST_TEST
	return g_mock_uid;
#else
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_cred < 0 || g_kx_hub.offs.cred_uid < 0)
		return (uint32_t)-1;
	uint64_t cred =
		*(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_cred);
	if (!cred)
		return (uint32_t)-1;
	return *(const volatile uint32_t *)(uintptr_t)(cred + (uint64_t)g_kx_hub.offs.cred_uid);
#endif
}

int32_t kx_kutil_current_tid(void) {
#ifdef KX_HOST_TEST
	return g_mock_tid;
#else
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_pid < 0)
		return -1;
	return *(const volatile int32_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_pid);
#endif
}

int32_t kx_kutil_current_tgid(void) {
#ifdef KX_HOST_TEST
	return g_mock_tgid;
#else
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_tgid < 0)
		return -1;
	return *(const volatile int32_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_tgid);
#endif
}

uint64_t kx_kutil_current_mm(void) {
#ifdef KX_HOST_TEST
	return g_mock_mm;
#else
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_mm < 0)
		return 0;
	return *(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_mm);
#endif
}

uint64_t kx_kutil_time_ns(void) {
#ifndef KX_HOST_TEST
	if (g_kx_hub.ksyms.ktime_get_ns)
		return g_kx_hub.ksyms.ktime_get_ns();
#endif
	return kx_read_cntvct();
}

int32_t kx_kutil_auth_check(uint32_t req_flags) {
	uint32_t uid = kx_kutil_current_uid();
	uint64_t cap_eff = 0;

#ifdef KX_HOST_TEST
	cap_eff = g_mock_cap_eff;
#else
	uint64_t task = kx_get_current_task();
	if (task && g_kx_hub.offs.task_cred >= 0 && g_kx_hub.offs.cred_cap_effective >= 0) {
		uint64_t cred =
			*(const volatile uint64_t *)(uintptr_t)(task +
								(uint64_t)g_kx_hub.offs.task_cred);
		if (cred)
			cap_eff = *(const volatile uint64_t
					*)(uintptr_t)(cred +
						      (uint64_t)g_kx_hub.offs.cred_cap_effective);
	}
#endif

	if (req_flags == 0)
		req_flags = KX_AUTH_ROOT | KX_AUTH_CAP_SYS_PTRACE;

	if ((req_flags & KX_AUTH_ROOT) && uid == 0)
		return KX_OK;
	if ((req_flags & KX_AUTH_CAP_SYS_PTRACE) && (cap_eff & (1ULL << 19)))
		return KX_OK;
	if ((req_flags & KX_AUTH_CAP_SYS_ADMIN) && (cap_eff & (1ULL << 21)))
		return KX_OK;

	return -KX_EPERM;
}

int64_t kx_kutil_copy_from_user(void *dst, const void *usrc, uint64_t len) {
	if (!dst || !usrc)
		return -KX_EFAULT;
	if (len == 0)
		return 0;
#ifdef KX_HOST_TEST
	kx_memcpy(dst, usrc, (size_t)len);
	return 0;
#else
	if (g_kx_hub.ksyms.raw_copy_from_user) {
		uint64_t rem = g_kx_hub.ksyms.raw_copy_from_user(dst, usrc, len);
		return rem ? -KX_EFAULT : 0;
	}
	return -KX_ENOSYS;
#endif
}

int64_t kx_kutil_copy_to_user(void *udst, const void *src, uint64_t len) {
	if (!udst || !src)
		return -KX_EFAULT;
	if (len == 0)
		return 0;
#ifdef KX_HOST_TEST
	kx_memcpy(udst, src, (size_t)len);
	return 0;
#else
	if (g_kx_hub.ksyms.raw_copy_to_user) {
		uint64_t rem = g_kx_hub.ksyms.raw_copy_to_user(udst, src, len);
		return rem ? -KX_EFAULT : 0;
	}
	return -KX_ENOSYS;
#endif
}

int64_t kx_kutil_copy_from_user_nofault(void *dst, const void *usrc, uint64_t len) {
	if (!dst || !usrc)
		return -KX_EFAULT;
	if (len == 0)
		return 0;
#ifdef KX_HOST_TEST
	kx_memcpy(dst, usrc, (size_t)len);
	return 0;
#else
	if (g_kx_hub.ksyms.copy_from_user_nofault)
		return g_kx_hub.ksyms.copy_from_user_nofault(dst, usrc, len);
	return kx_kutil_copy_from_user(dst, usrc, len);
#endif
}

void *kx_kutil_alloc(uint64_t size, uint32_t flags) {
	if (size == 0)
		return NULL;
#ifdef KX_HOST_TEST
	return (flags & KX_ALLOC_ZERO) ? calloc(1, (size_t)size) : malloc((size_t)size);
#else
	void *p = NULL;
	if (flags & KX_ALLOC_VMALLOC) {
		if (g_kx_hub.ksyms.vmalloc)
			p = g_kx_hub.ksyms.vmalloc(size);
	} else if (g_kx_hub.ksyms.kmalloc) {
		uint32_t gfp = (flags & KX_ALLOC_ATOMIC) ? 0x0a20U : 0x0cc0U;
		p = g_kx_hub.ksyms.kmalloc(size, gfp);
	}
	if (p && (flags & KX_ALLOC_ZERO))
		kx_memset(p, 0, (size_t)size);
	return p;
#endif
}

void kx_kutil_free(void *ptr, uint32_t flags) {
	if (!ptr)
		return;
#ifdef KX_HOST_TEST
	(void)flags;
	free(ptr);
#else
	if (flags & KX_ALLOC_VMALLOC) {
		if (g_kx_hub.ksyms.vfree)
			g_kx_hub.ksyms.vfree(ptr);
	} else if (g_kx_hub.ksyms.kfree) {
		g_kx_hub.ksyms.kfree(ptr);
	}
#endif
}

void kx_kutil_log(uint32_t level, const char *fmt, ...) {
#ifdef KX_HOST_TEST
	(void)level;
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
#else
	(void)level;
	if (!g_kx_hub.ksyms.printk || !fmt)
		return;
	__builtin_va_list ap;
	__builtin_va_start(ap, fmt);
	uint64_t a0 = __builtin_va_arg(ap, uint64_t);
	uint64_t a1 = __builtin_va_arg(ap, uint64_t);
	uint64_t a2 = __builtin_va_arg(ap, uint64_t);
	uint64_t a3 = __builtin_va_arg(ap, uint64_t);
	uint64_t a4 = __builtin_va_arg(ap, uint64_t);
	uint64_t a5 = __builtin_va_arg(ap, uint64_t);
	__builtin_va_end(ap);
	g_kx_hub.ksyms.printk(fmt, a0, a1, a2, a3, a4, a5);
#endif
}
