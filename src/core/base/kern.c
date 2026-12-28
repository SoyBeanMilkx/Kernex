#include "base.h"

int32_t kx_kutil_auth_check(uint32_t req_flags) {
	uint32_t uid = kx_kutil_current_uid();
	uint64_t cap_eff = kx_kutil_current_cap_eff();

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

const char *kx_kutil_prepend_level(uint32_t level, const char *fmt, char *buf, size_t cap) {
	if (!fmt)
		return NULL;
	if (level > 7U || fmt[0] == '\001')
		return fmt;
	size_t flen = kx_strlen(fmt);
	if (!buf || flen + 3U > cap)
		return fmt;
	buf[0] = '\001';
	buf[1] = (char)('0' + level);
	kx_memcpy(buf + 2, fmt, flen + 1U);
	return buf;
}

void kx_kutil_log(uint32_t level, const char *fmt, ...) {
	if (!fmt)
		return;
	uint64_t a[6] = {0, 0, 0, 0, 0, 0};
	int nargs = kx_count_fmt_args(fmt);
	__builtin_va_list ap;
	__builtin_va_start(ap, fmt);
	for (int i = 0; i < nargs; i++)
		a[i] = __builtin_va_arg(ap, uint64_t);
	__builtin_va_end(ap);
	kx_kutil_log_raw(level, fmt, a[0], a[1], a[2], a[3], a[4], a[5]);
}

#ifndef KX_HOST_TEST
uint32_t kx_kutil_current_uid(void) {
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_cred < 0 || g_kx_hub.offs.cred_uid < 0)
		return (uint32_t)-1;
	uint64_t cred =
		*(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_cred);
	if (!cred)
		return (uint32_t)-1;
	return *(const volatile uint32_t *)(uintptr_t)(cred + (uint64_t)g_kx_hub.offs.cred_uid);
}

uint64_t kx_kutil_current_cap_eff(void) {
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_cred < 0 || g_kx_hub.offs.cred_cap_effective < 0)
		return 0;
	uint64_t cred =
		*(const volatile uint64_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_cred);
	if (!cred)
		return 0;
	return *(const volatile uint64_t *)(uintptr_t)(cred +
						       (uint64_t)g_kx_hub.offs.cred_cap_effective);
}

int32_t kx_kutil_current_tid(void) {
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_pid < 0)
		return -1;
	return *(const volatile int32_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_pid);
}

int32_t kx_kutil_current_tgid(void) {
	uint64_t task = kx_get_current_task();
	if (!task || g_kx_hub.offs.task_tgid < 0)
		return -1;
	return *(const volatile int32_t *)(uintptr_t)(task + (uint64_t)g_kx_hub.offs.task_tgid);
}

uint64_t kx_kutil_time_ns(void) {
	if (g_kx_hub.ksyms.ktime_get_ns)
		return g_kx_hub.ksyms.ktime_get_ns();
	return kx_read_cntvct();
}

int64_t kx_kutil_copy_from_user(void *dst, const void *usrc, uint64_t len) {
	if (!dst || !usrc)
		return -KX_EFAULT;
	if (len == 0)
		return 0;
	if (g_kx_hub.ksyms.raw_copy_from_user) {
		uint64_t rem = g_kx_hub.ksyms.raw_copy_from_user(dst, usrc, len);
		return rem ? -KX_EFAULT : 0;
	}
	return -KX_ENOSYS;
}

int64_t kx_kutil_copy_to_user(void *udst, const void *src, uint64_t len) {
	if (!udst || !src)
		return -KX_EFAULT;
	if (len == 0)
		return 0;
	if (g_kx_hub.ksyms.raw_copy_to_user) {
		uint64_t rem = g_kx_hub.ksyms.raw_copy_to_user(udst, src, len);
		return rem ? -KX_EFAULT : 0;
	}
	return -KX_ENOSYS;
}

int64_t kx_kutil_copy_from_user_nofault(void *dst, const void *usrc, uint64_t len) {
	if (!dst || !usrc)
		return -KX_EFAULT;
	if (len == 0)
		return 0;
	if (g_kx_hub.ksyms.copy_from_user_nofault)
		return g_kx_hub.ksyms.copy_from_user_nofault(dst, usrc, len);
	return kx_kutil_copy_from_user(dst, usrc, len);
}

void *kx_kutil_alloc(uint64_t size, uint32_t flags) {
	if (size == 0)
		return NULL;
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
}

void kx_kutil_free(void *ptr, uint32_t flags) {
	if (!ptr)
		return;
	if (flags & KX_ALLOC_VMALLOC) {
		if (g_kx_hub.ksyms.vfree)
			g_kx_hub.ksyms.vfree(ptr);
	} else if (g_kx_hub.ksyms.kfree) {
		g_kx_hub.ksyms.kfree(ptr);
	}
}

void kx_kutil_log_raw(uint32_t level, const char *fmt, uint64_t a0, uint64_t a1, uint64_t a2,
	uint64_t a3, uint64_t a4, uint64_t a5) {
	if (!g_kx_hub.ksyms.printk || !fmt)
		return;
	char lbuf[256];
	const char *pfmt = kx_kutil_prepend_level(level, fmt, lbuf, sizeof(lbuf));
	g_kx_hub.ksyms.printk(pfmt, a0, a1, a2, a3, a4, a5);
}
#endif
