#include "sdk.h"

static int count_fmt_args(const char *fmt) {
	int n = 0;
	for (const char *p = fmt; *p && n < 6; p++) {
		if (*p != '%')
			continue;
		p++;
		if (!*p)
			break;
		if (*p == '%')
			continue;
		while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0')
			p++;
		if (*p == '*') {
			n++;
			p++;
		} else {
			while (*p >= '0' && *p <= '9')
				p++;
		}
		if (*p == '.') {
			p++;
			if (*p == '*') {
				n++;
				p++;
			} else {
				while (*p >= '0' && *p <= '9')
					p++;
			}
		}
		while (*p == 'h' || *p == 'l' || *p == 'z' || *p == 't' || *p == 'j')
			p++;
		if (!*p)
			break;
		n++;
	}
	return (n > 6) ? 6 : n;
}

uint32_t kx_client_id(struct kx_client *c) {
	return c ? c->client_id : 0U;
}

const char *kx_client_name(struct kx_client *c) {
	return c ? c->name : NULL;
}

int32_t kx_hook_add(struct kx_client *c, uint64_t target_addr, kx_hook_cb_t before,
	kx_hook_cb_t after, void *udata, uint64_t *out_handle) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->hook_add(c->client_id, target_addr, before, after, udata, out_handle);
}

int32_t kx_hook_add_sym(struct kx_client *c, const char *sym_name, kx_hook_cb_t before,
	kx_hook_cb_t after, void *udata, uint64_t *out_handle) {
	if (!c || !c->api || !sym_name)
		return -KX_EINVAL;
	uint64_t addr = c->api->lookup(sym_name);
	if (!addr)
		return -KX_ENOENT;
	return c->api->hook_add(c->client_id, addr, before, after, udata, out_handle);
}

int32_t kx_hook_add_ex(struct kx_client *c, const struct kx_hook_cfg *cfg, uint64_t *out_handle) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->hook_add_ex(c->client_id, cfg, out_handle);
}

int32_t kx_hook_set_enabled(struct kx_client *c, uint64_t handle, int32_t enabled) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->hook_set_enabled(c->client_id, handle, enabled);
}

int32_t kx_hook_replace(struct kx_client *c, uint64_t target_addr, void *replace_fn,
	uint64_t *out_origin, uint64_t *out_handle) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->hook_replace(c->client_id, target_addr, replace_fn, out_origin, out_handle);
}

int32_t kx_hook_del(struct kx_client *c, uint64_t handle) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->hook_del(c->client_id, handle);
}

int32_t kx_rpc_register(
	struct kx_client *c, uint32_t option_magic, kx_rpc_handler_t handler, void *ctx) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->rpc_register(c->client_id, option_magic, handler, ctx);
}

int32_t kx_rpc_unregister(struct kx_client *c, uint32_t option_magic) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->rpc_unregister(c->client_id, option_magic);
}

int32_t kx_auth_check(struct kx_client *c, uint32_t req_flags) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->auth_check(req_flags);
}

int32_t kx_btf_available(struct kx_client *c) {
	if (!c || !c->api)
		return 0;
	return c->api->btf_available();
}

int32_t kx_btf_struct_size(struct kx_client *c, const char *struct_name) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->btf_struct_size(struct_name);
}

int32_t kx_btf_member_offset(
	struct kx_client *c, const char *struct_name, const char *member_name) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->btf_member_offset(struct_name, member_name);
}

int32_t kx_btf_member_info(struct kx_client *c, const char *struct_name, const char *member_name,
	struct kx_btf_member_info *out) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->btf_member_info(struct_name, member_name, out);
}

int32_t kx_btf_func_info(struct kx_client *c, const char *func_name, struct kx_btf_func_info *out) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->btf_func_info(func_name, out);
}

int32_t kx_btf_enum_value(
	struct kx_client *c, const char *enum_name, const char *item_name, int64_t *out_val) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->btf_enum_value(enum_name, item_name, out_val);
}

uint64_t kx_lookup(struct kx_client *c, const char *sym) {
	if (!c || !c->api)
		return 0ULL;
	return c->api->lookup(sym);
}

uint32_t kx_kernel_version(struct kx_client *c) {
	if (!c || !c->api)
		return 0U;
	return c->api->kernel_version();
}

uint32_t kx_current_uid(struct kx_client *c) {
	if (!c || !c->api)
		return (uint32_t)-1;
	return c->api->current_uid();
}

int32_t kx_current_tid(struct kx_client *c) {
	if (!c || !c->api)
		return -1;
	return c->api->current_tid();
}

int32_t kx_current_tgid(struct kx_client *c) {
	if (!c || !c->api)
		return -1;
	return c->api->current_tgid();
}

uint64_t kx_time_ns(struct kx_client *c) {
	if (!c || !c->api)
		return 0ULL;
	return c->api->time_ns();
}

int64_t kx_copy_from_user(struct kx_client *c, void *dst, const void *usrc, uint64_t len) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->copy_from_user(dst, usrc, len);
}

int64_t kx_copy_to_user(struct kx_client *c, void *udst, const void *src, uint64_t len) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->copy_to_user(udst, src, len);
}

int64_t kx_copy_from_user_nofault(struct kx_client *c, void *dst, const void *usrc, uint64_t len) {
	if (!c || !c->api)
		return -KX_EINVAL;
	return c->api->copy_from_user_nofault(dst, usrc, len);
}

void *kx_alloc(struct kx_client *c, uint64_t size, uint32_t flags) {
	if (!c || !c->api)
		return NULL;
	return c->api->alloc(size, flags);
}

void kx_free(struct kx_client *c, void *ptr, uint32_t flags) {
	if (!c || !c->api)
		return;
	c->api->free(ptr, flags);
}

void kx_spin_lock_irqsave(struct kx_client *c, kx_spinlock_t *lock, uint64_t *irq_flags) {
	if (!c || !c->api)
		return;
	c->api->spin_lock_irqsave(lock, irq_flags);
}

void kx_spin_unlock_irqrestore(struct kx_client *c, kx_spinlock_t *lock, uint64_t irq_flags) {
	if (!c || !c->api)
		return;
	c->api->spin_unlock_irqrestore(lock, irq_flags);
}

void kx_log(struct kx_client *c, uint32_t level, const char *fmt, ...) {
	if (!c || !c->api || !c->api->log_raw || !fmt)
		return;
	uint64_t a[6] = {0, 0, 0, 0, 0, 0};
	int nargs = count_fmt_args(fmt);
	__builtin_va_list ap;
	__builtin_va_start(ap, fmt);
	for (int i = 0; i < nargs; i++)
		a[i] = __builtin_va_arg(ap, uint64_t);
	__builtin_va_end(ap);
	c->api->log_raw(level, fmt, a[0], a[1], a[2], a[3], a[4], a[5]);
}
