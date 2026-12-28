#include "sdk.h"

static volatile uint32_t g_cfi_inflight = 0;
static volatile uint32_t g_cfi_draining = 0;
static kx_spinlock_t g_cfi_lock = KX_SPINLOCK_INIT;
static struct kx_sdk_compat g_compat;
static struct kx_tw_node g_tw_pool[KX_MAX_HOST_TW];
static struct kx_uprobe_handle g_uprobe_pool[KX_MAX_HOST_UPROBES];

static void resolve_smp_compat(const struct kx_api *api) {
	/* Linux 5.10: direct on_each_cpu export */
	g_compat.on_each_cpu = (sdk_on_each_cpu_t)(uintptr_t)api->lookup("on_each_cpu");
	if (g_compat.on_each_cpu) {
		g_compat.smp_abi = KX_SMP_ON_EACH_CPU;
		return;
	}

	/* Linux 5.15-6.12: on_each_cpu became static inline over
	 * on_each_cpu_cond_mask */
	g_compat.on_each_cpu_cond_mask =
		(sdk_on_each_cpu_cond_t)(uintptr_t)api->lookup("on_each_cpu_cond_mask");
	g_compat.cpu_online_mask = (const void *)(uintptr_t)api->lookup("__cpu_online_mask");
	if (g_compat.on_each_cpu_cond_mask && g_compat.cpu_online_mask) {
		g_compat.smp_abi = KX_SMP_COND_MASK;
		return;
	}

	/* Fallback: smp_call_function + local CPU call */
	g_compat.smp_call_function = (sdk_smp_call_fn_t)(uintptr_t)api->lookup("smp_call_function");
	if (g_compat.smp_call_function)
		g_compat.smp_abi = KX_SMP_CALL_FN;
}

static void resolve_uprobe_compat(const struct kx_api *api) {
	uint64_t ureg = api->lookup("uprobe_register");
	if (!ureg)
		return;

	/* Linux 6.12+: 4-arg uprobe_register + uprobe_unregister_nosync/sync */
	g_compat.uprobe_unreg_nosync =
		(sdk_uprobe_unreg_nosync_t)(uintptr_t)api->lookup("uprobe_unregister_nosync");
	if (g_compat.uprobe_unreg_nosync) {
		g_compat.uprobe_abi = KX_UPROBE_V2;
		g_compat.uprobe_reg_v2 = (sdk_uprobe_reg_v2_t)(uintptr_t)ureg;
		g_compat.uprobe_unreg_sync =
			(sdk_uprobe_unreg_sync_t)(uintptr_t)api->lookup("uprobe_unregister_sync");
		return;
	}

	/* Linux 5.10-6.6: 3-arg uprobe_register + uprobe_unregister */
	g_compat.uprobe_abi = KX_UPROBE_V1;
	g_compat.uprobe_reg_v1 = (sdk_uprobe_reg_t)(uintptr_t)ureg;
	g_compat.uprobe_unreg_v1 = (sdk_uprobe_unreg_t)(uintptr_t)api->lookup("uprobe_unregister");
}

static void ensure_compat(const struct kx_api *api) {
	if (!api || kx_atomic_load_acq(&g_compat.resolved))
		return;

	kx_raw_spin_lock(&g_cfi_lock);
	if (kx_atomic_load_rlx(&g_compat.resolved)) {
		kx_raw_spin_unlock(&g_cfi_lock);
		return;
	}

	kx_sdk_memset(&g_compat, 0, sizeof(g_compat));
	g_compat.task_work_add = (sdk_task_work_add_t)(uintptr_t)api->lookup("task_work_add");
	g_compat.synchronize_rcu = (sdk_sync_rcu_t)(uintptr_t)api->lookup("synchronize_rcu");
	resolve_smp_compat(api);
	resolve_uprobe_compat(api);

	kx_atomic_store_rel(&g_compat.resolved, 1U);
	kx_raw_spin_unlock(&g_cfi_lock);
}

void kx_cfi_bridge_reset(void) {
	kx_atomic_store_rel(&g_cfi_draining, 0U);
	kx_atomic_store_rel(&g_cfi_inflight, 0U);
	kx_sdk_memset(&g_compat, 0, sizeof(g_compat));
	kx_sdk_memset(g_tw_pool, 0, sizeof(g_tw_pool));
	kx_sdk_memset(g_uprobe_pool, 0, sizeof(g_uprobe_pool));
}

void kx_cfi_smp_dispatch(void *info) {
	struct kx_smp_ctx *ctx = (struct kx_smp_ctx *)info;
	kx_atomic_add_fetch(&g_cfi_inflight, 1U);
	if (!kx_atomic_load_acq(&g_cfi_draining) && ctx && ctx->fn)
		ctx->fn(ctx->udata);
	kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
}

void kx_cfi_task_work_dispatch(struct callback_head *head) {
	struct kx_tw_node *node = (struct kx_tw_node *)head;
	kx_atomic_add_fetch(&g_cfi_inflight, 1U);
	if (node) {
		kx_task_work_fn_t fn = node->fn;
		void *udata = node->udata;
		kx_atomic_store_rel(&node->in_use, 0U);
		if (!kx_atomic_load_acq(&g_cfi_draining) && fn)
			fn(udata);
	}
	kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
}

int kx_cfi_uprobe_dispatch(struct uprobe_consumer *self, struct pt_regs *regs) {
	struct kx_uprobe_handle *h = (struct kx_uprobe_handle *)self;
	int ret = 0;
	kx_atomic_add_fetch(&g_cfi_inflight, 1U);
	if (!kx_atomic_load_acq(&g_cfi_draining) && h && h->user_handler)
		ret = h->user_handler((struct kx_pt_regs *)(void *)regs, h->udata);
	kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
	return ret;
}

int kx_cfi_uprobe_ret_dispatch(
	struct uprobe_consumer *self, unsigned long func, struct pt_regs *regs) {
	struct kx_uprobe_handle *h = (struct kx_uprobe_handle *)self;
	int ret = 0;
	kx_atomic_add_fetch(&g_cfi_inflight, 1U);
	if (!kx_atomic_load_acq(&g_cfi_draining) && h && h->user_ret_handler)
		ret = h->user_ret_handler(
			(uint64_t)func, (struct kx_pt_regs *)(void *)regs, h->udata);
	kx_atomic_sub_fetch(&g_cfi_inflight, 1U);
	return ret;
}

int32_t kx_on_each_cpu(kx_smp_call_fn_t fn, void *udata, int wait) {
	if (!fn || !g_self_client.api)
		return -KX_EINVAL;

	ensure_compat(g_self_client.api);
	struct kx_smp_ctx ctx = {.fn = fn, .udata = udata};
	int w = wait ? 1 : 0;

	switch (g_compat.smp_abi) {
	case KX_SMP_ON_EACH_CPU:
		return (int32_t)g_compat.on_each_cpu(kx_cfi_smp_tramp, &ctx, w);
	case KX_SMP_COND_MASK:
		g_compat.on_each_cpu_cond_mask(
			NULL, kx_cfi_smp_tramp, &ctx, w, g_compat.cpu_online_mask);
		return KX_OK;
	case KX_SMP_CALL_FN:
		g_compat.smp_call_function(kx_cfi_smp_tramp, &ctx, w);
		kx_cfi_smp_dispatch(&ctx);
		return KX_OK;
	default:
		return -KX_ENOSYS;
	}
}

int32_t kx_task_work_add(
	void *task_struct_ptr, kx_task_work_fn_t fn, void *udata, int notify_mode) {
	if (!task_struct_ptr || !fn || !g_self_client.api)
		return -KX_EINVAL;

	ensure_compat(g_self_client.api);
	if (!g_compat.task_work_add)
		return -KX_ENOSYS;

	struct kx_tw_node *node = NULL;
	kx_raw_spin_lock(&g_cfi_lock);
	for (uint32_t i = 0; i < KX_MAX_HOST_TW; i++) {
		if (!kx_atomic_load_rlx(&g_tw_pool[i].in_use)) {
			kx_atomic_store_rel(&g_tw_pool[i].in_use, 1U);
			node = &g_tw_pool[i];
			break;
		}
	}
	kx_raw_spin_unlock(&g_cfi_lock);

	if (!node)
		return -KX_ENOSPC;

	node->head.next = NULL;
	node->head.func = kx_cfi_task_work_tramp;
	node->fn = fn;
	node->udata = udata;

	int rc = g_compat.task_work_add(task_struct_ptr, &node->head, notify_mode);
	if (rc != 0)
		kx_atomic_store_rel(&node->in_use, 0U);
	return (int32_t)rc;
}

int32_t kx_uprobe_register(void *inode_ptr, uint64_t offset, kx_uprobe_fn_t handler,
	kx_uprobe_ret_fn_t ret_handler, void *udata, struct kx_uprobe_handle **out_handle) {
	if (!inode_ptr || (!handler && !ret_handler) || !g_self_client.api)
		return -KX_EINVAL;

	ensure_compat(g_self_client.api);
	if (g_compat.uprobe_abi == KX_UPROBE_NONE)
		return -KX_ENOSYS;

	struct kx_uprobe_handle *h = NULL;
	kx_raw_spin_lock(&g_cfi_lock);
	for (uint32_t i = 0; i < KX_MAX_HOST_UPROBES; i++) {
		if (!g_uprobe_pool[i].in_use) {
			kx_sdk_memset(&g_uprobe_pool[i], 0, sizeof(g_uprobe_pool[i]));
			g_uprobe_pool[i].in_use = 1U;
			h = &g_uprobe_pool[i];
			break;
		}
	}
	kx_raw_spin_unlock(&g_cfi_lock);

	if (!h)
		return -KX_ENOSPC;

	h->handler = handler ? kx_cfi_uprobe_handler_tramp : NULL;
	h->ret_handler = ret_handler ? kx_cfi_uprobe_ret_tramp : NULL;
	h->is_v2 = (g_compat.uprobe_abi == KX_UPROBE_V2) ? 1U : 0U;
	h->inode = inode_ptr;
	h->offset = offset;
	h->user_handler = handler;
	h->user_ret_handler = ret_handler;
	h->udata = udata;

	if (g_compat.uprobe_abi == KX_UPROBE_V2) {
		/* Linux 6.12+ */
		void *up = g_compat.uprobe_reg_v2(inode_ptr, (int64_t)offset, 0, (void *)h);
		if (!up || (uintptr_t)up >= (uintptr_t)-4095LL) {
			h->in_use = 0U;
			return up ? (int32_t)(intptr_t)up : -KX_EIO;
		}
		h->uprobe_obj = up;
	} else {
		/* Linux 5.10-6.6 */
		int rc = g_compat.uprobe_reg_v1(inode_ptr, (int64_t)offset, (void *)h);
		if (rc != 0) {
			h->in_use = 0U;
			return (int32_t)rc;
		}
	}

	if (out_handle)
		*out_handle = h;
	return KX_OK;
}

static void uprobe_unreg_one(struct kx_uprobe_handle *handle, int do_sync) {
	if (!handle || !handle->in_use || !g_self_client.api)
		return;

	ensure_compat(g_self_client.api);
	if (handle->is_v2) {
		if (g_compat.uprobe_unreg_nosync && handle->uprobe_obj)
			g_compat.uprobe_unreg_nosync(handle->uprobe_obj, (void *)handle);
		if (do_sync && g_compat.uprobe_unreg_sync)
			g_compat.uprobe_unreg_sync();
	} else if (g_compat.uprobe_unreg_v1) {
		g_compat.uprobe_unreg_v1(handle->inode, (int64_t)handle->offset, (void *)handle);
	}

	handle->uprobe_obj = NULL;
	handle->in_use = 0U;
}

void kx_uprobe_unregister(struct kx_uprobe_handle *handle) {
	uprobe_unreg_one(handle, 1);
}

void kx_cfi_bridge_drain_all(void) {
	kx_atomic_store_rel(&g_cfi_draining, 1U);

	int any_v2 = 0;
	for (uint32_t i = 0; i < KX_MAX_HOST_UPROBES; i++) {
		if (g_uprobe_pool[i].in_use) {
			if (g_uprobe_pool[i].is_v2)
				any_v2 = 1;
			uprobe_unreg_one(&g_uprobe_pool[i], 0);
		}
	}

	if (g_self_client.api) {
		ensure_compat(g_self_client.api);
		if (any_v2 && g_compat.uprobe_unreg_sync)
			g_compat.uprobe_unreg_sync();
		if (g_compat.synchronize_rcu)
			g_compat.synchronize_rcu();
	}

	for (uint32_t spins = 0; spins < 10000000U; spins++) {
		if (kx_atomic_load_acq(&g_cfi_inflight) == 0U)
			break;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
		__asm__ volatile("yield" ::: "memory");
#endif
	}
}
