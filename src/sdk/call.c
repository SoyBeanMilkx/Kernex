#include "sdk.h"

static volatile uint32_t g_cfi_inflight = 0;
static volatile uint32_t g_cfi_draining = 0;
static kx_spinlock_t g_cfi_lock = KX_SPINLOCK_INIT;
static struct kx_tw_node g_tw_pool[KX_MAX_HOST_TW];
static struct kx_uprobe_handle g_uprobe_pool[KX_MAX_HOST_UPROBES];

void kx_cfi_bridge_reset(void) {
	kx_atomic_store_rel(&g_cfi_draining, 0U);
	kx_atomic_store_rel(&g_cfi_inflight, 0U);
	sdk_memset(g_tw_pool, 0, sizeof(g_tw_pool));
	sdk_memset(g_uprobe_pool, 0, sizeof(g_uprobe_pool));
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

	struct kx_smp_ctx ctx = {.fn = fn, .udata = udata};

	sdk_on_each_cpu_t kfn =
		(sdk_on_each_cpu_t)(uintptr_t)g_self_client.api->lookup("on_each_cpu");
	if (kfn)
		return (int32_t)kfn(kx_cfi_smp_tramp, &ctx, wait ? 1 : 0);

	sdk_on_each_cpu_cond_t cfn = (sdk_on_each_cpu_cond_t)(uintptr_t)g_self_client.api->lookup(
		"on_each_cpu_cond_mask");
	uint64_t online_mask = g_self_client.api->lookup("__cpu_online_mask");
	if (cfn && online_mask) {
		cfn(NULL, kx_cfi_smp_tramp, &ctx, wait ? 1 : 0,
			(const void *)(uintptr_t)online_mask);
		return KX_OK;
	}

	sdk_smp_call_fn_t sfn =
		(sdk_smp_call_fn_t)(uintptr_t)g_self_client.api->lookup("smp_call_function");
	if (sfn) {
		sfn(kx_cfi_smp_tramp, &ctx, wait ? 1 : 0);
		kx_cfi_smp_dispatch(&ctx);
		return KX_OK;
	}

	return -KX_ENOSYS;
}

int32_t kx_task_work_add(
	void *task_struct_ptr, kx_task_work_fn_t fn, void *udata, int notify_mode) {
	if (!task_struct_ptr || !fn || !g_self_client.api)
		return -KX_EINVAL;

	sdk_task_work_add_t kfn =
		(sdk_task_work_add_t)(uintptr_t)g_self_client.api->lookup("task_work_add");
	if (!kfn)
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

	int rc = kfn(task_struct_ptr, &node->head, notify_mode);
	if (rc != 0)
		kx_atomic_store_rel(&node->in_use, 0U);
	return (int32_t)rc;
}

int32_t kx_uprobe_register(void *inode_ptr, uint64_t offset, kx_uprobe_fn_t handler,
	kx_uprobe_ret_fn_t ret_handler, void *udata, struct kx_uprobe_handle **out_handle) {
	if (!inode_ptr || (!handler && !ret_handler) || !g_self_client.api)
		return -KX_EINVAL;

	sdk_uprobe_reg_t kfn =
		(sdk_uprobe_reg_t)(uintptr_t)g_self_client.api->lookup("uprobe_register");
	if (!kfn)
		return -KX_ENOSYS;

	struct kx_uprobe_handle *h = NULL;
	kx_raw_spin_lock(&g_cfi_lock);
	for (uint32_t i = 0; i < KX_MAX_HOST_UPROBES; i++) {
		if (!g_uprobe_pool[i].in_use) {
			sdk_memset(&g_uprobe_pool[i], 0, sizeof(g_uprobe_pool[i]));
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
	h->inode = inode_ptr;
	h->offset = offset;
	h->user_handler = handler;
	h->user_ret_handler = ret_handler;
	h->udata = udata;

	int rc = kfn(inode_ptr, (int64_t)offset, (void *)h);
	if (rc != 0) {
		h->in_use = 0U;
		return (int32_t)rc;
	}

	if (out_handle)
		*out_handle = h;
	return KX_OK;
}

void kx_uprobe_unregister(struct kx_uprobe_handle *handle) {
	if (!handle || !handle->in_use || !g_self_client.api)
		return;

	sdk_uprobe_unreg_t kfn =
		(sdk_uprobe_unreg_t)(uintptr_t)g_self_client.api->lookup("uprobe_unregister");
	if (kfn)
		kfn(handle->inode, (int64_t)handle->offset, (void *)handle);

	handle->in_use = 0U;
}

void kx_cfi_bridge_drain_all(void) {
	kx_atomic_store_rel(&g_cfi_draining, 1U);

	for (uint32_t i = 0; i < KX_MAX_HOST_UPROBES; i++) {
		if (g_uprobe_pool[i].in_use)
			kx_uprobe_unregister(&g_uprobe_pool[i]);
	}

	if (g_self_client.api) {
		sdk_sync_rcu_t sync =
			(sdk_sync_rcu_t)(uintptr_t)g_self_client.api->lookup("synchronize_rcu");
		if (sync)
			sync();
	}

	for (uint32_t spins = 0; spins < 10000000U; spins++) {
		if (kx_atomic_load_acq(&g_cfi_inflight) == 0U)
			break;
#if defined(__aarch64__) && !defined(KX_HOST_TEST)
		__asm__ volatile("yield" ::: "memory");
#endif
	}
}
