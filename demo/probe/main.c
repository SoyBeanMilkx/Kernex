#include "kernex.h"

KX_NAME("demo_probe");
KX_VERSION("1.0");
KX_LICENSE("GPL");

static int probe_init(struct kx_client *c) {
	uint32_t kver = kx_kernel_version(c);
	int32_t has_btf = kx_btf_available(c);

	int32_t task_sz = -1;
	int32_t pid_off = -1;
	int32_t cred_off = -1;
	struct kx_btf_member_info pid_info;
	if (has_btf) {
		task_sz = kx_btf_struct_size(c, "task_struct");
		pid_off = kx_btf_member_offset(c, "task_struct", "pid");
		cred_off = kx_btf_member_offset(c, "task_struct", "cred");
		kx_btf_member_info(c, "task_struct", "pid", &pid_info);
	}

	uint64_t init_task = kx_lookup(c, "init_task");
	kx_log(c, KX_LOG_INFO, "demo_probe: kver=0x%x btf=%d task_sz=%d pid_off=%d\n",
		(uint64_t)kver, (uint64_t)(int64_t)has_btf, (uint64_t)(int64_t)task_sz,
		(uint64_t)(int64_t)pid_off);
	kx_log(c, KX_LOG_INFO, "demo_probe: cred_off=%d init_task=0x%llx\n",
		(uint64_t)(int64_t)cred_off, init_task);
	return 0;
}

KX_INIT(probe_init);
