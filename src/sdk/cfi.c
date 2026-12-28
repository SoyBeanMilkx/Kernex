#include "sdk.h"

int init_module(void) {
	return kx_sdk_init_entry();
}

void cleanup_module(void) {
	kx_sdk_exit_entry();
}

/* { fn, Linux 6.1+ default KCFI, Linux 6.6+/6.12 CONFIG_CFI_ICALL_NORMALIZE_INTEGERS } */
static const struct kx_cfi_alt_entry __kx_cfi_alt_table[] KX_USED KX_SECTION(".kx_cfi_alt") = {
	{(uint64_t)(uintptr_t)init_module, 0x36b1c5a6U, 0x6fbb3035U},
	{(uint64_t)(uintptr_t)cleanup_module, 0xa540670cU, 0xe5c47d60U},
};
