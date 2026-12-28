#include "sdk.h"

int init_module(void) {
	return kx_sdk_init_entry();
}

void cleanup_module(void) {
	kx_sdk_exit_entry();
}

/* { fn, Linux 6.1+ default KCFI, Linux 6.6+/6.12 CONFIG_CFI_ICALL_NORMALIZE_INTEGERS } */
KX_CFI_ALT_ENTRY(init_module, 0x36b1c5a6U, 0x6fbb3035U);
KX_CFI_ALT_ENTRY(cleanup_module, 0xa540670cU, 0xe5c47d60U);
