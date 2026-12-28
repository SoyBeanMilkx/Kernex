#include "sdk.h"

extern void module_layout(void);

static const struct kx_modversion_info __kx_versions[] KX_USED KX_SECTION("__versions") = {
	{0xdeadbeefU, "module_layout"},
};

static const char __kx_vermagic_template[192] KX_USED KX_SECTION(
	".modinfo") = "vermagic=0.0.0-kernex-universal SMP preempt "
		      "mod_unload modversions aarch64";

static const char __kx_depends[] KX_USED KX_SECTION(".modinfo") = "depends=";

struct kx_this_module_template __this_module KX_USED KX_SECTION(".gnu.linkonce.this_module") = {
	.name = "kernex_mod",
	.init = init_module,
	.exit = cleanup_module,
	.cfi_check = __cfi_check, /* Linux 5.10-5.15 LTO-CFI; cleared on 6.1+
				     KCFI by patch.c */
};

void *__kx_force_modlayout_ref KX_USED KX_SECTION(".data") = (void *)module_layout;

__asm__(".section .plt, \"ax\", @progbits\n"
	".balign 16\n"
	".byte 0\n"
	".section .init.plt, \"ax\", @progbits\n"
	".byte 0\n"
	".section .text.ftrace_trampoline, \"ax\", @progbits\n"
	".byte 0\n"
	".previous\n");
