/* Linux 5.10-5.15 LTO-CFI: kernel/cfi.c requires PAGE_ALIGNED(mod->cfi_check) */
	.section .text.__cfi_check, "ax", @progbits
	.balign 4096
	.global __cfi_check
	.type __cfi_check, %function
__cfi_check:
	bti jc
	ret
	.size __cfi_check, . - __cfi_check
