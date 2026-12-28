#include "hook.h"

	.text
	.align 2

	.global kx_hook_common_entry
	.type kx_hook_common_entry, %function
kx_hook_common_entry:
	bti jc
	sub sp, sp, #KX_TRAMP_FRAME
	stp x29, x30, [sp, #0]
	mov x29, sp

	stp x0, x1, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ARG_OFF + 0)]
	stp x2, x3, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ARG_OFF + 16)]
	stp x4, x5, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ARG_OFF + 32)]
	stp x6, x7, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ARG_OFF + 48)]

	ldp x9, x10, [sp, #KX_TRAMP_FRAME]
	stp x9, x10, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ARG8_OFF)]
	ldp x9, x10, [sp, #(KX_TRAMP_FRAME + 16)]
	stp x9, x10, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ARG10_OFF)]

	stp x8, x30, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_X8_OFF)]

	stp xzr, xzr, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_RET_OFF)]
	str xzr, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_ORIGIN_OFF)]
	stp xzr, xzr, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_SKIP_OFF)]

	mov w0, w16
	add x1, sp, #KX_TRAMP_ARGS_OFF
	bl kx_hook_dispatch_c

	ldp x0, x1, [sp, #(KX_TRAMP_ARGS_OFF + KX_HA_RET_OFF)]

	ldp x29, x30, [sp, #0]
	add sp, sp, #KX_TRAMP_FRAME
	ret
	.size kx_hook_common_entry, . - kx_hook_common_entry

	.global kx_hook_invoke_origin
	.type kx_hook_invoke_origin, %function
kx_hook_invoke_origin:
	bti c
	sub sp, sp, #64
	stp x29, x30, [sp, #32]
	add x29, sp, #32
	str x19, [sp, #48]

	mov x16, x0
	mov x19, x1

	ldp x9, x10, [x19, #KX_HA_ARG8_OFF]
	stp x9, x10, [sp, #0]
	ldp x9, x10, [x19, #KX_HA_ARG10_OFF]
	stp x9, x10, [sp, #16]

	ldr x8, [x19, #KX_HA_X8_OFF]
	ldp x0, x1, [x19, #(KX_HA_ARG_OFF + 0)]
	ldp x2, x3, [x19, #(KX_HA_ARG_OFF + 16)]
	ldp x4, x5, [x19, #(KX_HA_ARG_OFF + 32)]
	ldp x6, x7, [x19, #(KX_HA_ARG_OFF + 48)]

	blr x16

	stp x0, x1, [x19, #KX_HA_RET_OFF]

	ldr x19, [sp, #48]
	ldp x29, x30, [sp, #32]
	add sp, sp, #64
	ret
	.size kx_hook_invoke_origin, . - kx_hook_invoke_origin
