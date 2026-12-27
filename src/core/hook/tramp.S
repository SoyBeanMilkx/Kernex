    .text
    .align 2

    .global kx_hook_common_entry
    .type kx_hook_common_entry, %function
kx_hook_common_entry:
    bti jc
    sub sp, sp, #240
    stp x29, x30, [sp, #0]
    mov x29, sp

    stp x0, x1, [sp, #16]
    stp x2, x3, [sp, #32]
    stp x4, x5, [sp, #48]
    stp x6, x7, [sp, #64]

    ldp x9, x10, [sp, #240]
    stp x9, x10, [sp, #80]
    ldp x9, x10, [sp, #256]
    stp x9, x10, [sp, #96]

    stp x8, x30, [sp, #112]

    stp xzr, xzr, [sp, #128]
    str xzr, [sp, #144]
    stp xzr, xzr, [sp, #216]

    mov w0, w16
    add x1, sp, #16
    bl kx_hook_dispatch_c

    ldp x0, x1, [sp, #128]

    ldp x29, x30, [sp, #0]
    add sp, sp, #240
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

    ldp x9, x10, [x19, #64]
    stp x9, x10, [sp, #0]
    ldp x9, x10, [x19, #80]
    stp x9, x10, [sp, #16]

    ldr x8, [x19, #96]
    ldp x0, x1, [x19, #0]
    ldp x2, x3, [x19, #16]
    ldp x4, x5, [x19, #32]
    ldp x6, x7, [x19, #48]

    blr x16

    stp x0, x1, [x19, #112]

    ldr x19, [sp, #48]
    ldp x29, x30, [sp, #32]
    add sp, sp, #64
    ret
    .size kx_hook_invoke_origin, . - kx_hook_invoke_origin
