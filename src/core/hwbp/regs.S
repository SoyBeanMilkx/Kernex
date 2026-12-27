    .text
    .align 2

    .global kx_dbg_probe_caps_local
    .type kx_dbg_probe_caps_local, %function
kx_dbg_probe_caps_local:
    bti c
    mrs x2, id_aa64dfr0_el1
    ubfx x3, x2, #12, #4
    add  w3, w3, #1
    str  w3, [x0]
    ubfx x4, x2, #20, #4
    add  w4, w4, #1
    str  w4, [x1]
    ret
    .size kx_dbg_probe_caps_local, . - kx_dbg_probe_caps_local

    .global kx_dbg_read_mdscr
    .type kx_dbg_read_mdscr, %function
kx_dbg_read_mdscr:
    bti c
    mrs x0, mdscr_el1
    ret
    .size kx_dbg_read_mdscr, . - kx_dbg_read_mdscr

    .global kx_dbg_write_mdscr
    .type kx_dbg_write_mdscr, %function
kx_dbg_write_mdscr:
    bti c
    msr mdscr_el1, x0
    isb
    ret
    .size kx_dbg_write_mdscr, . - kx_dbg_write_mdscr

.macro WRITE_BRP_CASE n
    cmp w0, #\n
    b.ne 1f
    msr dbgbcr\n\()_el1, xzr
    isb
    msr dbgbvr\n\()_el1, x1
    msr dbgbcr\n\()_el1, x2
    isb
    ret
1:
.endm

    .global kx_dbg_write_brp
    .type kx_dbg_write_brp, %function
kx_dbg_write_brp:
    bti c
    WRITE_BRP_CASE 0
    WRITE_BRP_CASE 1
    WRITE_BRP_CASE 2
    WRITE_BRP_CASE 3
    WRITE_BRP_CASE 4
    WRITE_BRP_CASE 5
    WRITE_BRP_CASE 6
    WRITE_BRP_CASE 7
    WRITE_BRP_CASE 8
    WRITE_BRP_CASE 9
    WRITE_BRP_CASE 10
    WRITE_BRP_CASE 11
    WRITE_BRP_CASE 12
    WRITE_BRP_CASE 13
    WRITE_BRP_CASE 14
    WRITE_BRP_CASE 15
    ret
    .size kx_dbg_write_brp, . - kx_dbg_write_brp

.macro WRITE_WRP_CASE n
    cmp w0, #\n
    b.ne 1f
    msr dbgwcr\n\()_el1, xzr
    isb
    msr dbgwvr\n\()_el1, x1
    msr dbgwcr\n\()_el1, x2
    isb
    ret
1:
.endm

    .global kx_dbg_write_wrp
    .type kx_dbg_write_wrp, %function
kx_dbg_write_wrp:
    bti c
    WRITE_WRP_CASE 0
    WRITE_WRP_CASE 1
    WRITE_WRP_CASE 2
    WRITE_WRP_CASE 3
    WRITE_WRP_CASE 4
    WRITE_WRP_CASE 5
    WRITE_WRP_CASE 6
    WRITE_WRP_CASE 7
    WRITE_WRP_CASE 8
    WRITE_WRP_CASE 9
    WRITE_WRP_CASE 10
    WRITE_WRP_CASE 11
    WRITE_WRP_CASE 12
    WRITE_WRP_CASE 13
    WRITE_WRP_CASE 14
    WRITE_WRP_CASE 15
    ret
    .size kx_dbg_write_wrp, . - kx_dbg_write_wrp
