#define KX_HUB_MAGIC_VAL  0x4255485F584B3031
#define KX_ABI_MAJOR_VAL  1
#define KX_ABI_MINOR_VAL  0
#define KX_HUB_HDR_SIZE   48

    .section .kx_hdr, "ax", @progbits
    .align 3
    .global kx_hub_header
kx_hub_header:
    .quad KX_HUB_MAGIC_VAL
    .hword KX_ABI_MAJOR_VAL
    .hword KX_ABI_MINOR_VAL
    .word KX_HUB_HDR_SIZE
    .word __kx_text_size
    .word __kx_data_offset
    .word __kx_data_filesz
    .word __kx_total_size
    .word __kx_entry_offset
    .word 0
    .quad 0x2026122500010000

    .section .text.kx_entry, "ax", @progbits
    .align 2
    .global kx_hub_entry_tramp
    .type kx_hub_entry_tramp, %function
kx_hub_entry_tramp:
    bti c
    b kx_hub_bootstrap
    .size kx_hub_entry_tramp, . - kx_hub_entry_tramp
