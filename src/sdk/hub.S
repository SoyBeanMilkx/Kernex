    .section .rodata, "a", @progbits
    .align 4
    .global __kx_hub_blob_start
    .global __kx_hub_blob_end
__kx_hub_blob_start:
    .incbin "kx_hub.bin"
__kx_hub_blob_end:
