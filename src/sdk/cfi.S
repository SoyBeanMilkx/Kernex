    .text
    .align 2
    .global __cfi_check
    .type __cfi_check, %function
__cfi_check:
    bti jc
    ret
    .size __cfi_check, . - __cfi_check
