OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)

SECTIONS
{
    .plt : ALIGN(16) {
        KEEP(*(.plt))
    }

    .init.plt : {
        KEEP(*(.init.plt))
    }

    .text.ftrace_trampoline : {
        KEEP(*(.text.ftrace_trampoline))
    }

    .text : {
        *(.text.kx_cfi_entry)
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    .kx_boot : ALIGN(8) {
        KEEP(*(.kx_boot))
    }

    .kx_cfi_alt : ALIGN(8) {
        KEEP(*(.kx_cfi_alt))
    }

    .modinfo : ALIGN(1) {
        KEEP(*(.modinfo))
    }

    __versions : ALIGN(8) {
        KEEP(*(__versions))
    }

    .gnu.linkonce.this_module : ALIGN(64) {
        KEEP(*(.gnu.linkonce.this_module))
    }

    .bss : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
    }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
    }
}
