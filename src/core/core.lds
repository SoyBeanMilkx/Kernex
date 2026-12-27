OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)
ENTRY(kx_hub_entry_tramp)

SECTIONS
{
    . = 0x0;
    __kx_hub_start = .;

    .text : {
        KEEP(*(.kx_hdr))
        *(.text.kx_entry)
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    . = ALIGN(0x4000);
    __kx_data_start = .;

    .data : {
        *(.data .data.*)
    }
    __kx_data_filesz_end = .;

    .bss (NOLOAD) : ALIGN(16) {
        __kx_bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __kx_bss_end = .;
    }

    . = ALIGN(0x4000);
    __kx_hub_end = .;

    __kx_text_size    = __kx_data_start - __kx_hub_start;
    __kx_data_offset  = __kx_data_start - __kx_hub_start;
    __kx_data_filesz  = __kx_data_filesz_end - __kx_data_start;
    __kx_total_size   = __kx_hub_end - __kx_hub_start;
    __kx_entry_offset = kx_hub_entry_tramp - __kx_hub_start;

    /DISCARD/ : {
        *(.comment)
        *(.note.*)
        *(.eh_frame*)
        *(.ARM.exidx*)
        *(.interp)
        *(.dynamic)
        *(.dynsym)
        *(.dynstr)
        *(.hash)
        *(.gnu.hash)
    }
}
