#include "internal.h"

extern void module_layout(void);

struct kx_modversion_info {
    uint64_t crc;
    char     name[56];
};

static const struct kx_modversion_info __kx_versions[]
    KX_USED KX_SECTION("__versions") = {
    { 0xdeadbeefU, "module_layout" },
};

static const char __kx_vermagic_template[192]
    KX_USED KX_SECTION(".modinfo") =
    "vermagic=0.0.0-kernex-universal SMP preempt mod_unload modversions aarch64";

static const char __kx_depends[]
    KX_USED KX_SECTION(".modinfo") = "depends=";

struct kx_this_module_template {
    uint8_t  pad0[0x18];
    char     name[56];
    uint8_t  pad1[0x140 - 0x18 - 56];
    int    (*init)(void);
    uint8_t  pad2[0x380 - 0x140 - 8];
    void   (*exit)(void);
    uint8_t  pad3[0x3c0 - 0x380 - 8];
    void   (*cfi_check)(uint64_t, void *, void *);
    uint8_t  pad4[0x400 - 0x3c0 - 8];
} KX_ALIGNED(64);

struct kx_this_module_template __this_module
    KX_USED KX_SECTION(".gnu.linkonce.this_module") = {
    .name      = "kernex_mod",
    .init      = init_module,
    .exit      = cleanup_module,
    .cfi_check = __cfi_check,
};

void *__kx_force_modlayout_ref KX_USED KX_SECTION(".data") = (void *)module_layout;

__asm__(
    ".section .plt, \"ax\", @progbits\n"
    ".balign 16\n"
    ".byte 0\n"
    ".section .init.plt, \"ax\", @progbits\n"
    ".byte 0\n"
    ".section .text.ftrace_trampoline, \"ax\", @progbits\n"
    ".byte 0\n"
    ".previous\n"
);
