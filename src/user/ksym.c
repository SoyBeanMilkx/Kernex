#include "internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static int sym_matches(const char *sym, const char *want)
{
    if (strcmp(sym, want) == 0)
        return 2;
    size_t wlen = strlen(want);
    if (strncmp(sym, want, wlen) == 0 && sym[wlen] == '.') {
        if (strcmp(sym + wlen, ".cfi_jt") == 0)
            return 0;
        return 1;
    }
    return 0;
}

static uint32_t parse_kernel_version_str(const char *rel)
{
    unsigned int maj = 0, min = 0, pat = 0;
    if (rel && sscanf(rel, "%u.%u.%u", &maj, &min, &pat) >= 2) {
        if (pat > 255U)
            pat = 255U;
        return ((maj & 0xffU) << 16) | ((min & 0xffU) << 8) | (pat & 0xffU);
    }
    return 0U;
}

int kx_kallsyms_fill_boot(const char *kallsyms_path, struct kx_boot_blob *boot)
{
    if (!boot)
        return -EINVAL;

    memset(boot, 0, sizeof(*boot));
    boot->magic   = KX_BOOT_MAGIC;
    boot->version = 1U;

    struct utsname uts;
    if (uname(&uts) == 0)
        boot->kernel_version = parse_kernel_version_str(uts.release);

    long pg = sysconf(_SC_PAGESIZE);
    boot->page_size = (pg > 0) ? (uint32_t)pg : 4096U;

    const char *path = (kallsyms_path && kallsyms_path[0]) ? kallsyms_path : "/proc/kallsyms";
    FILE *fp = fopen(path, "r");
    if (!fp)
        return -errno;

    char line[512];
    uint64_t prctl_fallback = 0;
    int any_nonzero = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long long addr = 0;
        char type = 0;
        char name[256];
        if (sscanf(line, "%llx %c %255s", &addr, &type, name) != 3)
            continue;
        if (addr == 0ULL)
            continue;
        any_nonzero = 1;

        if (!boot->kallsyms_lookup_name && sym_matches(name, "kallsyms_lookup_name"))
            boot->kallsyms_lookup_name = (uint64_t)addr;
        else if (!boot->kallsyms_on_each_symbol && sym_matches(name, "kallsyms_on_each_symbol"))
            boot->kallsyms_on_each_symbol = (uint64_t)addr;
        else if (sym_matches(name, "__arm64_sys_prctl") == 2)
            boot->prctl_addr = (uint64_t)addr;
        else if (!prctl_fallback && sym_matches(name, "sys_prctl"))
            prctl_fallback = (uint64_t)addr;
        else if (!boot->module_alloc_addr && sym_matches(name, "module_alloc"))
            boot->module_alloc_addr = (uint64_t)addr;
        else if (!boot->execmem_alloc_addr && sym_matches(name, "execmem_alloc"))
            boot->execmem_alloc_addr = (uint64_t)addr;
        else if (!boot->vfree_addr && sym_matches(name, "vfree"))
            boot->vfree_addr = (uint64_t)addr;
        else if (!boot->execmem_free_addr && sym_matches(name, "execmem_free"))
            boot->execmem_free_addr = (uint64_t)addr;
        else if (!boot->set_memory_x_addr && sym_matches(name, "set_memory_x"))
            boot->set_memory_x_addr = (uint64_t)addr;
        else if (!boot->set_memory_ro_addr && sym_matches(name, "set_memory_ro"))
            boot->set_memory_ro_addr = (uint64_t)addr;
        else if (!boot->set_memory_rw_addr && sym_matches(name, "set_memory_rw"))
            boot->set_memory_rw_addr = (uint64_t)addr;
        else if (!boot->aarch64_insn_patch_text_addr && sym_matches(name, "aarch64_insn_patch_text") == 2)
            boot->aarch64_insn_patch_text_addr = (uint64_t)addr;
        else if (!boot->aarch64_insn_patch_text_nosync_addr && sym_matches(name, "aarch64_insn_patch_text_nosync") == 2)
            boot->aarch64_insn_patch_text_nosync_addr = (uint64_t)addr;
        else if (!boot->synchronize_rcu_addr && sym_matches(name, "synchronize_rcu"))
            boot->synchronize_rcu_addr = (uint64_t)addr;
        else if (!boot->start_btf_addr && strcmp(name, "__start_BTF") == 0)
            boot->start_btf_addr = (uint64_t)addr;
        else if (!boot->stop_btf_addr && strcmp(name, "__stop_BTF") == 0)
            boot->stop_btf_addr = (uint64_t)addr;
        else if (!boot->breakpoint_handler_addr && sym_matches(name, "breakpoint_handler"))
            boot->breakpoint_handler_addr = (uint64_t)addr;
        else if (!boot->watchpoint_handler_addr && sym_matches(name, "watchpoint_handler"))
            boot->watchpoint_handler_addr = (uint64_t)addr;
        else if (!boot->single_step_handler_addr && sym_matches(name, "single_step_handler"))
            boot->single_step_handler_addr = (uint64_t)addr;
        else if (!boot->hw_bp_switch_addr && sym_matches(name, "hw_breakpoint_thread_switch"))
            boot->hw_bp_switch_addr = (uint64_t)addr;
        else if (!boot->schedule_tail_addr && sym_matches(name, "schedule_tail"))
            boot->schedule_tail_addr = (uint64_t)addr;
    }

    fclose(fp);

    if (!boot->prctl_addr && prctl_fallback)
        boot->prctl_addr = prctl_fallback;

    if (!any_nonzero)
        return -EACCES;

    if (boot->kallsyms_lookup_name)
        boot->flags |= KX_BOOT_F_KALLSYMS_VALID;

    if (!boot->start_btf_addr || !boot->stop_btf_addr)
        boot->flags |= KX_BOOT_F_NO_BTF;

    return 0;
}
