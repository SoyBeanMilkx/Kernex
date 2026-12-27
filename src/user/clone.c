#include "internal.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define KX_EI_NIDENT       16
#define KX_ELFCLASS64      2
#define KX_ELFDATA2LSB     1
#define KX_ET_REL          1
#define KX_EM_AARCH64      183

#define KX_SHT_NULL        0
#define KX_SHT_PROGBITS    1
#define KX_SHT_SYMTAB      2
#define KX_SHT_STRTAB      3
#define KX_SHT_RELA        4
#define KX_SHT_NOBITS      8

#define KX_SHN_UNDEF       0
#define KX_R_AARCH64_NONE  0

#define KX_ELF64_R_SYM(i)  ((uint32_t)((i) >> 32))
#define KX_ELF64_R_TYPE(i) ((uint32_t)((i) & 0xffffffffULL))

typedef struct {
    uint8_t  e_ident[KX_EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} kx_elf64_ehdr_t;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} kx_elf64_shdr_t;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} kx_elf64_sym_t;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} kx_elf64_rela_t;

#define KCFI_INIT_DEFAULT   0x36b1c5a6U
#define KCFI_INIT_NORM_INT  0x6fbb3035U

struct elf_view {
    const uint8_t         *buf;
    size_t                 len;
    const kx_elf64_ehdr_t *eh;
    const kx_elf64_shdr_t *shdrs;
    const char            *shstrtab;
    size_t                 shstrtab_len;
    int                    symtab_idx;
    const kx_elf64_sym_t  *syms;
    size_t                 nsyms;
    const char            *strtab;
    size_t                 strtab_len;
};

static int elf_sec_in_bounds(const struct elf_view *v, const kx_elf64_shdr_t *sh)
{
    if (sh->sh_type == KX_SHT_NOBITS)
        return 1;
    if (sh->sh_offset > v->len || sh->sh_size > v->len - sh->sh_offset)
        return 0;
    return 1;
}

static int elf_view_init(const uint8_t *buf, size_t len, struct elf_view *v)
{
    memset(v, 0, sizeof(*v));
    v->symtab_idx = -1;

    if (!buf || len < sizeof(kx_elf64_ehdr_t))
        return -EINVAL;

    const kx_elf64_ehdr_t *eh = (const kx_elf64_ehdr_t *)buf;
    if (eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L'  || eh->e_ident[3] != 'F')
        return -ENOEXEC;
    if (eh->e_ident[4] != KX_ELFCLASS64 || eh->e_ident[5] != KX_ELFDATA2LSB)
        return -ENOEXEC;
    if (eh->e_type != KX_ET_REL || eh->e_machine != KX_EM_AARCH64)
        return -ENOEXEC;
    if (eh->e_shentsize != sizeof(kx_elf64_shdr_t) || eh->e_shnum == 0)
        return -ENOEXEC;
    if (eh->e_shoff > len || (uint64_t)eh->e_shnum * sizeof(kx_elf64_shdr_t) > len - eh->e_shoff)
        return -ENOEXEC;
    if (eh->e_shstrndx >= eh->e_shnum)
        return -ENOEXEC;

    v->buf   = buf;
    v->len   = len;
    v->eh    = eh;
    v->shdrs = (const kx_elf64_shdr_t *)(buf + eh->e_shoff);

    const kx_elf64_shdr_t *shstr = &v->shdrs[eh->e_shstrndx];
    if (!elf_sec_in_bounds(v, shstr) || shstr->sh_size == 0)
        return -ENOEXEC;
    v->shstrtab     = (const char *)(buf + shstr->sh_offset);
    v->shstrtab_len = (size_t)shstr->sh_size;

    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        if (!elf_sec_in_bounds(v, &v->shdrs[i]))
            return -ENOEXEC;
        if (v->shdrs[i].sh_type == KX_SHT_SYMTAB) {
            v->symtab_idx = (int)i;
            v->syms  = (const kx_elf64_sym_t *)(buf + v->shdrs[i].sh_offset);
            v->nsyms = (size_t)(v->shdrs[i].sh_size / sizeof(kx_elf64_sym_t));
            if (v->shdrs[i].sh_link < eh->e_shnum) {
                const kx_elf64_shdr_t *st = &v->shdrs[v->shdrs[i].sh_link];
                if (elf_sec_in_bounds(v, st)) {
                    v->strtab     = (const char *)(buf + st->sh_offset);
                    v->strtab_len = (size_t)st->sh_size;
                }
            }
        }
    }

    return 0;
}

static const char *elf_sec_name(const struct elf_view *v, uint16_t idx)
{
    if (idx >= v->eh->e_shnum)
        return NULL;
    uint32_t off = v->shdrs[idx].sh_name;
    if (off >= v->shstrtab_len)
        return NULL;
    return v->shstrtab + off;
}

static int elf_find_sec(const struct elf_view *v, const char *name)
{
    for (uint16_t i = 0; i < v->eh->e_shnum; i++) {
        const char *sn = elf_sec_name(v, i);
        if (sn && strcmp(sn, name) == 0)
            return (int)i;
    }
    return -1;
}

static int elf_find_rela_for_sec(const struct elf_view *v, int target_sec_idx)
{
    if (target_sec_idx < 0)
        return -1;
    for (uint16_t i = 0; i < v->eh->e_shnum; i++) {
        if (v->shdrs[i].sh_type == KX_SHT_RELA &&
            (int)v->shdrs[i].sh_info == target_sec_idx)
            return (int)i;
    }
    return -1;
}

static const char *elf_sym_name(const struct elf_view *v, uint32_t sym_idx)
{
    if (!v->syms || !v->strtab || sym_idx >= v->nsyms)
        return NULL;
    uint32_t off = v->syms[sym_idx].st_name;
    if (off >= v->strtab_len)
        return NULL;
    return v->strtab + off;
}

static const char *modinfo_find(const uint8_t *sec, size_t len, const char *key_eq,
                                size_t *out_entry_off, size_t *out_entry_len)
{
    size_t klen = strlen(key_eq);
    size_t pos = 0;
    while (pos < len) {
        if (sec[pos] == '\0') {
            pos++;
            continue;
        }
        size_t end = pos;
        while (end < len && sec[end] != '\0')
            end++;
        size_t slen = end - pos;
        if (slen >= klen && memcmp(sec + pos, key_eq, klen) == 0) {
            if (out_entry_off)
                *out_entry_off = pos;
            if (out_entry_len)
                *out_entry_len = slen;
            return (const char *)(sec + pos + klen);
        }
        pos = end + 1;
    }
    return NULL;
}

static int read_u32_le(const uint8_t *p, uint32_t *out)
{
    *out = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return 0;
}

static void write_u32_le(uint8_t *p, uint32_t val)
{
    p[0] = (uint8_t)(val & 0xffU);
    p[1] = (uint8_t)((val >> 8) & 0xffU);
    p[2] = (uint8_t)((val >> 16) & 0xffU);
    p[3] = (uint8_t)((val >> 24) & 0xffU);
}

static int is_probable_kcfi_word(uint32_t w)
{
    if (w == 0U || w == 0xd503201fU || w == 0xd65f03c0U ||
        w == 0xd503233fU || w == 0xd503237fU || (w & 0xffffff3fU) == 0xd503241fU)
        return 0;
    return 1;
}

int kx_donor_parse_buf(const uint8_t *buf, size_t len, struct kx_donor_info *out)
{
    if (!buf || !out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->this_module_name_off = 0x18U;

    struct elf_view v;
    int rc = elf_view_init(buf, len, &v);
    if (rc != 0)
        return rc;

    int modinfo_idx = elf_find_sec(&v, ".modinfo");
    if (modinfo_idx < 0)
        return -ENOENT;
    const kx_elf64_shdr_t *mi_sh = &v.shdrs[modinfo_idx];
    const uint8_t *mi_data = buf + mi_sh->sh_offset;
    size_t vm_off = 0, vm_len = 0;
    const char *vm = modinfo_find(mi_data, (size_t)mi_sh->sh_size, "vermagic=", &vm_off, &vm_len);
    if (!vm)
        return -ENOENT;
    size_t vm_val_len = vm_len - strlen("vermagic=");
    if (vm_val_len >= sizeof(out->vermagic))
        vm_val_len = sizeof(out->vermagic) - 1;
    memcpy(out->vermagic, vm, vm_val_len);
    out->vermagic[vm_val_len] = '\0';

    int ver_idx = elf_find_sec(&v, "__versions");
    if (ver_idx >= 0) {
        const kx_elf64_shdr_t *vsh = &v.shdrs[ver_idx];
        const uint8_t *vdata = buf + vsh->sh_offset;
        size_t nent = (size_t)(vsh->sh_size / 64U);
        for (size_t i = 0; i < nent; i++) {
            const uint8_t *ent = vdata + i * 64U;
            if (strncmp((const char *)(ent + 8), "module_layout", 56) == 0) {
                uint32_t crc = 0;
                read_u32_le(ent, &crc);
                out->module_layout_crc = crc;
                out->has_module_layout_crc = 1;
                break;
            }
        }
    }

    int tm_idx = elf_find_sec(&v, ".gnu.linkonce.this_module");
    if (tm_idx < 0)
        return -ENOENT;
    const kx_elf64_shdr_t *tm_sh = &v.shdrs[tm_idx];
    out->this_module_size = (uint32_t)tm_sh->sh_size;

    const uint8_t *tm_data = buf + tm_sh->sh_offset;
    const char *mod_name = modinfo_find(mi_data, (size_t)mi_sh->sh_size, "name=", NULL, NULL);
    if (mod_name && mod_name[0]) {
        size_t mn_len = strlen(mod_name);
        for (size_t off = 0; off + mn_len + 1 <= (size_t)tm_sh->sh_size && off < 0x100; off += 4) {
            if (memcmp(tm_data + off, mod_name, mn_len) == 0 && tm_data[off + mn_len] == '\0') {
                out->this_module_name_off = (uint32_t)off;
                break;
            }
        }
    }

    int tm_rela_idx = elf_find_rela_for_sec(&v, tm_idx);
    uint32_t init_sym_idx = 0;
    uint32_t exit_sym_idx = 0;
    int has_init = 0;
    int has_exit = 0;

    if (tm_rela_idx >= 0) {
        const kx_elf64_shdr_t *rsh = &v.shdrs[tm_rela_idx];
        const kx_elf64_rela_t *relas = (const kx_elf64_rela_t *)(buf + rsh->sh_offset);
        size_t nrelas = (size_t)(rsh->sh_size / sizeof(kx_elf64_rela_t));

        for (size_t i = 0; i < nrelas; i++) {
            uint32_t sidx = KX_ELF64_R_SYM(relas[i].r_info);
            const char *sname = elf_sym_name(&v, sidx);
            if (!sname)
                continue;
            if (strcmp(sname, "init_module") == 0) {
                out->this_module_init_off = (uint32_t)relas[i].r_offset;
                init_sym_idx = sidx;
                has_init = 1;
            } else if (strcmp(sname, "cleanup_module") == 0) {
                out->this_module_exit_off = (uint32_t)relas[i].r_offset;
                exit_sym_idx = sidx;
                has_exit = 1;
            } else if (strcmp(sname, "__cfi_check") == 0) {
                out->this_module_cfi_check_off = (uint32_t)relas[i].r_offset;
                out->has_cfi_check = 1;
            }
        }
    }

    if (!has_init)
        return -ENOENT;

    if (out->has_cfi_check) {
        out->cfi_mode = KX_DONOR_CFI_LTO;
    } else if (v.syms && init_sym_idx < v.nsyms) {
        const kx_elf64_sym_t *isym = &v.syms[init_sym_idx];
        if (isym->st_shndx < v.eh->e_shnum && isym->st_value >= 4ULL) {
            const kx_elf64_shdr_t *tsh = &v.shdrs[isym->st_shndx];
            if (tsh->sh_type != KX_SHT_NOBITS && isym->st_value <= tsh->sh_size) {
                uint32_t init_pre = 0;
                read_u32_le(buf + tsh->sh_offset + isym->st_value - 4ULL, &init_pre);
                out->donor_init_kcfi_hash = init_pre;

                if (has_exit && exit_sym_idx < v.nsyms) {
                    const kx_elf64_sym_t *esym = &v.syms[exit_sym_idx];
                    if (esym->st_shndx < v.eh->e_shnum && esym->st_value >= 4ULL) {
                        const kx_elf64_shdr_t *esh = &v.shdrs[esym->st_shndx];
                        if (esh->sh_type != KX_SHT_NOBITS && esym->st_value <= esh->sh_size) {
                            read_u32_le(buf + esh->sh_offset + esym->st_value - 4ULL,
                                        &out->donor_exit_kcfi_hash);
                        }
                    }
                }

                if (init_pre == KCFI_INIT_DEFAULT) {
                    out->cfi_mode = KX_DONOR_CFI_KCFI_DEFAULT;
                } else if (init_pre == KCFI_INIT_NORM_INT) {
                    out->cfi_mode = KX_DONOR_CFI_KCFI_NORM_INT;
                } else if (is_probable_kcfi_word(init_pre) &&
                           (!has_exit || is_probable_kcfi_word(out->donor_exit_kcfi_hash))) {
                    out->cfi_mode = KX_DONOR_CFI_KCFI_CUSTOM;
                } else {
                    out->cfi_mode = KX_DONOR_CFI_NONE;
                }
            }
        }
    }

    return 0;
}

static int parse_donor_file(const char *path, struct kx_donor_info *out)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return -errno;

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -EIO;
    }
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > 32 * 1024 * 1024) {
        fclose(fp);
        return -EINVAL;
    }
    rewind(fp);

    uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
    if (!buf) {
        fclose(fp);
        return -ENOMEM;
    }
    size_t rd = fread(buf, 1, (size_t)fsz, fp);
    fclose(fp);
    if (rd != (size_t)fsz) {
        free(buf);
        return -EIO;
    }

    int rc = kx_donor_parse_buf(buf, (size_t)fsz, out);
    free(buf);
    if (rc == 0) {
        snprintf(out->donor_path, sizeof(out->donor_path), "%s", path);
    }
    return rc;
}

static int scan_donor_dir(const char *dir_path, int depth, struct kx_donor_info *out)
{
    if (depth > 2)
        return -ENOENT;
    DIR *d = opendir(dir_path);
    if (!d)
        return -ENOENT;

    struct dirent *ent;
    char full[512];
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
        struct stat st;
        if (stat(full, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (scan_donor_dir(full, depth + 1, out) == 0) {
                closedir(d);
                return 0;
            }
        } else if (S_ISREG(st.st_mode)) {
            size_t nlen = strlen(ent->d_name);
            if (nlen > 3 && strcmp(ent->d_name + nlen - 3, ".ko") == 0) {
                if (parse_donor_file(full, out) == 0) {
                    closedir(d);
                    return 0;
                }
            }
        }
    }

    closedir(d);
    return -ENOENT;
}

int kx_donor_find(const char *explicit_path, struct kx_donor_info *out)
{
    if (!out)
        return -EINVAL;
    if (explicit_path && explicit_path[0])
        return parse_donor_file(explicit_path, out);

    static const char *const k_dirs[] = {
        "/vendor_dlkm/lib/modules",
        "/system_dlkm/lib/modules",
        "/vendor/lib/modules",
        "/odm/lib/modules",
        "/lib/modules",
    };

    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); i++) {
        if (scan_donor_dir(k_dirs[i], 0, out) == 0)
            return 0;
    }
    return -ENOENT;
}

static int patch_kcfi_hashes(uint8_t *buf, size_t len, const struct kx_donor_info *donor)
{
    if (!donor)
        return 0;
    if (donor->cfi_mode != KX_DONOR_CFI_KCFI_NORM_INT &&
        donor->cfi_mode != KX_DONOR_CFI_KCFI_CUSTOM)
        return 0;

    struct elf_view v;
    if (elf_view_init(buf, len, &v) != 0)
        return -ENOEXEC;

    int alt_idx = elf_find_sec(&v, ".kx_cfi_alt");
    if (alt_idx < 0)
        return 0;
    int alt_rela_idx = elf_find_rela_for_sec(&v, alt_idx);
    if (alt_rela_idx < 0)
        return 0;

    const kx_elf64_shdr_t *ash = &v.shdrs[alt_idx];
    const kx_elf64_shdr_t *rsh = &v.shdrs[alt_rela_idx];
    size_t nent   = (size_t)(ash->sh_size / sizeof(struct kx_cfi_alt_entry));
    size_t nrelas = (size_t)(rsh->sh_size / sizeof(kx_elf64_rela_t));
    const kx_elf64_rela_t *relas = (const kx_elf64_rela_t *)(buf + rsh->sh_offset);

    for (size_t i = 0; i < nent; i++) {
        uint64_t ent_off = (uint64_t)i * sizeof(struct kx_cfi_alt_entry);
        struct kx_cfi_alt_entry ent;
        memcpy(&ent, buf + ash->sh_offset + ent_off, sizeof(ent));

        uint32_t sym_idx = 0;
        int64_t addend = 0;
        int found = 0;
        for (size_t r = 0; r < nrelas; r++) {
            if (relas[r].r_offset == ent_off) {
                sym_idx = KX_ELF64_R_SYM(relas[r].r_info);
                addend  = relas[r].r_addend;
                found = 1;
                break;
            }
        }
        if (!found || !v.syms || sym_idx >= v.nsyms)
            continue;

        const kx_elf64_sym_t *sym = &v.syms[sym_idx];
        const char *sname = elf_sym_name(&v, sym_idx);
        uint64_t func_off = sym->st_value + (uint64_t)addend;
        if (sym->st_shndx >= v.eh->e_shnum || func_off < 4ULL)
            continue;
        const kx_elf64_shdr_t *tsh = &v.shdrs[sym->st_shndx];
        if (tsh->sh_type == KX_SHT_NOBITS || func_off > tsh->sh_size)
            continue;

        uint8_t *hash_slot = buf + tsh->sh_offset + func_off - 4ULL;
        uint32_t cur_hash = 0;
        read_u32_le(hash_slot, &cur_hash);

        if (donor->cfi_mode == KX_DONOR_CFI_KCFI_NORM_INT) {
            if (cur_hash == ent.default_hash)
                write_u32_le(hash_slot, ent.norm_hash);
        } else if (donor->cfi_mode == KX_DONOR_CFI_KCFI_CUSTOM && sname) {
            if (strcmp(sname, "init_module") == 0 && donor->donor_init_kcfi_hash)
                write_u32_le(hash_slot, donor->donor_init_kcfi_hash);
            else if (strcmp(sname, "cleanup_module") == 0 && donor->donor_exit_kcfi_hash)
                write_u32_le(hash_slot, donor->donor_exit_kcfi_hash);
        }
    }

    return 0;
}

int kx_elf_prepare_ko(const uint8_t *in_buf, size_t in_len,
                      const struct kx_donor_info *donor,
                      const struct kx_boot_blob *boot,
                      const char *target_release,
                      int force_patch,
                      uint8_t **out_buf, size_t *out_len)
{
    if (!in_buf || in_len < sizeof(kx_elf64_ehdr_t) || !out_buf || !out_len)
        return -EINVAL;

    struct elf_view v;
    int rc = elf_view_init(in_buf, in_len, &v);
    if (rc != 0)
        return rc;

    int skip_donor_patch = 0;
    int modinfo_idx = elf_find_sec(&v, ".modinfo");
    if (!force_patch && modinfo_idx >= 0 && target_release && target_release[0]) {
        const kx_elf64_shdr_t *msh = &v.shdrs[modinfo_idx];
        const char *vm = modinfo_find(in_buf + msh->sh_offset, (size_t)msh->sh_size,
                                      "vermagic=", NULL, NULL);
        if (vm && strstr(vm, "kernex-universal") == NULL) {
            size_t rlen = strlen(target_release);
            if (strncmp(vm, target_release, rlen) == 0 &&
                (vm[rlen] == ' ' || vm[rlen] == '\0')) {
                skip_donor_patch = 1;
            }
        }
    }

    if (!skip_donor_patch && !donor)
        return -EINVAL;

    int tm_idx = elf_find_sec(&v, ".gnu.linkonce.this_module");
    size_t extra_bytes = 0;
    int need_relocate_tm = 0;
    if (!skip_donor_patch && tm_idx >= 0 && donor->this_module_size > v.shdrs[tm_idx].sh_size) {
        need_relocate_tm = 1;
        extra_bytes = ((size_t)donor->this_module_size + 63U) & ~(size_t)63U;
    }

    size_t new_len = ((in_len + 63U) & ~(size_t)63U) + extra_bytes;
    uint8_t *buf = (uint8_t *)calloc(1, new_len);
    if (!buf)
        return -ENOMEM;
    memcpy(buf, in_buf, in_len);

    kx_elf64_ehdr_t *eh = (kx_elf64_ehdr_t *)buf;
    kx_elf64_shdr_t *shdrs = (kx_elf64_shdr_t *)(buf + eh->e_shoff);

    if (boot) {
        int boot_idx = elf_find_sec(&v, ".kx_boot");
        if (boot_idx >= 0 && shdrs[boot_idx].sh_size >= sizeof(struct kx_boot_blob)) {
            memcpy(buf + shdrs[boot_idx].sh_offset, boot, sizeof(struct kx_boot_blob));
        }
    }

    if (skip_donor_patch) {
        *out_buf = buf;
        *out_len = in_len;
        return 0;
    }

    char mod_name[56];
    snprintf(mod_name, sizeof(mod_name), "kernex_mod");
    if (modinfo_idx >= 0) {
        const char *nm = modinfo_find(buf + shdrs[modinfo_idx].sh_offset,
                                      (size_t)shdrs[modinfo_idx].sh_size,
                                      "name=", NULL, NULL);
        if (nm && nm[0]) {
            snprintf(mod_name, sizeof(mod_name), "%s", nm);
        }
    }

    if (modinfo_idx >= 0 && donor->vermagic[0]) {
        uint8_t *mi = buf + shdrs[modinfo_idx].sh_offset;
        size_t mi_sz = (size_t)shdrs[modinfo_idx].sh_size;
        size_t vm_off = 0, vm_len = 0;
        if (modinfo_find(mi, mi_sz, "vermagic=", &vm_off, &vm_len)) {
            size_t cap = vm_len;
            while (vm_off + cap < mi_sz && mi[vm_off + cap] == '\0')
                cap++;
            char replacement[224];
            int n = snprintf(replacement, sizeof(replacement), "vermagic=%s", donor->vermagic);
            if (n > 0 && (size_t)n < cap) {
                memset(mi + vm_off, 0, cap);
                memcpy(mi + vm_off, replacement, (size_t)n + 1);
            } else {
                free(buf);
                return -ENOSPC;
            }
        }
    }

    int ver_idx = elf_find_sec(&v, "__versions");
    if (ver_idx >= 0 && donor->has_module_layout_crc) {
        uint8_t *vdata = buf + shdrs[ver_idx].sh_offset;
        size_t nent = (size_t)(shdrs[ver_idx].sh_size / 64U);
        for (size_t i = 0; i < nent; i++) {
            uint8_t *ent = vdata + i * 64U;
            if (strncmp((const char *)(ent + 8), "module_layout", 56) == 0) {
                write_u32_le(ent, donor->module_layout_crc);
                write_u32_le(ent + 4, 0U);
                break;
            }
        }
    }

    if (tm_idx >= 0 && donor->this_module_size > 0) {
        if (need_relocate_tm) {
            size_t new_off = (in_len + 63U) & ~(size_t)63U;
            shdrs[tm_idx].sh_offset = new_off;
            shdrs[tm_idx].sh_size   = donor->this_module_size;
        } else {
            shdrs[tm_idx].sh_size   = donor->this_module_size;
        }

        uint8_t *tm = buf + shdrs[tm_idx].sh_offset;
        memset(tm, 0, donor->this_module_size);
        if (donor->this_module_name_off + 56U <= donor->this_module_size) {
            size_t nlen = strlen(mod_name);
            if (nlen >= 56U)
                nlen = 55U;
            memcpy(tm + donor->this_module_name_off, mod_name, nlen);
            tm[donor->this_module_name_off + nlen] = '\0';
        }

        int tm_rela_idx = elf_find_rela_for_sec(&v, tm_idx);
        if (tm_rela_idx >= 0) {
            kx_elf64_rela_t *relas = (kx_elf64_rela_t *)(buf + shdrs[tm_rela_idx].sh_offset);
            size_t nrelas = (size_t)(shdrs[tm_rela_idx].sh_size / sizeof(kx_elf64_rela_t));
            for (size_t i = 0; i < nrelas; i++) {
                uint32_t sidx = KX_ELF64_R_SYM(relas[i].r_info);
                const char *sname = elf_sym_name(&v, sidx);
                if (!sname)
                    continue;
                if (strcmp(sname, "init_module") == 0) {
                    relas[i].r_offset = donor->this_module_init_off;
                } else if (strcmp(sname, "cleanup_module") == 0) {
                    relas[i].r_offset = donor->this_module_exit_off;
                } else if (strcmp(sname, "__cfi_check") == 0) {
                    if (donor->has_cfi_check) {
                        relas[i].r_offset = donor->this_module_cfi_check_off;
                    } else {
                        relas[i].r_offset = 0;
                        relas[i].r_info   = KX_R_AARCH64_NONE;
                        relas[i].r_addend = 0;
                    }
                }
            }
        }

        if (v.symtab_idx >= 0) {
            kx_elf64_sym_t *msyms = (kx_elf64_sym_t *)(buf + shdrs[v.symtab_idx].sh_offset);
            for (size_t i = 0; i < v.nsyms; i++) {
                const char *sn = elf_sym_name(&v, (uint32_t)i);
                if (sn && strcmp(sn, "__this_module") == 0) {
                    msyms[i].st_size = donor->this_module_size;
                    break;
                }
            }
        }
    }

    rc = patch_kcfi_hashes(buf, need_relocate_tm ? new_len : in_len, donor);
    if (rc != 0) {
        free(buf);
        return rc;
    }

    *out_buf = buf;
    *out_len = need_relocate_tm ? new_len : in_len;
    return 0;
}
