#ifndef CORTEX_INTERNAL_H
#define CORTEX_INTERNAL_H

#include "kernex.h"
#include "../core/proto.h"

enum kx_donor_cfi_mode {
    KX_DONOR_CFI_NONE          = 0,
    KX_DONOR_CFI_LTO           = 1, /* 5.10 / 5.15 LTO-CFI (__cfi_check) */
    KX_DONOR_CFI_KCFI_DEFAULT  = 2, /* 6.1+ Clang KCFI default hashes */
    KX_DONOR_CFI_KCFI_NORM_INT = 3, /* 6.6+/6.12 CONFIG_CFI_ICALL_NORMALIZE_INTEGERS */
    KX_DONOR_CFI_KCFI_CUSTOM   = 4, /* Unknown/custom KCFI init/exit hash cloned directly */
};

struct kx_donor_info {
    char     donor_path[256];
    char     vermagic[192];
    uint32_t module_layout_crc;
    int      has_module_layout_crc;
    uint32_t this_module_size;
    uint32_t this_module_name_off;
    uint32_t this_module_init_off;
    uint32_t this_module_exit_off;
    uint32_t this_module_cfi_check_off;
    int      has_cfi_check;
    enum kx_donor_cfi_mode cfi_mode;
    uint32_t donor_init_kcfi_hash;
    uint32_t donor_exit_kcfi_hash;
};

struct kx_load_opts {
    const char *donor_ko_path; /* Optional explicit donor .ko path; NULL = auto-scan */
    const char *module_params; /* Optional init_module params string; NULL = "" */
    const char *lock_path;     /* Optional flock path; NULL = default */
    int         force_patch;   /* 1 = force clone patch even if vermagic matches */
    int         verbose;       /* 1 = log diagnostic steps to stderr */
};

int kx_user_discover(struct kx_discover_reply *out);
int kx_user_decompress_gz(const uint8_t *gz_buf, size_t gz_len,
                          uint8_t **out_buf, size_t *out_len);
int kx_user_load_ko_mem(const uint8_t *ko_buf, size_t ko_len,
                        const struct kx_load_opts *opts);
int kx_user_load_ko_gz(const uint8_t *gz_buf, size_t gz_len,
                       const struct kx_load_opts *opts);
int kx_user_unload_ko(const char *module_name, const struct kx_load_opts *opts);

int kx_donor_parse_buf(const uint8_t *buf, size_t len, struct kx_donor_info *out);
int kx_donor_find(const char *explicit_path, struct kx_donor_info *out);
int kx_elf_prepare_ko(const uint8_t *in_buf, size_t in_len,
                      const struct kx_donor_info *donor,
                      const struct kx_boot_blob *boot,
                      const char *target_release,
                      int force_patch,
                      uint8_t **out_buf, size_t *out_len);
int kx_kallsyms_fill_boot(const char *kallsyms_path, struct kx_boot_blob *boot);

#endif
