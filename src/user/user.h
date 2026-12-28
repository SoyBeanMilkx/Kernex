#ifndef KERNEX_USER_H
#define KERNEX_USER_H

#include "../core/proto.h"
#include "kernex.h"

#include <signal.h>

#if defined(__linux__)
#include <sys/syscall.h>
#ifndef __NR_init_module
#define __NR_init_module 105
#endif
#ifndef __NR_delete_module
#define __NR_delete_module 106
#endif
#endif

#define KX_GZ_MAX_OUTPUT_SIZE (32U * 1024U * 1024U)

#define KX_EI_NIDENT   16
#define KX_ELFCLASS64  2
#define KX_ELFDATA2LSB 1
#define KX_ET_REL      1
#define KX_EM_AARCH64  183

#define KX_SHT_NULL     0
#define KX_SHT_PROGBITS 1
#define KX_SHT_SYMTAB   2
#define KX_SHT_STRTAB   3
#define KX_SHT_RELA     4
#define KX_SHT_NOBITS   8

#define KX_SHN_UNDEF       0
#define KX_R_AARCH64_NONE  0
#define KX_R_AARCH64_ABS64 257

#define KX_ELF64_R_SYM(i)  ((uint32_t)((i) >> 32))
#define KX_ELF64_R_TYPE(i) ((uint32_t)((i) & 0xffffffffULL))

#define KCFI_INIT_DEFAULT  0x36b1c5a6U /* Linux 6.1+ default KCFI */
#define KCFI_INIT_NORM_INT 0x6fbb3035U /* Linux 6.6+/6.12 CONFIG_CFI_ICALL_NORMALIZE_INTEGERS */

typedef struct {
	uint8_t e_ident[KX_EI_NIDENT];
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
	uint8_t st_info;
	uint8_t st_other;
	uint16_t st_shndx;
	uint64_t st_value;
	uint64_t st_size;
} kx_elf64_sym_t;

typedef struct {
	uint64_t r_offset;
	uint64_t r_info;
	int64_t r_addend;
} kx_elf64_rela_t;

struct kx_elf_view {
	const uint8_t *buf;
	size_t len;
	const kx_elf64_ehdr_t *eh;
	const kx_elf64_shdr_t *shdrs;
	const char *shstrtab;
	size_t shstrtab_len;
	int symtab_idx;
	const kx_elf64_sym_t *syms;
	size_t nsyms;
	const char *strtab;
	size_t strtab_len;
};

enum kx_donor_cfi_mode {
	KX_DONOR_CFI_NONE = 0,
	KX_DONOR_CFI_LTO = 1,           /* 5.10 / 5.15 LTO-CFI (__cfi_check) */
	KX_DONOR_CFI_KCFI_DEFAULT = 2,  /* 6.1+ Clang KCFI default hashes */
	KX_DONOR_CFI_KCFI_NORM_INT = 3, /* 6.6+/6.12 CONFIG_CFI_ICALL_NORMALIZE_INTEGERS */
	KX_DONOR_CFI_KCFI_CUSTOM = 4,   /* Unknown/custom KCFI init/exit hash cloned directly */
};

struct kx_donor_info {
	char donor_path[256];
	char vermagic[192];
	uint32_t module_layout_crc;
	int has_module_layout_crc;
	uint32_t this_module_size;
	uint32_t this_module_name_off;
	uint32_t this_module_init_off;
	uint32_t this_module_exit_off;
	uint32_t this_module_cfi_check_off;
	int has_cfi_check;
	enum kx_donor_cfi_mode cfi_mode;
	uint32_t donor_init_kcfi_hash;
	uint32_t donor_exit_kcfi_hash;
};

struct kx_load_opts {
	const char *donor_ko_path; /* Optional explicit donor .ko path; NULL = auto-scan */
	const char *module_params; /* Optional init_module params string; NULL = "" */
	const char *lock_path;     /* Optional flock path; NULL = default */
	int force_patch;           /* 1 = force clone patch even if vermagic matches */
	int verbose;               /* 1 = log diagnostic steps to stderr */
};

enum kx_cli_action {
	KX_ACTION_RUN = 0,
	KX_ACTION_STATUS,
	KX_ACTION_UNLOAD,
	KX_ACTION_HELP,
};

struct kx_cli_args {
	struct kx_load_opts load_opts;
	enum kx_cli_action action;
	int keep_ko;
	int app_argc;
	char **app_argv;
};

struct kx_run_ops {
	int (*load_gz)(const uint8_t *gz_buf, size_t gz_len, const struct kx_load_opts *opts);
	int (*unload_ko)(const char *module_name, const struct kx_load_opts *opts);
	int (*print_status)(int concise);
	kx_app_main_fn_t app_main;
	kx_app_exit_fn_t app_exit;
	int install_handlers;
};

struct kx_run_state {
	volatile sig_atomic_t ko_loaded;
	volatile sig_atomic_t keep_ko;
	volatile sig_atomic_t ko_unloaded;
	volatile sig_atomic_t app_started;
	volatile sig_atomic_t app_exited;
	volatile sig_atomic_t stop_requested;
	volatile sig_atomic_t unload_rc;
	struct kx_load_opts load_opts;
	struct kx_run_ops ops;
};

enum kx_cli_opt_id {
	KX_OPT_KEEP = 0,
	KX_OPT_UNLOAD,
	KX_OPT_STATUS,
	KX_OPT_DONOR,
	KX_OPT_FORCE_PATCH,
	KX_OPT_VERBOSE,
	KX_OPT_HELP,
};

struct kx_cli_opt_spec {
	enum kx_cli_opt_id id;
	const char *name;
	const char *short_opt;
	const char *arg_name;
	const char *desc;
};

void kx_cli_print_help(const char *prog, const char *mod_name, int pure_module);
int kx_cli_parse(
	int argc, char **argv, int pure_module, struct kx_cli_args *out, const char **out_bad_arg);
int kx_run_with_ops(int argc, char **argv, const struct kx_run_ops *ops);
int kx_cortex_main(int argc, char **argv);

int kx_elf_view_init(const uint8_t *buf, size_t len, struct kx_elf_view *v);
int kx_elf_find_sec(const struct kx_elf_view *v, const char *name);
int kx_elf_find_rela_for_sec(const struct kx_elf_view *v, int target_sec_idx);
const char *kx_elf_sym_name(const struct kx_elf_view *v, uint32_t sym_idx);
const char *kx_modinfo_find(const uint8_t *sec, size_t len, const char *key_eq,
	size_t *out_entry_off, size_t *out_entry_len);
int kx_read_u32_le(const uint8_t *p, uint32_t *out);
void kx_write_u32_le(uint8_t *p, uint32_t val);

int kx_user_discover(struct kx_discover_reply *out);
int kx_user_status(struct kx_status_snapshot *out);
int kx_user_decompress_gz(const uint8_t *gz_buf, size_t gz_len, uint8_t **out_buf, size_t *out_len);
int kx_user_load_ko_mem(const uint8_t *ko_buf, size_t ko_len, const struct kx_load_opts *opts);
int kx_user_load_ko_gz(const uint8_t *gz_buf, size_t gz_len, const struct kx_load_opts *opts);
int kx_user_unload_ko(const char *module_name, const struct kx_load_opts *opts);

int kx_donor_parse_buf(const uint8_t *buf, size_t len, struct kx_donor_info *out);
int kx_donor_find(const char *explicit_path, struct kx_donor_info *out);
int kx_elf_prepare_ko(const uint8_t *in_buf, size_t in_len, const struct kx_donor_info *donor,
	const struct kx_boot_blob *boot, const char *target_release, int force_patch,
	uint8_t **out_buf, size_t *out_len);
int kx_kallsyms_fill_boot(const char *kallsyms_path, struct kx_boot_blob *boot);

#endif
