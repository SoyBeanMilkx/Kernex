#include "user.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int patch_kcfi_hashes(uint8_t *buf, size_t len, const struct kx_donor_info *donor) {
	if (!donor)
		return 0;
	if (donor->cfi_mode != KX_DONOR_CFI_KCFI_NORM_INT &&
		donor->cfi_mode != KX_DONOR_CFI_KCFI_CUSTOM)
		return 0;

	struct kx_elf_view v;
	if (kx_elf_view_init(buf, len, &v) != 0)
		return -ENOEXEC;

	int alt_idx = kx_elf_find_sec(&v, ".kx_cfi_alt");
	if (alt_idx < 0)
		return 0;
	int alt_rela_idx = kx_elf_find_rela_for_sec(&v, alt_idx);
	if (alt_rela_idx < 0)
		return 0;

	const kx_elf64_shdr_t *ash = &v.shdrs[alt_idx];
	const kx_elf64_shdr_t *rsh = &v.shdrs[alt_rela_idx];
	if (ash->sh_type == KX_SHT_NOBITS || ash->sh_size < sizeof(struct kx_cfi_alt_entry))
		return 0;
	size_t nent = (size_t)(ash->sh_size / sizeof(struct kx_cfi_alt_entry));
	size_t nrelas = (size_t)(rsh->sh_size / sizeof(kx_elf64_rela_t));
	const kx_elf64_rela_t *relas = (const kx_elf64_rela_t *)(buf + rsh->sh_offset);
	size_t unpatched_custom = 0;

	for (size_t i = 0; i < nent; i++) {
		uint64_t ent_off = (uint64_t)i * sizeof(struct kx_cfi_alt_entry);
		struct kx_cfi_alt_entry ent;
		memcpy(&ent, buf + ash->sh_offset + ent_off, sizeof(ent));

		uint32_t sym_idx = 0;
		int64_t addend = 0;
		int found = 0;
		for (size_t r = 0; r < nrelas; r++) {
			if (relas[r].r_offset == ent_off &&
				KX_ELF64_R_TYPE(relas[r].r_info) == KX_R_AARCH64_ABS64) {
				sym_idx = KX_ELF64_R_SYM(relas[r].r_info);
				addend = relas[r].r_addend;
				found = 1;
				break;
			}
		}
		if (!found || !v.syms || sym_idx >= v.nsyms)
			continue;

		const kx_elf64_sym_t *sym = &v.syms[sym_idx];
		if (sym->st_shndx == KX_SHN_UNDEF || sym->st_shndx >= v.eh->e_shnum)
			continue;

		uint64_t func_off = 0;
		if (addend >= 0) {
			if ((uint64_t)addend > UINT64_MAX - sym->st_value)
				continue;
			func_off = sym->st_value + (uint64_t)addend;
		} else {
			uint64_t neg = (uint64_t)(-(addend + 1)) + 1ULL;
			if (neg > sym->st_value)
				continue;
			func_off = sym->st_value - neg;
		}
		if (func_off < 4ULL)
			continue;

		const kx_elf64_shdr_t *tsh = &v.shdrs[sym->st_shndx];
		if (tsh->sh_type == KX_SHT_NOBITS || func_off > tsh->sh_size)
			continue;

		uint8_t *hash_slot = buf + tsh->sh_offset + func_off - 4ULL;
		uint32_t cur_hash = 0;
		kx_read_u32_le(hash_slot, &cur_hash);

		if (donor->cfi_mode == KX_DONOR_CFI_KCFI_NORM_INT) {
			/* Linux 6.6+/6.12: rewrite default KCFI hash to normalize-integers hash */
			if (cur_hash == ent.default_hash)
				kx_write_u32_le(hash_slot, ent.norm_hash);
		} else if (donor->cfi_mode == KX_DONOR_CFI_KCFI_CUSTOM) {
			/* Custom KCFI build: clone donor init/exit preamble directly */
			const char *sname = kx_elf_sym_name(&v, sym_idx);
			if (sname && strcmp(sname, "init_module") == 0 &&
				donor->donor_init_kcfi_hash)
				kx_write_u32_le(hash_slot, donor->donor_init_kcfi_hash);
			else if (sname && strcmp(sname, "cleanup_module") == 0 &&
				 donor->donor_exit_kcfi_hash)
				kx_write_u32_le(hash_slot, donor->donor_exit_kcfi_hash);
			else
				unpatched_custom++;
		}
	}

	if (unpatched_custom > 0) {
		fprintf(stderr,
			"[cortex] warn: custom KCFI kernel detected; %zu extra .kx_cfi_alt "
			"callback(s) were not patched (only init_module/cleanup_module can be "
			"cloned from donor)\n",
			unpatched_custom);
	}

	return 0;
}

int kx_elf_prepare_ko(const uint8_t *in_buf, size_t in_len, const struct kx_donor_info *donor,
	const struct kx_boot_blob *boot, const char *target_release, int force_patch,
	uint8_t **out_buf, size_t *out_len) {
	if (!in_buf || in_len < sizeof(kx_elf64_ehdr_t) || !out_buf || !out_len)
		return -EINVAL;

	struct kx_elf_view v;
	int rc = kx_elf_view_init(in_buf, in_len, &v);
	if (rc != 0)
		return rc;

	int skip_donor_patch = 0;
	int modinfo_idx = kx_elf_find_sec(&v, ".modinfo");
	if (!force_patch && modinfo_idx >= 0 && target_release && target_release[0]) {
		const kx_elf64_shdr_t *msh = &v.shdrs[modinfo_idx];
		const char *vm = kx_modinfo_find(
			in_buf + msh->sh_offset, (size_t)msh->sh_size, "vermagic=", NULL, NULL);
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

	int tm_idx = kx_elf_find_sec(&v, ".gnu.linkonce.this_module");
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
		int boot_idx = kx_elf_find_sec(&v, ".kx_boot");
		if (boot_idx >= 0 && shdrs[boot_idx].sh_size >= sizeof(struct kx_boot_blob))
			memcpy(buf + shdrs[boot_idx].sh_offset, boot, sizeof(struct kx_boot_blob));
	}

	if (skip_donor_patch) {
		*out_buf = buf;
		*out_len = in_len;
		return 0;
	}

	char mod_name[56];
	snprintf(mod_name, sizeof(mod_name), "kernex_mod");
	if (modinfo_idx >= 0) {
		const char *nm = kx_modinfo_find(buf + shdrs[modinfo_idx].sh_offset,
			(size_t)shdrs[modinfo_idx].sh_size, "name=", NULL, NULL);
		if (nm && nm[0])
			snprintf(mod_name, sizeof(mod_name), "%s", nm);
	}

	if (modinfo_idx >= 0 && donor->vermagic[0]) {
		uint8_t *mi = buf + shdrs[modinfo_idx].sh_offset;
		size_t mi_sz = (size_t)shdrs[modinfo_idx].sh_size;
		size_t vm_off = 0, vm_len = 0;
		if (kx_modinfo_find(mi, mi_sz, "vermagic=", &vm_off, &vm_len)) {
			size_t cap = vm_len;
			while (vm_off + cap < mi_sz && mi[vm_off + cap] == '\0')
				cap++;
			char replacement[224];
			int n = snprintf(
				replacement, sizeof(replacement), "vermagic=%s", donor->vermagic);
			if (n > 0 && (size_t)n < cap) {
				memset(mi + vm_off, 0, cap);
				memcpy(mi + vm_off, replacement, (size_t)n + 1);
			} else {
				free(buf);
				return -ENOSPC;
			}
		}
	}

	int ver_idx = kx_elf_find_sec(&v, "__versions");
	if (ver_idx >= 0 && donor->has_module_layout_crc) {
		uint8_t *vdata = buf + shdrs[ver_idx].sh_offset;
		size_t nent = (size_t)(shdrs[ver_idx].sh_size / 64U);
		for (size_t i = 0; i < nent; i++) {
			uint8_t *ent = vdata + i * 64U;
			if (strncmp((const char *)(ent + 8), "module_layout", 56) == 0) {
				kx_write_u32_le(ent, donor->module_layout_crc);
				kx_write_u32_le(ent + 4, 0U);
				break;
			}
		}
	}

	if (tm_idx >= 0 && donor->this_module_size > 0) {
		if (need_relocate_tm) {
			size_t new_off = (in_len + 63U) & ~(size_t)63U;
			shdrs[tm_idx].sh_offset = new_off;
			shdrs[tm_idx].sh_size = donor->this_module_size;
		} else {
			shdrs[tm_idx].sh_size = donor->this_module_size;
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

		int tm_rela_idx = kx_elf_find_rela_for_sec(&v, tm_idx);
		if (tm_rela_idx >= 0) {
			kx_elf64_rela_t *relas =
				(kx_elf64_rela_t *)(buf + shdrs[tm_rela_idx].sh_offset);
			size_t nrelas =
				(size_t)(shdrs[tm_rela_idx].sh_size / sizeof(kx_elf64_rela_t));
			for (size_t i = 0; i < nrelas; i++) {
				uint32_t sidx = KX_ELF64_R_SYM(relas[i].r_info);
				const char *sname = kx_elf_sym_name(&v, sidx);
				if (!sname)
					continue;
				if (strcmp(sname, "init_module") == 0) {
					relas[i].r_offset = donor->this_module_init_off;
				} else if (strcmp(sname, "cleanup_module") == 0) {
					relas[i].r_offset = donor->this_module_exit_off;
				} else if (strcmp(sname, "__cfi_check") == 0) {
					/* Linux 5.10-5.15 LTO-CFI keeps rela; 6.1+ KCFI clears it
					 */
					if (donor->has_cfi_check) {
						relas[i].r_offset =
							donor->this_module_cfi_check_off;
					} else {
						relas[i].r_offset = 0;
						relas[i].r_info = KX_R_AARCH64_NONE;
						relas[i].r_addend = 0;
					}
				}
			}
		}

		if (v.symtab_idx >= 0) {
			kx_elf64_sym_t *msyms =
				(kx_elf64_sym_t *)(buf + shdrs[v.symtab_idx].sh_offset);
			for (size_t i = 0; i < v.nsyms; i++) {
				const char *sn = kx_elf_sym_name(&v, (uint32_t)i);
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
