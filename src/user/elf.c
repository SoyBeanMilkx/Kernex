#include "user.h"

#include <errno.h>
#include <string.h>

static int sec_in_bounds(const struct kx_elf_view *v, const kx_elf64_shdr_t *sh) {
	if (sh->sh_type == KX_SHT_NOBITS)
		return 1;
	if (sh->sh_offset > v->len || sh->sh_size > v->len - sh->sh_offset)
		return 0;
	return 1;
}

static const char *sec_name(const struct kx_elf_view *v, uint16_t idx) {
	if (idx >= v->eh->e_shnum)
		return NULL;
	uint32_t off = v->shdrs[idx].sh_name;
	if (off >= v->shstrtab_len)
		return NULL;
	return v->shstrtab + off;
}

int kx_elf_view_init(const uint8_t *buf, size_t len, struct kx_elf_view *v) {
	memset(v, 0, sizeof(*v));
	v->symtab_idx = -1;

	if (!buf || len < sizeof(kx_elf64_ehdr_t))
		return -EINVAL;

	const kx_elf64_ehdr_t *eh = (const kx_elf64_ehdr_t *)buf;
	if (eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' || eh->e_ident[2] != 'L' ||
		eh->e_ident[3] != 'F')
		return -ENOEXEC;
	if (eh->e_ident[4] != KX_ELFCLASS64 || eh->e_ident[5] != KX_ELFDATA2LSB)
		return -ENOEXEC;
	if (eh->e_type != KX_ET_REL || eh->e_machine != KX_EM_AARCH64)
		return -ENOEXEC;
	if (eh->e_shentsize != sizeof(kx_elf64_shdr_t) || eh->e_shnum == 0)
		return -ENOEXEC;
	if (eh->e_shoff > len ||
		(uint64_t)eh->e_shnum * sizeof(kx_elf64_shdr_t) > len - eh->e_shoff)
		return -ENOEXEC;
	if (eh->e_shstrndx >= eh->e_shnum)
		return -ENOEXEC;

	v->buf = buf;
	v->len = len;
	v->eh = eh;
	v->shdrs = (const kx_elf64_shdr_t *)(buf + eh->e_shoff);

	const kx_elf64_shdr_t *shstr = &v->shdrs[eh->e_shstrndx];
	if (!sec_in_bounds(v, shstr) || shstr->sh_size == 0)
		return -ENOEXEC;
	v->shstrtab = (const char *)(buf + shstr->sh_offset);
	v->shstrtab_len = (size_t)shstr->sh_size;

	for (uint16_t i = 0; i < eh->e_shnum; i++) {
		if (!sec_in_bounds(v, &v->shdrs[i]))
			return -ENOEXEC;
		if (v->shdrs[i].sh_type == KX_SHT_SYMTAB) {
			v->symtab_idx = (int)i;
			v->syms = (const kx_elf64_sym_t *)(buf + v->shdrs[i].sh_offset);
			v->nsyms = (size_t)(v->shdrs[i].sh_size / sizeof(kx_elf64_sym_t));
			if (v->shdrs[i].sh_link < eh->e_shnum) {
				const kx_elf64_shdr_t *st = &v->shdrs[v->shdrs[i].sh_link];
				if (sec_in_bounds(v, st)) {
					v->strtab = (const char *)(buf + st->sh_offset);
					v->strtab_len = (size_t)st->sh_size;
				}
			}
		}
	}

	return 0;
}

int kx_elf_find_sec(const struct kx_elf_view *v, const char *name) {
	for (uint16_t i = 0; i < v->eh->e_shnum; i++) {
		const char *sn = sec_name(v, i);
		if (sn && strcmp(sn, name) == 0)
			return (int)i;
	}
	return -1;
}

int kx_elf_find_rela_for_sec(const struct kx_elf_view *v, int target_sec_idx) {
	if (target_sec_idx < 0)
		return -1;
	for (uint16_t i = 0; i < v->eh->e_shnum; i++) {
		if (v->shdrs[i].sh_type == KX_SHT_RELA &&
			(int)v->shdrs[i].sh_info == target_sec_idx)
			return (int)i;
	}
	return -1;
}

const char *kx_elf_sym_name(const struct kx_elf_view *v, uint32_t sym_idx) {
	if (!v->syms || !v->strtab || sym_idx >= v->nsyms)
		return NULL;
	uint32_t off = v->syms[sym_idx].st_name;
	if (off >= v->strtab_len)
		return NULL;
	return v->strtab + off;
}

const char *kx_modinfo_find(const uint8_t *sec, size_t len, const char *key_eq,
	size_t *out_entry_off, size_t *out_entry_len) {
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

int kx_read_u32_le(const uint8_t *p, uint32_t *out) {
	*out = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
	return 0;
}

void kx_write_u32_le(uint8_t *p, uint32_t val) {
	p[0] = (uint8_t)(val & 0xffU);
	p[1] = (uint8_t)((val >> 8) & 0xffU);
	p[2] = (uint8_t)((val >> 16) & 0xffU);
	p[3] = (uint8_t)((val >> 24) & 0xffU);
}
