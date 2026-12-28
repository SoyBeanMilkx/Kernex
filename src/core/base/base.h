#ifndef KERNEX_BASE_H
#define KERNEX_BASE_H

#include "core.h"

#if !defined(KX_HOST_TEST)
#pragma GCC visibility push(hidden)
#endif

#define BTF_MAGIC   0xeb9fU
#define BTF_VERSION 1U

#define BTF_KIND_UNKN       0U
#define BTF_KIND_INT        1U
#define BTF_KIND_PTR        2U
#define BTF_KIND_ARRAY      3U
#define BTF_KIND_STRUCT     4U
#define BTF_KIND_UNION      5U
#define BTF_KIND_ENUM       6U
#define BTF_KIND_FWD        7U
#define BTF_KIND_TYPEDEF    8U
#define BTF_KIND_VOLATILE   9U
#define BTF_KIND_CONST      10U
#define BTF_KIND_RESTRICT   11U
#define BTF_KIND_FUNC       12U
#define BTF_KIND_FUNC_PROTO 13U
#define BTF_KIND_VAR        14U
#define BTF_KIND_DATASEC    15U
#define BTF_KIND_FLOAT      16U
#define BTF_KIND_DECL_TAG   17U
#define BTF_KIND_TYPE_TAG   18U
#define BTF_KIND_ENUM64     19U

#define BTF_INFO_KIND(info)  (((info) >> 24) & 0x1fU)
#define BTF_INFO_VLEN(info)  ((info) & 0xffffU)
#define BTF_INFO_KFLAG(info) (((info) >> 31) & 1U)

#define BTF_MEMBER_BITFIELD_SIZE(val) ((val) >> 24)
#define BTF_MEMBER_BIT_OFFSET(val)    ((val) & 0xffffffU)

struct btf_header {
	uint16_t magic;
	uint8_t version;
	uint8_t flags;
	uint32_t hdr_len;
	uint32_t type_off;
	uint32_t type_len;
	uint32_t str_off;
	uint32_t str_len;
};

struct btf_type {
	uint32_t name_off;
	uint32_t info;
	union {
		uint32_t size;
		uint32_t type;
	};
};

struct btf_array {
	uint32_t type;
	uint32_t index_type;
	uint32_t nelems;
};

struct btf_member {
	uint32_t name_off;
	uint32_t type;
	uint32_t offset;
};

struct btf_enum {
	uint32_t name_off;
	int32_t val;
};

struct btf_enum64 {
	uint32_t name_off;
	uint32_t val_lo32;
	uint32_t val_hi32;
};

struct btf_param {
	uint32_t name_off;
	uint32_t type;
};

struct btf_var {
	uint32_t linkage;
};

struct btf_var_secinfo {
	uint32_t type;
	uint32_t offset;
	uint32_t size;
};

struct btf_decl_tag {
	int32_t component_idx;
};

struct kx_btf_state {
	const uint8_t *types_base;
	uint32_t types_len;
	const char *str_base;
	uint32_t str_len;
	uint32_t *type_offs;
	uint32_t nr_types;
	int32_t ready;
};

struct fuzzy_ctx {
	const char *base_name;
	size_t base_len;
	uint64_t found_addr;
};

#ifdef KX_HOST_TEST
typedef uint64_t (*kx_test_p2v_fn_t)(uint64_t pa);
#endif

#if !defined(KX_HOST_TEST)
#pragma GCC visibility pop
#endif

#endif
