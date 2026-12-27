#include "internal.h"

#define BTF_MAGIC           0xeb9fU
#define BTF_VERSION         1U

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
    uint8_t  version;
    uint8_t  flags;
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
    int32_t  val;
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
    uint32_t       types_len;
    const char    *str_base;
    uint32_t       str_len;
    uint32_t      *type_offs;
    uint32_t       nr_types;
    int32_t        ready;
};

static struct kx_btf_state g_btf;

static inline const char *btf_str(uint32_t off)
{
    if (!g_btf.ready || off >= g_btf.str_len)
        return NULL;
    return g_btf.str_base + off;
}

static inline const struct btf_type *btf_type_by_id(uint32_t id)
{
    if (!g_btf.ready || id == 0 || id > g_btf.nr_types)
        return NULL;
    uint32_t off = g_btf.type_offs[id];
    if (off + sizeof(struct btf_type) > g_btf.types_len)
        return NULL;
    return (const struct btf_type *)(g_btf.types_base + off);
}

static int32_t btf_type_extra_size(const struct btf_type *t, uint32_t *out_extra)
{
    uint32_t kind = BTF_INFO_KIND(t->info);
    uint32_t vlen = BTF_INFO_VLEN(t->info);
    uint64_t extra = 0;

    switch (kind) {
    case BTF_KIND_INT:
        extra = sizeof(uint32_t);
        break;
    case BTF_KIND_PTR:
    case BTF_KIND_FWD:
    case BTF_KIND_TYPEDEF:
    case BTF_KIND_VOLATILE:
    case BTF_KIND_CONST:
    case BTF_KIND_RESTRICT:
    case BTF_KIND_FUNC:
    case BTF_KIND_FLOAT:
    case BTF_KIND_TYPE_TAG:
        extra = 0;
        break;
    case BTF_KIND_ARRAY:
        extra = sizeof(struct btf_array);
        break;
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:
        extra = (uint64_t)vlen * sizeof(struct btf_member);
        break;
    case BTF_KIND_ENUM:
        extra = (uint64_t)vlen * sizeof(struct btf_enum);
        break;
    case BTF_KIND_FUNC_PROTO:
        extra = (uint64_t)vlen * sizeof(struct btf_param);
        break;
    case BTF_KIND_VAR:
        extra = sizeof(struct btf_var);
        break;
    case BTF_KIND_DATASEC:
        extra = (uint64_t)vlen * sizeof(struct btf_var_secinfo);
        break;
    case BTF_KIND_DECL_TAG:
        extra = sizeof(struct btf_decl_tag);
        break;
    case BTF_KIND_ENUM64:
        extra = (uint64_t)vlen * sizeof(struct btf_enum64);
        break;
    default:
        return -KX_EINVAL;
    }

    if (extra > 0x7fffffffULL)
        return -KX_EINVAL;
    *out_extra = (uint32_t)extra;
    return KX_OK;
}

void kx_btf_reset(void)
{
    if (g_btf.type_offs) {
        kx_kutil_free(g_btf.type_offs, KX_ALLOC_VMALLOC);
        g_btf.type_offs = NULL;
    }
    kx_memset(&g_btf, 0, sizeof(g_btf));
}

int32_t kx_btf_init_buf(const void *btf_data, uint64_t btf_len)
{
    kx_btf_reset();

    if (!btf_data || btf_len < sizeof(struct btf_header))
        return -KX_ENODEV;

    const uint8_t *base = (const uint8_t *)btf_data;
    struct btf_header hdr;
    kx_memcpy(&hdr, base, sizeof(hdr));

    if (hdr.magic != BTF_MAGIC || hdr.version != BTF_VERSION)
        return -KX_EINVAL;
    if (hdr.hdr_len < sizeof(struct btf_header) || (uint64_t)hdr.hdr_len > btf_len)
        return -KX_EINVAL;

    uint64_t type_start = (uint64_t)hdr.hdr_len + hdr.type_off;
    uint64_t str_start  = (uint64_t)hdr.hdr_len + hdr.str_off;
    if (type_start > btf_len || (uint64_t)hdr.type_len > btf_len - type_start)
        return -KX_EINVAL;
    if (str_start > btf_len || (uint64_t)hdr.str_len > btf_len - str_start)
        return -KX_EINVAL;

    if (hdr.str_len == 0 || base[str_start + hdr.str_len - 1] != '\0')
        return -KX_EINVAL;

    const uint8_t *types = base + type_start;
    uint32_t pos = 0;
    uint32_t count = 0;

    while (pos < hdr.type_len) {
        if (hdr.type_len - pos < sizeof(struct btf_type))
            return -KX_EINVAL;
        struct btf_type t;
        kx_memcpy(&t, types + pos, sizeof(t));

        uint32_t extra = 0;
        if (btf_type_extra_size(&t, &extra) != KX_OK)
            return -KX_EINVAL;
        uint32_t rec_size = (uint32_t)sizeof(struct btf_type) + extra;
        if (rec_size > hdr.type_len - pos)
            return -KX_EINVAL;

        count++;
        pos += rec_size;
    }

    if (count == 0)
        return -KX_EINVAL;

    uint32_t *offs = (uint32_t *)kx_kutil_alloc((uint64_t)(count + 1) * sizeof(uint32_t),
                                                KX_ALLOC_VMALLOC | KX_ALLOC_ZERO);
    if (!offs)
        return -KX_ENOMEM;

    pos = 0;
    for (uint32_t id = 1; id <= count; id++) {
        offs[id] = pos;
        struct btf_type t;
        kx_memcpy(&t, types + pos, sizeof(t));
        uint32_t extra = 0;
        btf_type_extra_size(&t, &extra);
        pos += (uint32_t)sizeof(struct btf_type) + extra;
    }

    g_btf.types_base = types;
    g_btf.types_len  = hdr.type_len;
    g_btf.str_base   = (const char *)(base + str_start);
    g_btf.str_len    = hdr.str_len;
    g_btf.type_offs  = offs;
    g_btf.nr_types   = count;
    g_btf.ready      = 1;

    return KX_OK;
}

int32_t kx_btf_available_impl(void)
{
    return g_btf.ready ? 1 : 0;
}

static uint32_t btf_strip_modifiers(uint32_t type_id)
{
    for (int depth = 0; depth < 16; depth++) {
        const struct btf_type *t = btf_type_by_id(type_id);
        if (!t)
            return 0;
        uint32_t kind = BTF_INFO_KIND(t->info);
        if (kind == BTF_KIND_TYPEDEF || kind == BTF_KIND_VOLATILE ||
            kind == BTF_KIND_CONST || kind == BTF_KIND_RESTRICT ||
            kind == BTF_KIND_TYPE_TAG) {
            type_id = t->type;
            continue;
        }
        return type_id;
    }
    return 0;
}

static uint32_t btf_resolve_type_size(uint32_t type_id, int depth)
{
    if (depth > 16)
        return 0;
    type_id = btf_strip_modifiers(type_id);
    const struct btf_type *t = btf_type_by_id(type_id);
    if (!t)
        return 0;

    uint32_t kind = BTF_INFO_KIND(t->info);
    switch (kind) {
    case BTF_KIND_INT:
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:
    case BTF_KIND_ENUM:
    case BTF_KIND_ENUM64:
    case BTF_KIND_FLOAT:
        return t->size;
    case BTF_KIND_PTR:
        return 8U;
    case BTF_KIND_ARRAY: {
        const struct btf_array *arr = (const struct btf_array *)(t + 1);
        uint32_t elem_sz = btf_resolve_type_size(arr->type, depth + 1);
        uint64_t total = (uint64_t)elem_sz * arr->nelems;
        return (total > 0xffffffffULL) ? 0 : (uint32_t)total;
    }
    default:
        return 0;
    }
}

static uint32_t btf_find_type_by_name(const char *name, uint32_t want_kind1, uint32_t want_kind2)
{
    if (!g_btf.ready || !name || !name[0])
        return 0;

    for (uint32_t id = 1; id <= g_btf.nr_types; id++) {
        const struct btf_type *t = btf_type_by_id(id);
        if (!t)
            continue;
        uint32_t kind = BTF_INFO_KIND(t->info);
        if (kind != want_kind1 && kind != want_kind2)
            continue;
        const char *tname = btf_str(t->name_off);
        if (tname && kx_strcmp(tname, name) == 0)
            return id;
    }
    return 0;
}

int32_t kx_btf_struct_size_impl(const char *struct_name)
{
    if (!g_btf.ready)
        return -KX_ENODEV;
    if (!struct_name || !struct_name[0])
        return -KX_EINVAL;

    uint32_t id = btf_find_type_by_name(struct_name, BTF_KIND_STRUCT, BTF_KIND_UNION);
    if (!id) {
        id = btf_find_type_by_name(struct_name, BTF_KIND_TYPEDEF, BTF_KIND_TYPEDEF);
        if (id)
            id = btf_strip_modifiers(id);
    }
    if (!id)
        return -KX_ENOENT;

    const struct btf_type *t = btf_type_by_id(id);
    if (!t)
        return -KX_ENOENT;
    uint32_t kind = BTF_INFO_KIND(t->info);
    if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION)
        return -KX_ENOENT;

    return (int32_t)t->size;
}

static int32_t btf_search_member_recursive(uint32_t struct_id,
                                           const char *member_name,
                                           uint32_t base_bit_off,
                                           int depth,
                                           struct kx_btf_member_info *out)
{
    if (depth > 8)
        return -KX_ENOENT;

    struct_id = btf_strip_modifiers(struct_id);
    const struct btf_type *t = btf_type_by_id(struct_id);
    if (!t)
        return -KX_ENOENT;

    uint32_t kind = BTF_INFO_KIND(t->info);
    if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION)
        return -KX_ENOENT;

    uint32_t vlen = BTF_INFO_VLEN(t->info);
    uint32_t kflag = BTF_INFO_KFLAG(t->info);
    const struct btf_member *members = (const struct btf_member *)(t + 1);

    for (uint32_t i = 0; i < vlen; i++) {
        uint32_t bit_off = kflag ? BTF_MEMBER_BIT_OFFSET(members[i].offset) : members[i].offset;
        uint32_t bf_size = kflag ? BTF_MEMBER_BITFIELD_SIZE(members[i].offset) : 0;
        const char *mname = btf_str(members[i].name_off);

        if (mname && mname[0] != '\0') {
            if (kx_strcmp(mname, member_name) == 0) {
                if (out) {
                    uint32_t total_bits = base_bit_off + bit_off;
                    uint32_t resolved_id = btf_strip_modifiers(members[i].type);
                    const struct btf_type *mt = btf_type_by_id(resolved_id);
                    out->offset_bits   = total_bits;
                    out->offset_bytes  = total_bits / 8U;
                    out->bitfield_size = bf_size;
                    out->type_id       = members[i].type;
                    out->type_size     = btf_resolve_type_size(members[i].type, 0);
                    out->kind          = mt ? BTF_INFO_KIND(mt->info) : BTF_KIND_UNKN;
                }
                return KX_OK;
            }
        } else {
            uint32_t sub_id = btf_strip_modifiers(members[i].type);
            const struct btf_type *sub = btf_type_by_id(sub_id);
            if (sub) {
                uint32_t skind = BTF_INFO_KIND(sub->info);
                if (skind == BTF_KIND_STRUCT || skind == BTF_KIND_UNION) {
                    if (btf_search_member_recursive(sub_id, member_name,
                                                    base_bit_off + bit_off,
                                                    depth + 1, out) == KX_OK)
                        return KX_OK;
                }
            }
        }
    }

    return -KX_ENOENT;
}

int32_t kx_btf_member_info_impl(const char *struct_name, const char *member_name,
                                struct kx_btf_member_info *out)
{
    if (!g_btf.ready)
        return -KX_ENODEV;
    if (!struct_name || !member_name || !struct_name[0] || !member_name[0])
        return -KX_EINVAL;

    uint32_t id = btf_find_type_by_name(struct_name, BTF_KIND_STRUCT, BTF_KIND_UNION);
    if (!id) {
        id = btf_find_type_by_name(struct_name, BTF_KIND_TYPEDEF, BTF_KIND_TYPEDEF);
        if (id)
            id = btf_strip_modifiers(id);
    }
    if (!id)
        return -KX_ENOENT;

    return btf_search_member_recursive(id, member_name, 0, 0, out);
}

int32_t kx_btf_member_offset_impl(const char *struct_name, const char *member_name)
{
    struct kx_btf_member_info info;
    kx_memset(&info, 0, sizeof(info));
    int32_t rc = kx_btf_member_info_impl(struct_name, member_name, &info);
    if (rc != KX_OK)
        return rc;
    return (int32_t)info.offset_bytes;
}

int32_t kx_btf_func_info_impl(const char *func_name, struct kx_btf_func_info *out)
{
    if (!g_btf.ready)
        return -KX_ENODEV;
    if (!func_name || !func_name[0] || !out)
        return -KX_EINVAL;

    uint32_t id = btf_find_type_by_name(func_name, BTF_KIND_FUNC, BTF_KIND_FUNC);
    if (!id)
        return -KX_ENOENT;

    const struct btf_type *f = btf_type_by_id(id);
    const struct btf_type *proto = btf_type_by_id(f->type);
    if (!proto || BTF_INFO_KIND(proto->info) != BTF_KIND_FUNC_PROTO)
        return -KX_EINVAL;

    out->func_id     = id;
    out->proto_id    = f->type;
    out->ret_type_id = proto->type;
    out->vlen        = BTF_INFO_VLEN(proto->info);
    out->linkage     = BTF_INFO_VLEN(f->info);
    out->reserved    = 0;
    return KX_OK;
}

int32_t kx_btf_enum_value_impl(const char *enum_name, const char *item_name,
                               int64_t *out_val)
{
    if (!g_btf.ready)
        return -KX_ENODEV;
    if (!item_name || !item_name[0] || !out_val)
        return -KX_EINVAL;

    uint32_t start_id = 1;
    uint32_t end_id = g_btf.nr_types;

    if (enum_name && enum_name[0]) {
        uint32_t id = btf_find_type_by_name(enum_name, BTF_KIND_ENUM, BTF_KIND_ENUM64);
        if (!id)
            return -KX_ENOENT;
        start_id = id;
        end_id = id;
    }

    for (uint32_t id = start_id; id <= end_id; id++) {
        const struct btf_type *t = btf_type_by_id(id);
        if (!t)
            continue;
        uint32_t kind = BTF_INFO_KIND(t->info);
        uint32_t vlen = BTF_INFO_VLEN(t->info);
        uint32_t kflag = BTF_INFO_KFLAG(t->info);

        if (kind == BTF_KIND_ENUM) {
            const struct btf_enum *e = (const struct btf_enum *)(t + 1);
            for (uint32_t i = 0; i < vlen; i++) {
                const char *ename = btf_str(e[i].name_off);
                if (ename && kx_strcmp(ename, item_name) == 0) {
                    *out_val = kflag ? (int64_t)e[i].val : (int64_t)(uint32_t)e[i].val;
                    return KX_OK;
                }
            }
        } else if (kind == BTF_KIND_ENUM64) {
            const struct btf_enum64 *e64 = (const struct btf_enum64 *)(t + 1);
            for (uint32_t i = 0; i < vlen; i++) {
                const char *ename = btf_str(e64[i].name_off);
                if (ename && kx_strcmp(ename, item_name) == 0) {
                    uint64_t v = ((uint64_t)e64[i].val_hi32 << 32) | e64[i].val_lo32;
                    *out_val = (int64_t)v;
                    return KX_OK;
                }
            }
        }
    }

    return -KX_ENOENT;
}
