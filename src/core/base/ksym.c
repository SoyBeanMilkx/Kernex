#include "internal.h"

struct fuzzy_ctx {
    const char *base_name;
    size_t      base_len;
    uint64_t    found_addr;
};

static int fuzzy_match_cb(void *data, const char *name, void *mod, uint64_t addr)
{
    struct fuzzy_ctx *ctx = (struct fuzzy_ctx *)data;
    (void)mod;
    if (!name || !addr)
        return 0;

    if (kx_strncmp(name, ctx->base_name, ctx->base_len) != 0)
        return 0;

    char next = name[ctx->base_len];
    if (next == '\0' || next == '.') {
        if (next == '.' && kx_strcmp(name + ctx->base_len, ".cfi_jt") == 0)
            return 0;
        ctx->found_addr = addr;
        return 1;
    }
    return 0;
}

uint64_t kx_kallsyms_lookup(const char *name)
{
    if (!name || !name[0])
        return 0;
    if (!g_kx_hub.ksyms.kallsyms_lookup_name)
        return 0;
    uint64_t addr = g_kx_hub.ksyms.kallsyms_lookup_name(name);
    if (addr)
        return addr;
    return kx_kallsyms_lookup_fuzzy(name);
}

uint64_t kx_kallsyms_lookup_fuzzy(const char *base_name)
{
    if (!base_name || !base_name[0])
        return 0;
    if (!g_kx_hub.ksyms.kallsyms_on_each_symbol)
        return 0;

    struct fuzzy_ctx ctx;
    ctx.base_name  = base_name;
    ctx.base_len   = kx_strlen(base_name);
    ctx.found_addr = 0;

#ifdef KX_HOST_TEST
    g_kx_hub.ksyms.kallsyms_on_each_symbol(fuzzy_match_cb, &ctx);
#else
    (void)fuzzy_match_cb;
    (void)ctx;
#endif
    return ctx.found_addr;
}
