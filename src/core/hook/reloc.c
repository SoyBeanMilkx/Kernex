#include "internal.h"

#define INSN_NOP        0xd503201fU
#define INSN_BTI_C      0xd503245fU
#define INSN_BTI_JC     0xd50324dfU
#define INSN_PACIASP    0xd503233fU
#define INSN_PACIBSP    0xd503237fU

static inline int64_t sign_extend(uint64_t val, int bits)
{
    uint64_t shift = (uint64_t)(64 - bits);
    return (int64_t)(val << shift) >> shift;
}

static inline int is_bti(uint32_t insn)
{
    return (insn & 0xffffff3fU) == 0xd503241fU;
}

static inline int is_paciasp_or_pacibsp(uint32_t insn)
{
    return insn == INSN_PACIASP || insn == INSN_PACIBSP;
}

static inline int is_b(uint32_t insn)
{
    return (insn & 0xfc000000U) == 0x14000000U;
}

static inline int is_bl(uint32_t insn)
{
    return (insn & 0xfc000000U) == 0x94000000U;
}

static inline int is_b_cond(uint32_t insn)
{
    return (insn & 0xff000010U) == 0x54000000U;
}

static inline int is_cbz_cbnz(uint32_t insn)
{
    return (insn & 0x7e000000U) == 0x34000000U;
}

static inline int is_tbz_tbnz(uint32_t insn)
{
    return (insn & 0x7e000000U) == 0x36000000U;
}

static inline int is_adr(uint32_t insn)
{
    return (insn & 0x9f000000U) == 0x10000000U;
}

static inline int is_adrp(uint32_t insn)
{
    return (insn & 0x9f000000U) == 0x90000000U;
}

static inline int is_ldr_literal_gpr(uint32_t insn)
{
    return (insn & 0x3f000000U) == 0x18000000U;
}

static inline int is_ldr_literal_simd(uint32_t insn)
{
    return (insn & 0x3f000000U) == 0x1c000000U;
}

static inline int is_uncond_branch_or_ret(uint32_t insn)
{
    if (is_b(insn))
        return 1;
    if ((insn & 0xfffffc1fU) == 0xd61f0000U)
        return 1;
    if ((insn & 0xfffffc1fU) == 0xd65f0000U ||
        insn == 0xd65f0bffU || insn == 0xd65f0fffU)
        return 1;
    return 0;
}

static inline int can_encode_rel26(int64_t delta)
{
    if ((delta & 3) != 0)
        return 0;
    return (delta >= -(1LL << 27)) && (delta < (1LL << 27));
}

static inline uint32_t encode_b(int64_t delta)
{
    return 0x14000000U | (uint32_t)(((uint64_t)delta >> 2) & 0x03ffffffU);
}

static inline uint32_t encode_bl(int64_t delta)
{
    return 0x94000000U | (uint32_t)(((uint64_t)delta >> 2) & 0x03ffffffU);
}

static inline uint32_t encode_adr(uint32_t rd, int32_t imm21)
{
    uint32_t immlo = (uint32_t)imm21 & 3U;
    uint32_t immhi = ((uint32_t)imm21 >> 2) & 0x7ffffU;
    return 0x10000000U | (immlo << 29) | (immhi << 5) | (rd & 0x1fU);
}

static inline uint32_t encode_ldr_lit_x(uint32_t rt, int32_t byte_off)
{
    uint32_t imm19 = (uint32_t)((byte_off >> 2) & 0x7ffff);
    return 0x58000000U | (imm19 << 5) | (rt & 0x1fU);
}

static inline uint32_t encode_ldr_lit_w(uint32_t rt, int32_t byte_off)
{
    uint32_t imm19 = (uint32_t)((byte_off >> 2) & 0x7ffff);
    return 0x18000000U | (imm19 << 5) | (rt & 0x1fU);
}

static inline uint32_t encode_ldrsw_lit(uint32_t rt, int32_t byte_off)
{
    uint32_t imm19 = (uint32_t)((byte_off >> 2) & 0x7ffff);
    return 0x98000000U | (imm19 << 5) | (rt & 0x1fU);
}

static inline uint32_t encode_ret_reg(uint32_t rn)
{
    return 0xd65f0000U | ((rn & 0x1fU) << 5);
}

static int insn_touches_reg(uint32_t insn, uint32_t reg)
{
    uint32_t rd = insn & 0x1fU;
    if (is_cbz_cbnz(insn) || is_tbz_tbnz(insn))
        return rd == reg;
    if (is_b(insn) || is_bl(insn) || is_b_cond(insn))
        return 0;
    if ((insn & 0xff000000U) == 0xd5000000U)
        return 0;
    if ((insn & 0x3a400000U) == 0x28400000U) {
        uint32_t rt2 = (insn >> 10) & 0x1fU;
        if (rt2 == reg)
            return 1;
    }
    return rd == reg;
}

struct tramp_emitter {
    uint32_t *buf;
    uint32_t  cap;
    uint32_t  count;
    uint64_t  base_addr;
};

struct internal_branch_fixup {
    uint32_t target_orig_idx;
    uint32_t quad_tramp_idx;
};

static inline uint64_t emit_pc(const struct tramp_emitter *e)
{
    return e->base_addr + (uint64_t)e->count * 4ULL;
}

static int emit_u32(struct tramp_emitter *e, uint32_t w)
{
    if (e->count >= e->cap)
        return -KX_ENOSPC;
    e->buf[e->count++] = w;
    return KX_OK;
}

static int emit_u64(struct tramp_emitter *e, uint64_t q)
{
    if (e->count + 2U > e->cap)
        return -KX_ENOSPC;
    e->buf[e->count++] = (uint32_t)(q & 0xffffffffULL);
    e->buf[e->count++] = (uint32_t)(q >> 32);
    return KX_OK;
}

static int emit_jump_bti_safe(struct tramp_emitter *e, uint64_t dst,
                              uint32_t scratch_reg, int force_indirect,
                              uint32_t *out_quad_idx)
{
    if (!force_indirect) {
        int64_t delta = (int64_t)(dst - emit_pc(e));
        if (can_encode_rel26(delta)) {
            if (out_quad_idx)
                *out_quad_idx = 0xffffffffU;
            return emit_u32(e, encode_b(delta));
        }
    }

    if (emit_u32(e, encode_ldr_lit_x(scratch_reg, 8)) != KX_OK)
        return -KX_ENOSPC;
    if (emit_u32(e, encode_ret_reg(scratch_reg)) != KX_OK)
        return -KX_ENOSPC;
    if (out_quad_idx)
        *out_quad_idx = e->count;
    return emit_u64(e, dst);
}

static int emit_load_imm64(struct tramp_emitter *e, uint32_t rd, uint64_t val)
{
    if (rd == 31U)
        return emit_u32(e, INSN_NOP);
    if (emit_u32(e, encode_ldr_lit_x(rd, 8)) != KX_OK)
        return -KX_ENOSPC;
    if (emit_u32(e, encode_b(12)) != KX_OK)
        return -KX_ENOSPC;
    return emit_u64(e, val);
}

static int read_orig_literal(uint64_t lit_addr, uint64_t target_addr,
                             const uint32_t *orig_code, uint32_t orig_avail_insns,
                             uint32_t size_bytes, uint64_t *out_val)
{
    if (lit_addr < target_addr)
        return -KX_ERANGE;
    uint64_t rel = lit_addr - target_addr;
    if ((rel & 3ULL) != 0)
        return -KX_EINVAL;
    uint64_t idx = rel >> 2;
    uint64_t words = size_bytes >> 2;
    if (idx + words > (uint64_t)orig_avail_insns)
        return -KX_ERANGE;

    if (size_bytes == 4U)
        *out_val = (uint64_t)orig_code[idx];
    else
        *out_val = (uint64_t)orig_code[idx] | ((uint64_t)orig_code[idx + 1] << 32);
    return KX_OK;
}

int32_t kx_arm64_reloc_prologue(uint64_t target_addr,
                                const uint32_t *orig_code,
                                uint32_t orig_avail_insns,
                                uint32_t target_func_size,
                                uint64_t hook_stub_addr,
                                uint64_t origin_tramp_addr,
                                struct kx_reloc_result *out)
{
    if (!orig_code || !out || orig_avail_insns < 1U)
        return -KX_EINVAL;
    if ((target_addr & 3ULL) != 0 || (hook_stub_addr & 3ULL) != 0 ||
        (origin_tramp_addr & 3ULL) != 0)
        return -KX_EINVAL;

    kx_memset(out, 0, sizeof(*out));

    uint32_t first_insn = orig_code[0];
    int has_bti = is_bti(first_insn);
    int has_pac = is_paciasp_or_pacibsp(first_insn);
    out->has_entry_bti = (uint32_t)has_bti;
    out->has_entry_pac = (uint32_t)has_pac;

    uint32_t jump_start_insn = (has_bti || has_pac) ? 1U : 0U;
    uint64_t jump_pc = target_addr + (uint64_t)jump_start_insn * 4ULL;
    int64_t  jump_delta = (int64_t)(hook_stub_addr - jump_pc);
    int      use_short_jump = can_encode_rel26(jump_delta);
    uint32_t jump_insns = use_short_jump ? 1U : 4U;

    uint32_t patch_offset = has_bti ? 1U : 0U;
    uint32_t total_end_insn = jump_start_insn + jump_insns;
    uint32_t patch_count = total_end_insn - patch_offset;

    if (target_func_size > 0U && total_end_insn * 4U > target_func_size)
        return -KX_ERANGE;

    if (total_end_insn > orig_avail_insns || patch_count > KX_MAX_PATCH_INSNS)
        return -KX_ENOSPC;

    out->patch_offset_insns = patch_offset;
    out->patch_count = patch_count;

    for (uint32_t i = 0; i < patch_count; i++)
        out->orig_insns[i] = orig_code[patch_offset + i];

    uint32_t p_idx = 0;
    if (has_pac)
        out->patch_insns[p_idx++] = INSN_BTI_C;

    uint32_t patch_scratch = 17U;
    if (use_short_jump) {
        out->patch_insns[p_idx++] = encode_b(jump_delta);
    } else {
        out->patch_insns[p_idx++] = encode_ldr_lit_x(patch_scratch, 8);
        out->patch_insns[p_idx++] = encode_ret_reg(patch_scratch);
        out->patch_insns[p_idx++] = (uint32_t)(hook_stub_addr & 0xffffffffULL);
        out->patch_insns[p_idx++] = (uint32_t)(hook_stub_addr >> 32);
    }

    uint32_t reloc_start_insn = patch_offset;
    uint32_t reloc_end_insn   = total_end_insn;
    uint64_t patch_win_start  = target_addr + (uint64_t)patch_offset * 4ULL;
    uint64_t patch_win_end    = target_addr + (uint64_t)total_end_insn * 4ULL;

    uint32_t max_internal_target = 0U;
    int writes_x17 = 0;
    int writes_x16 = 0;
    for (uint32_t i = reloc_start_insn; i < reloc_end_insn; i++) {
        uint32_t insn = orig_code[i];
        uint64_t pc = target_addr + (uint64_t)i * 4ULL;
        uint64_t bdst = 0;
        int is_br = 0;

        if (is_b(insn) || is_bl(insn)) {
            bdst = (uint64_t)((int64_t)pc + (sign_extend(insn & 0x03ffffffU, 26) << 2));
            is_br = 1;
        } else if (is_b_cond(insn) || is_cbz_cbnz(insn)) {
            bdst = (uint64_t)((int64_t)pc + (sign_extend((insn >> 5) & 0x7ffffU, 19) << 2));
            is_br = 1;
        } else if (is_tbz_tbnz(insn)) {
            bdst = (uint64_t)((int64_t)pc + (sign_extend((insn >> 5) & 0x3fffU, 14) << 2));
            is_br = 1;
        }

        if (is_br && bdst >= patch_win_start && bdst < patch_win_end) {
            uint32_t tidx = (uint32_t)((bdst - target_addr) >> 2);
            if (tidx > max_internal_target)
                max_internal_target = tidx;
        }

        if (insn_touches_reg(insn, 17U))
            writes_x17 = 1;
        if (insn_touches_reg(insn, 16U))
            writes_x16 = 1;

        if (is_uncond_branch_or_ret(insn) && i >= max_internal_target)
            break;
    }

    uint32_t tramp_scratch = (writes_x17 && !writes_x16) ? 16U : 17U;
    out->scratch_reg = tramp_scratch;

    struct tramp_emitter em;
    em.buf       = out->tramp_insns;
    em.cap       = KX_TRAMP_MAX_INSNS;
    em.count     = 0;
    em.base_addr = origin_tramp_addr;

    if (!has_pac) {
        if (emit_u32(&em, INSN_BTI_C) != KX_OK)
            return -KX_ENOSPC;
    }

    uint32_t insn_tramp_off[KX_MAX_PATCH_INSNS + 2U];
    kx_memset(insn_tramp_off, 0, sizeof(insn_tramp_off));

    struct internal_branch_fixup fixups[KX_MAX_PATCH_INSNS + 2U];
    uint32_t num_fixups = 0;

    int hit_uncond_term = 0;
    for (uint32_t i = reloc_start_insn; i < reloc_end_insn; i++) {
        uint32_t insn = orig_code[i];
        uint64_t orig_pc = target_addr + (uint64_t)i * 4ULL;
        insn_tramp_off[i] = em.count;

        if (is_ldr_literal_simd(insn))
            return -KX_EOPNOTSUPP;

        if (is_b(insn)) {
            int64_t imm = sign_extend(insn & 0x03ffffffU, 26) << 2;
            uint64_t dst = (uint64_t)((int64_t)orig_pc + imm);
            int is_internal = (dst >= patch_win_start && dst < patch_win_end);
            uint32_t qidx = 0xffffffffU;
            if (emit_jump_bti_safe(&em, dst, tramp_scratch, is_internal, &qidx) != KX_OK)
                return -KX_ENOSPC;
            if (is_internal) {
                fixups[num_fixups].target_orig_idx = (uint32_t)((dst - target_addr) >> 2);
                fixups[num_fixups].quad_tramp_idx  = qidx;
                num_fixups++;
            }
            if (i >= max_internal_target) {
                hit_uncond_term = 1;
                break;
            }
        } else if (is_bl(insn)) {
            int64_t imm = sign_extend(insn & 0x03ffffffU, 26) << 2;
            uint64_t dst = (uint64_t)((int64_t)orig_pc + imm);
            int is_internal = (dst >= patch_win_start && dst < patch_win_end);
            int64_t rel = (int64_t)(dst - emit_pc(&em));
            if (!is_internal && can_encode_rel26(rel)) {
                if (emit_u32(&em, encode_bl(rel)) != KX_OK)
                    return -KX_ENOSPC;
            } else {
                if (emit_u32(&em, encode_ldr_lit_x(tramp_scratch, 16)) != KX_OK ||
                    emit_u32(&em, encode_adr(30U, 20)) != KX_OK ||
                    emit_u32(&em, encode_ret_reg(tramp_scratch)) != KX_OK ||
                    emit_u32(&em, INSN_NOP) != KX_OK)
                    return -KX_ENOSPC;
                uint32_t qidx = em.count;
                if (emit_u64(&em, dst) != KX_OK)
                    return -KX_ENOSPC;
                if (is_internal) {
                    fixups[num_fixups].target_orig_idx = (uint32_t)((dst - target_addr) >> 2);
                    fixups[num_fixups].quad_tramp_idx  = qidx;
                    num_fixups++;
                }
            }
        } else if (is_b_cond(insn)) {
            int64_t imm = sign_extend((insn >> 5) & 0x7ffffU, 19) << 2;
            uint64_t dst = (uint64_t)((int64_t)orig_pc + imm);
            int is_internal = (dst >= patch_win_start && dst < patch_win_end);
            uint32_t cond = insn & 0xfU;
            if (cond == 0xeU || cond == 0xfU) {
                uint32_t qidx = 0xffffffffU;
                if (emit_jump_bti_safe(&em, dst, tramp_scratch, is_internal, &qidx) != KX_OK)
                    return -KX_ENOSPC;
                if (is_internal) {
                    fixups[num_fixups].target_orig_idx = (uint32_t)((dst - target_addr) >> 2);
                    fixups[num_fixups].quad_tramp_idx  = qidx;
                    num_fixups++;
                }
                if (i >= max_internal_target) {
                    hit_uncond_term = 1;
                    break;
                }
            } else {
                uint32_t inv_cond = cond ^ 1U;
                uint32_t skip_insn = 0x54000000U | ((20U >> 2) << 5) | inv_cond;
                if (emit_u32(&em, skip_insn) != KX_OK ||
                    emit_u32(&em, encode_ldr_lit_x(tramp_scratch, 8)) != KX_OK ||
                    emit_u32(&em, encode_ret_reg(tramp_scratch)) != KX_OK)
                    return -KX_ENOSPC;
                uint32_t qidx = em.count;
                if (emit_u64(&em, dst) != KX_OK)
                    return -KX_ENOSPC;
                if (is_internal) {
                    fixups[num_fixups].target_orig_idx = (uint32_t)((dst - target_addr) >> 2);
                    fixups[num_fixups].quad_tramp_idx  = qidx;
                    num_fixups++;
                }
            }
        } else if (is_cbz_cbnz(insn)) {
            int64_t imm = sign_extend((insn >> 5) & 0x7ffffU, 19) << 2;
            uint64_t dst = (uint64_t)((int64_t)orig_pc + imm);
            int is_internal = (dst >= patch_win_start && dst < patch_win_end);
            uint32_t inv_insn = (insn ^ (1U << 24)) & ~((uint32_t)0x7ffffU << 5);
            inv_insn |= ((20U >> 2) << 5);
            if (emit_u32(&em, inv_insn) != KX_OK ||
                emit_u32(&em, encode_ldr_lit_x(tramp_scratch, 8)) != KX_OK ||
                emit_u32(&em, encode_ret_reg(tramp_scratch)) != KX_OK)
                return -KX_ENOSPC;
            uint32_t qidx = em.count;
            if (emit_u64(&em, dst) != KX_OK)
                return -KX_ENOSPC;
            if (is_internal) {
                fixups[num_fixups].target_orig_idx = (uint32_t)((dst - target_addr) >> 2);
                fixups[num_fixups].quad_tramp_idx  = qidx;
                num_fixups++;
            }
        } else if (is_tbz_tbnz(insn)) {
            int64_t imm = sign_extend((insn >> 5) & 0x3fffU, 14) << 2;
            uint64_t dst = (uint64_t)((int64_t)orig_pc + imm);
            int is_internal = (dst >= patch_win_start && dst < patch_win_end);
            uint32_t inv_insn = (insn ^ (1U << 24)) & ~((uint32_t)0x3fffU << 5);
            inv_insn |= ((20U >> 2) << 5);
            if (emit_u32(&em, inv_insn) != KX_OK ||
                emit_u32(&em, encode_ldr_lit_x(tramp_scratch, 8)) != KX_OK ||
                emit_u32(&em, encode_ret_reg(tramp_scratch)) != KX_OK)
                return -KX_ENOSPC;
            uint32_t qidx = em.count;
            if (emit_u64(&em, dst) != KX_OK)
                return -KX_ENOSPC;
            if (is_internal) {
                fixups[num_fixups].target_orig_idx = (uint32_t)((dst - target_addr) >> 2);
                fixups[num_fixups].quad_tramp_idx  = qidx;
                num_fixups++;
            }
        } else if (is_adr(insn)) {
            uint32_t immlo = (insn >> 29) & 3U;
            uint32_t immhi = (insn >> 5) & 0x7ffffU;
            int64_t imm = sign_extend(((uint64_t)immhi << 2) | immlo, 21);
            uint64_t dst = (uint64_t)((int64_t)orig_pc + imm);
            uint32_t rd = insn & 0x1fU;
            if (emit_load_imm64(&em, rd, dst) != KX_OK)
                return -KX_ENOSPC;
        } else if (is_adrp(insn)) {
            uint32_t immlo = (insn >> 29) & 3U;
            uint32_t immhi = (insn >> 5) & 0x7ffffU;
            int64_t imm = sign_extend(((uint64_t)immhi << 2) | immlo, 21) << 12;
            uint64_t dst = (uint64_t)((int64_t)(orig_pc & ~0xfffULL) + imm);
            uint32_t rd = insn & 0x1fU;
            if (emit_load_imm64(&em, rd, dst) != KX_OK)
                return -KX_ENOSPC;
        } else if (is_ldr_literal_gpr(insn)) {
            uint32_t opc = (insn >> 30) & 3U;
            uint32_t rt  = insn & 0x1fU;
            int64_t imm = sign_extend((insn >> 5) & 0x7ffffU, 19) << 2;
            uint64_t lit_addr = (uint64_t)((int64_t)orig_pc + imm);

            if (opc == 3U || rt == 31U) {
                if (emit_u32(&em, INSN_NOP) != KX_OK)
                    return -KX_ENOSPC;
            } else {
                uint32_t load_sz = (opc == 1U) ? 8U : 4U;
                int in_patch_win = (lit_addr + load_sz > patch_win_start) &&
                                   (lit_addr < patch_win_end);
                if (in_patch_win) {
                    uint64_t lit_val = 0;
                    int rc = read_orig_literal(lit_addr, target_addr, orig_code,
                                               orig_avail_insns, load_sz, &lit_val);
                    if (rc != KX_OK)
                        return rc;

                    if (opc == 0U) {
                        if (emit_u32(&em, encode_ldr_lit_w(rt, 8)) != KX_OK ||
                            emit_u32(&em, encode_b(8)) != KX_OK ||
                            emit_u32(&em, (uint32_t)lit_val) != KX_OK)
                            return -KX_ENOSPC;
                    } else if (opc == 1U) {
                        if (emit_u32(&em, encode_ldr_lit_x(rt, 8)) != KX_OK ||
                            emit_u32(&em, encode_b(12)) != KX_OK ||
                            emit_u64(&em, lit_val) != KX_OK)
                            return -KX_ENOSPC;
                    } else {
                        if (emit_u32(&em, encode_ldrsw_lit(rt, 8)) != KX_OK ||
                            emit_u32(&em, encode_b(8)) != KX_OK ||
                            emit_u32(&em, (uint32_t)lit_val) != KX_OK)
                            return -KX_ENOSPC;
                    }
                } else {
                    uint32_t deref_insn;
                    if (opc == 0U)
                        deref_insn = 0xb9400000U | (rt << 5) | rt;
                    else if (opc == 1U)
                        deref_insn = 0xf9400000U | (rt << 5) | rt;
                    else
                        deref_insn = 0xb9800000U | (rt << 5) | rt;

                    if (emit_u32(&em, encode_ldr_lit_x(rt, 12)) != KX_OK ||
                        emit_u32(&em, deref_insn) != KX_OK ||
                        emit_u32(&em, encode_b(12)) != KX_OK ||
                        emit_u64(&em, lit_addr) != KX_OK)
                        return -KX_ENOSPC;
                }
            }
        } else {
            if (emit_u32(&em, insn) != KX_OK)
                return -KX_ENOSPC;

            if (is_uncond_branch_or_ret(insn) && i >= max_internal_target) {
                hit_uncond_term = 1;
                break;
            }
        }
    }

    if (!hit_uncond_term) {
        uint64_t resume_pc = target_addr + (uint64_t)total_end_insn * 4ULL;
        if (emit_jump_bti_safe(&em, resume_pc, tramp_scratch, 0, NULL) != KX_OK)
            return -KX_ENOSPC;
    }

    for (uint32_t f = 0; f < num_fixups; f++) {
        uint32_t orig_idx = fixups[f].target_orig_idx;
        uint32_t qidx     = fixups[f].quad_tramp_idx;
        uint64_t new_dst  = origin_tramp_addr + (uint64_t)insn_tramp_off[orig_idx] * 4ULL;
        out->tramp_insns[qidx]     = (uint32_t)(new_dst & 0xffffffffULL);
        out->tramp_insns[qidx + 1] = (uint32_t)(new_dst >> 32);
    }

    out->tramp_count = em.count;
    return KX_OK;
}
