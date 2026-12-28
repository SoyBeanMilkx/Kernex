#!/usr/bin/env python3
import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_AARCH64 = 183

SHT_SYMTAB = 2
SHT_RELA = 4
SHT_NOBITS = 8
SHF_EXECINSTR = 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

STT_NOTYPE = 0
STT_FUNC = 2

R_AARCH64_ABS64 = 257

SYM_NAME_RE = re.compile(r"^[A-Za-z_.][A-Za-z0-9_.$]*$")


def read_cstr(blob, off):
    if off >= len(blob):
        return ""
    end = blob.find(b"\x00", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("utf-8", errors="replace")


def parse_elf_kcfi(obj_path):
    with open(obj_path, "rb") as f:
        data = f.read()

    if len(data) < 64:
        sys.exit(f"[kcfi] invalid ELF (too small): {obj_path}")

    (e_ident, e_type, e_machine, _e_ver, _e_entry, _e_phoff, e_shoff,
     _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)

    if (e_ident[:4] != ELF_MAGIC or e_ident[4] != ELFCLASS64 or
            e_ident[5] != ELFDATA2LSB or e_type != ET_REL or
            e_machine != EM_AARCH64):
        sys.exit(f"[kcfi] unsupported ELF object (expected AArch64 ET_REL): {obj_path}")
    if e_shentsize != 64 or e_shnum == 0 or e_shoff + e_shnum * 64 > len(data):
        sys.exit(f"[kcfi] malformed section header table: {obj_path}")

    shdrs = []
    for i in range(e_shnum):
        shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * 64))

    shstr_sh = shdrs[e_shstrndx]
    shstrtab = data[shstr_sh[4]:shstr_sh[4] + shstr_sh[5]]

    symtab_idx = -1
    alt_idx = -1
    for i, sh in enumerate(shdrs):
        sname = read_cstr(shstrtab, sh[0])
        if sh[1] == SHT_SYMTAB:
            symtab_idx = i
        if sname == ".kx_cfi_alt":
            alt_idx = i

    if symtab_idx < 0:
        return [], [], set(), []

    sym_sh = shdrs[symtab_idx]
    str_sh = shdrs[sym_sh[6]]
    strtab = data[str_sh[4]:str_sh[4] + str_sh[5]]

    nsyms = sym_sh[5] // 24
    syms = []
    data_marks = set()
    code_marks = set()
    mapping_by_sec = {}
    funcs_by_sec = {}

    for i in range(nsyms):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, sym_sh[4] + i * 24
        )
        name = read_cstr(strtab, st_name)
        bind = st_info >> 4
        stype = st_info & 0xF
        syms.append((name, bind, stype, st_shndx, st_value, st_size))
        if bind == STB_LOCAL and stype == STT_NOTYPE and st_shndx != 0 and st_shndx < e_shnum:
            if name == "$d" or name.startswith("$d."):
                data_marks.add((st_shndx, st_value))
                mapping_by_sec.setdefault(st_shndx, []).append((st_value, "d"))
            elif name == "$x" or name.startswith("$x."):
                code_marks.add((st_shndx, st_value))
                mapping_by_sec.setdefault(st_shndx, []).append((st_value, "x"))
        elif stype == STT_FUNC and st_shndx != 0 and st_shndx < e_shnum:
            funcs_by_sec.setdefault(st_shndx, []).append((st_value, st_size, name))

    caller_traps = []
    for shndx, sh in enumerate(shdrs):
        if sh[1] == SHT_NOBITS or (sh[2] & SHF_EXECINSTR) == 0 or sh[5] < 4:
            continue
        sec_maps = sorted(mapping_by_sec.get(shndx, []))
        sec_funcs = sorted(funcs_by_sec.get(shndx, []))
        m_idx = 0
        state = "x"
        for off in range(0, sh[5] - 3, 4):
            while m_idx < len(sec_maps) and sec_maps[m_idx][0] <= off:
                state = sec_maps[m_idx][1]
                m_idx += 1
            if state != "x":
                continue
            insn = struct.unpack_from("<I", data, sh[4] + off)[0]
            if (insn & 0xFFE0001F) == 0xD4200000:
                imm = (insn >> 5) & 0xFFFF
                if 0x8000 <= imm <= 0x8FFF:
                    fn_name = read_cstr(shstrtab, sh[0]) or "<exec>"
                    fn_rel = off
                    for fval, fsz, fname in sec_funcs:
                        if fval <= off and (fsz == 0 or off < fval + fsz):
                            fn_name = fname or fn_name
                            fn_rel = off - fval
                    caller_traps.append((fn_name, fn_rel, imm))

    covered_targets = set()
    if alt_idx >= 0:
        for sh in shdrs:
            if sh[1] == SHT_RELA and sh[7] == alt_idx:
                nrelas = sh[5] // 24
                for r in range(nrelas):
                    r_off, r_info, r_addend = struct.unpack_from("<QQq", data, sh[4] + r * 24)
                    r_type = r_info & 0xFFFFFFFF
                    r_sym = r_info >> 32
                    if r_type != R_AARCH64_ABS64 or (r_off % 16) != 0 or r_sym >= len(syms):
                        continue
                    _, _, _, s_shndx, s_val, _ = syms[r_sym]
                    target_off = s_val + r_addend
                    if s_shndx != 0 and s_shndx < e_shnum and target_off >= 0:
                        covered_targets.add((s_shndx, target_off))

    exported = []
    locals_list = []
    for name, bind, stype, st_shndx, st_value, _st_size in syms:
        if stype != STT_FUNC or st_shndx == 0 or st_shndx >= e_shnum:
            continue
        sh = shdrs[st_shndx]
        if sh[1] == SHT_NOBITS or (sh[2] & SHF_EXECINSTR) == 0:
            continue
        if st_value < 4 or st_value > sh[5]:
            continue
        if (st_shndx, st_value - 4) not in data_marks or (st_shndx, st_value) not in code_marks:
            continue
        hash_val = struct.unpack_from("<I", data, sh[4] + st_value - 4)[0]
        if bind in (STB_GLOBAL, STB_WEAK):
            exported.append((name, st_shndx, st_value, hash_val))
        elif bind == STB_LOCAL:
            sec_name = read_cstr(shstrtab, sh[0])
            locals_list.append((sec_name, name, st_shndx, st_value, hash_val))

    return exported, locals_list, covered_targets, caller_traps


def supports_norm_int(cc):
    cmd = [
        cc,
        "--target=aarch64-linux-gnu",
        "-fsanitize=kcfi",
        "-fsanitize-cfi-icall-experimental-normalize-integers",
        "-x", "c", "-c", "-", "-o", os.devnull,
    ]
    p = subprocess.run(
        cmd,
        input="void __kx_kcfi_probe(void) {}\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return p.returncode == 0


def sanitize_cflags(raw_flags):
    out = []
    skip_next = False
    drop_with_arg = {"-MF", "-MT", "-MQ", "-o"}
    drop_single = {
        "-MMD", "-MD", "-MM", "-M", "-MP",
        "-fsanitize=kcfi",
        "-fsanitize-cfi-icall-experimental-normalize-integers",
    }
    for f in raw_flags:
        if skip_next:
            skip_next = False
            continue
        if f in drop_with_arg:
            skip_next = True
            continue
        if f in drop_single:
            continue
        out.append(f)
    return out


def assemble_table(cc, entries, out_path):
    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kx_kcfi_asm_") as tmp:
        alt_s = os.path.join(tmp, "kcfi_alt.S")
        lines = ["/* Auto-generated by tools/kcfi.py */\n"]
        if entries:
            lines.append('\t.section .kx_cfi_alt, "a", @progbits\n')
            lines.append("\t.balign 8\n")
            for name, def_hash, norm_hash in entries:
                if not SYM_NAME_RE.match(name):
                    sys.exit(f"[kcfi] unsafe symbol name for assembly emission: {name!r}")
                lines.append(f"\t.quad {name}\n")
                lines.append(f"\t.long 0x{def_hash:08x}\n")
                lines.append(f"\t.long 0x{norm_hash:08x}\n")
        with open(alt_s, "w", encoding="utf-8") as f:
            f.writelines(lines)
        cmd = [cc, "--target=aarch64-linux-gnu", "-c", alt_s, "-o", out_path]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if p.returncode != 0:
            sys.stderr.write(f"[kcfi] failed to assemble {out_path}:\n{p.stderr}\n")
            sys.exit(1)


def main():
    argv = sys.argv[1:]
    if "--" in argv:
        sep = argv.index("--")
        script_argv = argv[:sep]
        raw_cflags = argv[sep + 1:]
    else:
        script_argv = argv
        raw_cflags = []

    ap = argparse.ArgumentParser(
        description="Generate .kx_cfi_alt dual-hash table object for KCFI_SOURCES"
    )
    ap.add_argument("--cc", required=True, help="Path to clang")
    ap.add_argument("--out", required=True, help="Output .o path")
    ap.add_argument("--pair", action="append", nargs=2, metavar=("SRC", "OBJ"), required=True,
                    help="Source .c file and its default -fsanitize=kcfi .o file")
    args = ap.parse_args(script_argv)

    parsed_defs = []
    trap_errors = []
    for src_c, def_o in args.pair:
        def_exp, def_loc, def_covered, caller_traps = parse_elf_kcfi(def_o)
        parsed_defs.append((src_c, def_exp, def_loc, def_covered))
        for fn_name, fn_rel, imm in caller_traps:
            trap_errors.append(
                f"  - {src_c}: {fn_name}+0x{fn_rel:x} emits KCFI caller trap brk #0x{imm:04x}\n"
                f"    Annotate '{fn_name}' with KX_KCFI_CALLBACK or replace indirect calls with direct calls."
            )

    if trap_errors:
        sys.stderr.write(
            "[kcfi] ERROR: unexpected KCFI caller check(s) in KCFI_SOURCES "
            "(indirect calls would trap on non-KCFI targets such as kx_hub):\n"
        )
        for msg in trap_errors:
            sys.stderr.write(msg + "\n")
        sys.exit(1)

    if not supports_norm_int(args.cc):
        sys.stderr.write(
            "[kcfi] WARN: compiler lacks -fsanitize-cfi-icall-experimental-normalize-integers; "
            "emitting empty auto .kx_cfi_alt (upgrade Clang >= 17 or use KX_CFI_ALT_ENTRY)\n"
        )
        assemble_table(args.cc, [], args.out)
        return

    cflags = sanitize_cflags(raw_cflags)
    entries = []
    seen_names = set()

    with tempfile.TemporaryDirectory(prefix="kx_kcfi_") as tmp:
        for idx, (src_c, def_exp, def_loc, def_covered) in enumerate(parsed_defs):
            norm_o = os.path.join(tmp, f"norm_{idx}.o")
            cmd = [
                args.cc,
                *cflags,
                "-fsanitize=kcfi",
                "-fsanitize-cfi-icall-experimental-normalize-integers",
                "-c", src_c, "-o", norm_o,
            ]
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if p.returncode != 0:
                sys.stderr.write(
                    f"[kcfi] normalize-integers compile failed for {src_c}:\n{p.stderr}\n"
                )
                sys.exit(1)

            norm_exp, norm_loc, _, _ = parse_elf_kcfi(norm_o)

            norm_exp_map = {name: h for name, _, _, h in norm_exp}
            for name, shndx, st_val, def_hash in def_exp:
                if (shndx, st_val) in def_covered:
                    continue
                if name not in norm_exp_map:
                    sys.exit(
                        f"[kcfi] exported symbol '{name}' in {src_c} missing KCFI preamble "
                        f"in normalize-integers build"
                    )
                if name in seen_names:
                    sys.exit(f"[kcfi] duplicate exported KCFI symbol across KCFI_SOURCES: {name}")
                seen_names.add(name)
                entries.append((name, def_hash, norm_exp_map[name]))

            norm_loc_map = {}
            for sec_name, name, _shndx, _st_val, nh in norm_loc:
                norm_loc_map.setdefault((sec_name, name), []).append(nh)
            loc_cursor = {}
            for sec_name, name, shndx, st_val, def_hash in def_loc:
                key = (sec_name, name)
                pos = loc_cursor.get(key, 0)
                loc_cursor[key] = pos + 1
                if (shndx, st_val) in def_covered:
                    continue
                nlist = norm_loc_map.get(key, [])
                norm_hash = nlist[pos] if pos < len(nlist) else None
                if norm_hash is None or norm_hash != def_hash:
                    hint = (
                        f"KX_CFI_ALT_ENTRY({name}, 0x{def_hash:08x}U, 0x{norm_hash:08x}U);"
                        if norm_hash is not None
                        else "KX_CFI_ALT_ENTRY(...);"
                    )
                    sys.exit(
                        f"[kcfi] ERROR: static address-taken callback '{name}' in {src_c} has a "
                        f"KCFI preamble that cannot be referenced from external .kx_cfi_alt.\n"
                        f"  Remove 'static' (export '{name}') or add in {src_c}:\n"
                        f"    {hint}"
                    )

    assemble_table(args.cc, entries, args.out)
    print(f"[kcfi] OK: {args.out} -> {len(entries)} callback(s) in .kx_cfi_alt")


if __name__ == "__main__":
    main()
