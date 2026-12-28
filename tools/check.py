#!/usr/bin/env python3
import argparse
import re
import struct
import subprocess
import sys

KX_HUB_MAGIC = 0x4255485F584B3031
KX_HUB_PAGE_ALIGN = 0x4000

def run_cmd(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        sys.stderr.write(f"[check] command failed: {' '.join(cmd)}\n{p.stderr}\n")
        sys.exit(1)
    return p.stdout

def check_hub(elf_path, bin_path, readelf, objdump):
    errors = []

    sec_out = run_cmd([readelf, "-S", "-W", elf_path])
    forbidden_types = {"RELA", "REL", "DYNAMIC", "DYNSYM"}
    forbidden_names = {".got", ".got.plt", ".plt", ".rela.dyn", ".rela.plt", ".dynamic"}
    for line in sec_out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)", line)
        if not m:
            continue
        sname, stype = m.group(1), m.group(2)
        if stype in forbidden_types or sname in forbidden_names or sname.startswith(".rela.") or sname.startswith(".rel."):
            errors.append(f"Forbidden section in pure-PIC kx_hub.elf: {sname} ({stype})")

    rel_out = run_cmd([readelf, "-r", elf_path])
    if "There are no relocations in this file" not in rel_out:
        errors.append(f"Non-empty relocation table in {elf_path}:\n{rel_out}")

    sym_out = run_cmd([readelf, "-s", "-W", elf_path])
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND" and parts[4] != "LOCAL":
            errors.append(f"Undefined symbol in kx_hub.elf: {parts[7]}")
        elif len(parts) >= 8 and parts[6] == "UND" and parts[0] != "0:":
            errors.append(f"Undefined symbol in kx_hub.elf: {parts[7]}")

    with open(bin_path, "rb") as f:
        blob = f.read()
    if len(blob) < 48:
        errors.append(f"kx_hub.bin too small: {len(blob)} bytes")
    else:
        (magic, abi_maj, abi_min, hdr_sz, text_sz, data_off,
         data_filesz, total_sz, entry_off, flags, build_id) = struct.unpack("<QHHIIIIIIIQ", blob[:48])
        if magic != KX_HUB_MAGIC:
            errors.append(f"Invalid kx_hub_hdr.magic: 0x{magic:016x} (expected 0x{KX_HUB_MAGIC:016x})")
        if hdr_sz != 48:
            errors.append(f"Invalid kx_hub_hdr.hdr_size: {hdr_sz} (expected 48)")
        if text_sz == 0 or (text_sz % KX_HUB_PAGE_ALIGN) != 0:
            errors.append(f"text_size (0x{text_sz:x}) not aligned to 16KB (0x4000)")
        if data_off != text_sz:
            errors.append(f"data_offset (0x{data_off:x}) != text_size (0x{text_sz:x})")
        if total_sz == 0 or (total_sz % KX_HUB_PAGE_ALIGN) != 0 or total_sz < text_sz + data_filesz:
            errors.append(f"Invalid total_size (0x{total_sz:x}) vs text+data (0x{text_sz + data_filesz:x})")
        if entry_off < 48 or entry_off >= text_sz or (entry_off & 3) != 0:
            errors.append(f"Invalid entry_offset: 0x{entry_off:x}")

    dis_out = run_cmd([objdump, "-d", elf_path])
    fp_re = re.compile(r"\b(fmov|fadd|fsub|fmul|ld1|st1|movi|eor\s+v\d+|ldr\s+[qds]\d+|str\s+[qds]\d+|stp\s+[qds]\d+|ldp\s+[qds]\d+)\b")
    for line in dis_out.splitlines():
        if fp_re.search(line):
            errors.append(f"Forbidden FP/SIMD instruction in kx_hub.elf: {line.strip()}")
            break

    if errors:
        sys.stderr.write("[check] FAILED:\n")
        for e in errors:
            sys.stderr.write(f"  - {e}\n")
        sys.exit(1)

    print(f"[check] OK: {elf_path} -> zero relocations, zero GOT/PLT, zero FP/SIMD, "
          f"text=0x{text_sz:x}, data_filesz=0x{data_filesz:x}, total=0x{total_sz:x}, bin={len(blob)}B")

def check_cfi(obj_path, objdump):
    dis_out = run_cmd([objdump, "-d", obj_path])
    errors = []

    for line in dis_out.splitlines():
        if re.search(r"\bbrk\s+#0x8[0-9a-fA-F]{3}\b", line):
            errors.append(f"Unexpected KCFI caller check trap inside cfi_c.o: {line.strip()}")

    required_syms = [
        "init_module",
        "cleanup_module",
    ]
    lines = dis_out.splitlines()
    for sym in required_syms:
        found = False
        has_word = False
        for idx, line in enumerate(lines):
            if re.search(rf"<{re.escape(sym)}>:", line):
                found = True
                for back in range(max(0, idx - 3), idx):
                    if ".word" in lines[back]:
                        has_word = True
                        break
                break
        if not found:
            errors.append(f"Missing expected KCFI callback symbol: {sym}")
        elif not has_word:
            errors.append(f"Callback symbol {sym} missing 4-byte KCFI hash preamble")

    if errors:
        sys.stderr.write("[check/cfi] FAILED:\n")
        for e in errors:
            sys.stderr.write(f"  - {e}\n")
        sys.exit(1)

    print(f"[check/cfi] OK: {obj_path} -> all {len(required_syms)} KCFI preambles verified, zero caller traps")

def _read_cstr(blob, off):
    if off >= len(blob):
        return ""
    end = blob.find(b"\x00", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("utf-8", errors="replace")

def check_ko_kcfi_alt(ko_path, errors):
    with open(ko_path, "rb") as f:
        data = f.read()
    if len(data) < 64:
        errors.append(f"{ko_path} truncated ELF header")
        return 0
    (_ident, _type, _mach, _ver, _entry, _phoff, e_shoff,
     _flags, _ehsz, _phent, _phnum, e_shent, e_shnum, e_shstrndx) = struct.unpack_from(
        "<16sHHIQQQIHHHHHH", data, 0
    )
    if e_shent != 64 or e_shnum == 0 or e_shoff + e_shnum * 64 > len(data):
        errors.append(f"{ko_path} malformed section header table")
        return 0
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * 64) for i in range(e_shnum)]
    shstr_sh = shdrs[e_shstrndx]
    shstrtab = data[shstr_sh[4]:shstr_sh[4] + shstr_sh[5]]

    alt_idx = -1
    sym_idx = -1
    for i, sh in enumerate(shdrs):
        sname = _read_cstr(shstrtab, sh[0])
        if sname == ".kx_cfi_alt":
            alt_idx = i
        if sh[1] == 2:
            sym_idx = i
    if alt_idx < 0 or sym_idx < 0:
        return 0

    ash = shdrs[alt_idx]
    if ash[5] == 0 or (ash[5] % 16) != 0:
        errors.append(f".kx_cfi_alt size ({ash[5]}) must be a non-zero multiple of 16 in {ko_path}")
        return 0

    rela_sh = None
    for sh in shdrs:
        if sh[1] == 4 and sh[7] == alt_idx:
            rela_sh = sh
            break
    if rela_sh is None:
        errors.append(f"Missing .rela.kx_cfi_alt section in {ko_path}")
        return 0

    sym_sh = shdrs[sym_idx]
    str_sh = shdrs[sym_sh[6]]
    strtab = data[str_sh[4]:str_sh[4] + str_sh[5]]
    nsyms = sym_sh[5] // 24
    syms = [struct.unpack_from("<IBBHQQ", data, sym_sh[4] + i * 24) for i in range(nsyms)]

    relas = {}
    nrelas = rela_sh[5] // 24
    for r in range(nrelas):
        r_off, r_info, r_addend = struct.unpack_from("<QQq", data, rela_sh[4] + r * 24)
        if (r_info & 0xFFFFFFFF) == 257:
            relas[r_off] = (r_info >> 32, r_addend)

    nent = ash[5] // 16
    seen_syms = set()
    for i in range(nent):
        ent_off = i * 16
        _fn_raw, def_hash, _norm_hash = struct.unpack_from("<QII", data, ash[4] + ent_off)
        if ent_off not in relas:
            errors.append(f".kx_cfi_alt entry #{i} at +0x{ent_off:x} missing R_AARCH64_ABS64 rela")
            continue
        r_sym, r_addend = relas[ent_off]
        if r_sym >= nsyms:
            errors.append(f".kx_cfi_alt entry #{i} references out-of-range symbol {r_sym}")
            continue
        st_name, _st_info, _st_other, st_shndx, st_val, _st_sz = syms[r_sym]
        sname = _read_cstr(strtab, st_name)
        if sname:
            seen_syms.add(sname)
        func_off = st_val + r_addend
        if st_shndx == 0 or st_shndx >= e_shnum or func_off < 4:
            errors.append(f".kx_cfi_alt entry #{i} ({sname or 'local'}) invalid target offset")
            continue
        tsh = shdrs[st_shndx]
        if tsh[1] == 8 or (tsh[2] & 0x4) == 0 or func_off > tsh[5]:
            errors.append(f".kx_cfi_alt entry #{i} ({sname or 'local'}) target not in exec section")
            continue
        actual_hash = struct.unpack_from("<I", data, tsh[4] + func_off - 4)[0]
        if actual_hash != def_hash:
            errors.append(
                f".kx_cfi_alt entry #{i} ({sname or 'local'}) default_hash 0x{def_hash:08x} "
                f"!= preamble 0x{actual_hash:08x} at +0x{func_off - 4:x}"
            )

    for req in ("init_module", "cleanup_module"):
        if req not in seen_syms:
            errors.append(f".kx_cfi_alt missing required SDK entry for {req} in {ko_path}")
    return nent

def check_ko(ko_path, readelf):
    errors = []

    sym_out = run_cmd([readelf, "-s", "-W", ko_path])
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND" and parts[0] != "0:":
            if parts[7] != "module_layout":
                errors.append(f"Unexpected undefined external symbol in {ko_path}: {parts[7]}")

    sec_out = run_cmd([readelf, "-S", "-W", ko_path])
    present_secs = set()
    for line in sec_out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)", line)
        if not m:
            continue
        present_secs.add(m.group(1))
        if m.group(1) == ".rodata" and "W" in m.group(2):
            errors.append(f".rodata section has forbidden W flag ({m.group(2)}) in {ko_path}")

    required_secs = {".plt", ".init.plt", ".text.ftrace_trampoline", ".text", ".kx_boot", ".kx_cfi_alt", ".modinfo", "__versions", ".gnu.linkonce.this_module"}
    missing_secs = sorted(required_secs - present_secs)
    if missing_secs:
        errors.append(f"Missing required Kernex .ko sections in {ko_path}: {', '.join(missing_secs)}")

    allowed_relocs = {
        "R_AARCH64_NONE",
        "R_AARCH64_ABS64",
        "R_AARCH64_ABS32",
        "R_AARCH64_ABS16",
        "R_AARCH64_PREL64",
        "R_AARCH64_PREL32",
        "R_AARCH64_PREL16",
        "R_AARCH64_MOVW_UABS_G0",
        "R_AARCH64_MOVW_UABS_G0_NC",
        "R_AARCH64_MOVW_UABS_G1",
        "R_AARCH64_MOVW_UABS_G1_NC",
        "R_AARCH64_MOVW_UABS_G2",
        "R_AARCH64_MOVW_UABS_G2_NC",
        "R_AARCH64_MOVW_UABS_G3",
        "R_AARCH64_LD_PREL_LO19",
        "R_AARCH64_ADR_PREL_LO21",
        "R_AARCH64_ADR_PREL_PG_HI21",
        "R_AARCH64_ADR_PREL_PG_HI21_NC",
        "R_AARCH64_ADD_ABS_LO12_NC",
        "R_AARCH64_LDST8_ABS_LO12_NC",
        "R_AARCH64_LDST16_ABS_LO12_NC",
        "R_AARCH64_LDST32_ABS_LO12_NC",
        "R_AARCH64_LDST64_ABS_LO12_NC",
        "R_AARCH64_LDST128_ABS_LO12_NC",
        "R_AARCH64_TSTBR14",
        "R_AARCH64_CONDBR19",
        "R_AARCH64_JUMP26",
        "R_AARCH64_CALL26",
    }
    rel_out = run_cmd([readelf, "-r", "-W", ko_path])
    cur_sec = ""
    for line in rel_out.splitlines():
        sm = re.match(r"Relocation section '([^']+)'", line)
        if sm:
            cur_sec = sm.group(1)
            continue
        if cur_sec.startswith(".rela.debug"):
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[2].startswith("R_AARCH64_"):
            if parts[2] not in allowed_relocs:
                errors.append(f"Unsupported Linux ARM64 kernel relocation in {cur_sec}: {parts[2]}")

    nent = check_ko_kcfi_alt(ko_path, errors)

    if errors:
        sys.stderr.write(f"[check/ko] FAILED ({ko_path}):\n")
        for e in errors:
            sys.stderr.write(f"  - {e}\n")
        sys.exit(1)

    print(
        f"[check/ko] OK: {ko_path} -> zero GOT/PLT relocs, pure RO .rodata, "
        f"{nent} KCFI alt entries verified, only module_layout UND"
    )

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["hub", "cfi", "ko"], required=True)
    ap.add_argument("--elf", required=True)
    ap.add_argument("--bin", default="")
    ap.add_argument("--readelf", default="llvm-readelf")
    ap.add_argument("--objdump", default="llvm-objdump")
    args = ap.parse_args()

    if args.mode == "hub":
        check_hub(args.elf, args.bin, args.readelf, args.objdump)
    elif args.mode == "cfi":
        check_cfi(args.elf, args.objdump)
    else:
        check_ko(args.elf, args.readelf)

if __name__ == "__main__":
    main()
