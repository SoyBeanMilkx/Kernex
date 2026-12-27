#!/usr/bin/env python3
import argparse
import gzip
import os
import re
import struct
import subprocess
import sys
import tempfile

def extract_mod_name(elf_bytes: bytes) -> str:
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError("Input is not a valid ELF file")
    if elf_bytes[4] != 2 or elf_bytes[5] != 1:
        raise ValueError("Expected 64-bit little-endian ELF (.ko)")

    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise ValueError("Invalid ELF section header table")

    shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_sz = struct.unpack_from("<QQ", elf_bytes, shstr_hdr_off + 24)
    shstr = elf_bytes[shstr_off : shstr_off + shstr_sz]

    for i in range(e_shnum):
        hdr_off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", elf_bytes, hdr_off)[0]
        end = shstr.find(b"\x00", sh_name)
        if end < 0:
            continue
        sec_name = shstr[sh_name:end].decode("ascii", errors="ignore")
        if sec_name != ".modinfo":
            continue
        mi_off, mi_sz = struct.unpack_from("<QQ", elf_bytes, hdr_off + 24)
        modinfo = elf_bytes[mi_off : mi_off + mi_sz]
        for entry in modinfo.split(b"\x00"):
            if entry.startswith(b"name="):
                return entry[5:].decode("ascii")

    raise ValueError("Failed to find 'name=...' entry in .modinfo section")

def emit_c_source(mod_name: str, gz_bytes: bytes, out_path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    lines = [
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        f'const char __kx_embedded_mod_name[] = "{mod_name}";',
        "",
        "const uint8_t __kx_embedded_ko_gz[] = {",
    ]
    for i in range(0, len(gz_bytes), 16):
        chunk = gz_bytes[i : i + 16]
        hex_vals = ", ".join(f"0x{b:02x}" for b in chunk)
        lines.append(f"    {hex_vals},")
    lines.append("};")
    lines.append("")
    lines.append(f"const size_t __kx_embedded_ko_gz_len = {len(gz_bytes)}U;")
    lines.append("")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

def main() -> None:
    ap = argparse.ArgumentParser(description="Strip & gzip-embed a Kernex .ko into C source")
    ap.add_argument("--ko", required=True, help="Input universal .ko path")
    ap.add_argument("--objcopy", default="llvm-objcopy", help="Path to llvm-objcopy / objcopy")
    ap.add_argument("--out", required=True, help="Output generated .c file path")
    ap.add_argument("--name", default="", help="Optional module name override")
    args = ap.parse_args()

    raw_size = os.path.getsize(args.ko)

    fd, stripped_path = tempfile.mkstemp(prefix="kx_pack_", suffix=".ko")
    os.close(fd)
    try:
        p = subprocess.run(
            [args.objcopy, "--strip-debug", args.ko, stripped_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if p.returncode != 0:
            sys.stderr.write(f"[pack_ko] objcopy --strip-debug failed:\n{p.stderr}\n")
            sys.exit(1)

        with open(stripped_path, "rb") as f:
            stripped_bytes = f.read()
    finally:
        if os.path.exists(stripped_path):
            os.unlink(stripped_path)

    mod_name = args.name if args.name else extract_mod_name(stripped_bytes)
    if not re.match(r"^[A-Za-z0-9_-]+$", mod_name):
        sys.stderr.write(f"[pack_ko] Invalid module name: '{mod_name}'\n")
        sys.exit(1)

    gz_bytes = gzip.compress(stripped_bytes, compresslevel=9, mtime=0)
    emit_c_source(mod_name, gz_bytes, args.out)

    print(
        f"[pack_ko] {args.ko} (name={mod_name}): "
        f"raw={raw_size}B -> stripped={len(stripped_bytes)}B -> gz={len(gz_bytes)}B -> {args.out}"
    )

if __name__ == "__main__":
    main()
