#!/usr/bin/env python3
import argparse
import subprocess
import sys

def main():
    ap = argparse.ArgumentParser(description="Symbolize kx_hub runtime addresses")
    ap.add_argument("--elf", default="build/kx_hub.elf", help="Unstripped kx_hub.elf path")
    ap.add_argument("--base", required=True, help="Runtime hub_base hex address from --status")
    ap.add_argument("--addr2line", default="llvm-addr2line", help="addr2line binary")
    ap.add_argument("addrs", nargs="+", help="Runtime PC/LR hex addresses (or offsets if < base)")
    args = ap.parse_args()

    base = int(args.base, 16)
    offsets = []
    for raw in args.addrs:
        val = int(raw, 16)
        off = (val - base) if val >= base else val
        offsets.append(f"0x{off:x}")

    cmd = [args.addr2line, "-f", "-i", "-p", "-e", args.elf] + offsets
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        sys.stderr.write(p.stderr)
        sys.exit(p.returncode)

    for raw, off, line in zip(args.addrs, offsets, p.stdout.splitlines()):
        print(f"{raw} (+{off}): {line}")

if __name__ == "__main__":
    main()
