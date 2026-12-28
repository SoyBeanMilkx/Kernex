#!/usr/bin/env python3
import argparse
import glob
import os
import shutil
import subprocess
import sys

def find_addr2line(explicit: str) -> str:
    if explicit:
        return explicit
    found = shutil.which("llvm-addr2line") or shutil.which("addr2line")
    if found:
        return found
    roots = []
    for env in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    home = os.path.expanduser("~")
    roots.extend(sorted(glob.glob(f"{home}/Library/Android/sdk/ndk/*"), reverse=True))
    roots.extend(sorted(glob.glob(f"{home}/Android/Sdk/ndk/*"), reverse=True))
    for r in roots:
        hits = glob.glob(f"{r}/toolchains/llvm/prebuilt/*/bin/llvm-addr2line")
        if hits:
            return hits[0]
    return "llvm-addr2line"

def main():
    ap = argparse.ArgumentParser(description="Symbolize kx_hub runtime addresses")
    ap.add_argument("--elf", default="build/kx_hub.elf", help="Unstripped kx_hub.elf path")
    ap.add_argument("--base", required=True, help="Runtime hub_base hex address from --status")
    ap.add_argument("--addr2line", default="", help="addr2line binary")
    ap.add_argument("addrs", nargs="+", help="Runtime PC/LR hex addresses (or offsets if < base)")
    args = ap.parse_args()

    tool = find_addr2line(args.addr2line)
    base = int(args.base, 16)
    offsets = []
    for raw in args.addrs:
        val = int(raw, 16)
        off = (val - base) if val >= base else val
        offsets.append(f"0x{off:x}")

    cmd = [tool, "-f", "-i", "-p", "-e", args.elf] + offsets
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        sys.stderr.write(p.stderr)
        sys.exit(p.returncode)

    for raw, off, line in zip(args.addrs, offsets, p.stdout.splitlines()):
        print(f"{raw} (+{off}): {line}")

if __name__ == "__main__":
    main()
