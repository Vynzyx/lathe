#!/usr/bin/env python3
from _common import kc_path
"""Build a call/branch/adr index over the kernel text segments (one pass, cached)."""
import struct, pickle, sys, os

KC = kc_path()
from _common import index_path
IDX = index_path()

data = open(KC, "rb").read()
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, resv = struct.unpack_from("<IiiIIIII", data, 0)
o = 32
SEGS = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, o)
    if cmd == 0x19:
        segname = data[o+8:o+24].split(b"\0")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, o+24)
        SEGS.append((segname, vmaddr, vmsize, fileoff, filesize))
    o += cmdsize

TEXT = ("__TEXT", "__TEXT_EXEC")

def build():
    branches = []   # (pc, target, kind) for bl/b
    adrs = []       # (pc, target) for adr
    adrps = []      # (pc, page, rd) for adrp
    for n, vma, vms, fo, fs in SEGS:
        if n not in TEXT:
            continue
        code = data[fo:fo+fs]
        for i in range(0, len(code)-4, 4):
            w = struct.unpack_from("<I", code, i)[0]
            pc = vma + i
            if (w & 0xfc000000) == 0x94000000:  # bl
                imm = w & 0x3ffffff
                if imm & (1<<25): imm -= (1<<26)
                branches.append((pc, pc + imm*4, "bl"))
            elif (w & 0xfc000000) == 0x14000000:  # b
                imm = w & 0x3ffffff
                if imm & (1<<25): imm -= (1<<26)
                branches.append((pc, pc + imm*4, "b"))
            elif (w & 0x9f000000) == 0x10000000:  # adr
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7ffff
                imm = (immhi << 2) | immlo
                if imm & (1<<20): imm -= (1<<21)
                adrs.append((pc, pc + imm))
            elif (w & 0x9f000000) == 0x90000000:  # adrp
                rd = w & 0x1f
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7ffff
                imm = (immhi << 2) | immlo
                if imm & (1<<20): imm -= (1<<21)
                page = (pc & ~0xfff) + (imm << 12)
                adrps.append((pc, page, rd))
    pickle.dump({"branches": branches, "adrs": adrs, "adrps": adrps, "segs": SEGS},
                open(IDX, "wb"))
    print(f"indexed: {len(branches)} branches, {len(adrs)} adrs, {len(adrps)} adrps")

if __name__ == "__main__":
    build()
