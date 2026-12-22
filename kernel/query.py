#!/usr/bin/env python3
"""Query the index built by buildidx.py: callers and references of an address."""
import struct, pickle, sys
from _common import kc_path, index_path

KC = kc_path()
IDX = index_path()
data = open(KC, "rb").read()
idx = pickle.load(open(IDX, "rb"))
branches, adrs, adrps = idx["branches"], idx["adrs"], idx["adrps"]
SEGS = idx["segs"]

def va2off(va):
    for n, vma, vms, fo, fs in SEGS:
        if vma <= va < vma + vms and va - vma < fs:
            return fo + (va - vma)
    return None

def bl_b_to(target, kind=None):
    return [(p, k) for p, t, k in branches if t == target and (kind is None or k == kind)]

def adr_to(target):
    return [p for p, t in adrs if t == target]

def adrp_to(target):
    out = []
    for pc, page, rd in adrps:
        # only look at sites whose page is within +-0x4000 of target (add imm12<<12 max, ldr <<3)
        if not (page - 0x4000 <= target <= page + 0x4000 + 0x3fff):
            continue
        o = va2off(pc)
        if o is None:
            continue
        for j in range(1, 7):
            b = o + j*4
            if b + 4 > len(data):
                break
            w = struct.unpack_from("<I", data, b)[0]
            if (w & 0xffc00000) == 0x91000000 and ((w >> 5) & 0x1f) == rd:  # add xN, xN, #imm12
                sh = (w >> 22) & 1
                v = page + (((w >> 10) & 0xfff) << (12 if sh else 0))
                if v == target:
                    out.append((pc, "adrp+add"))
                    break
            if (w & 0xffc00000) == 0xf9400000 and ((w >> 5) & 0x1f) == rd:  # ldr xN, [xN, #imm]
                v = page + (((w >> 10) & 0xfff) << 3)
                if v == target:
                    out.append((pc, "adrp+ldr"))
                    break
    return out

if __name__ == "__main__":
    t = int(sys.argv[1], 16)
    print(f"target 0x{t:x}")
    for pc, k in bl_b_to(t, "bl"):
        print(f"  bl  from 0x{pc:x}")
    for pc, k in bl_b_to(t, "b"):
        print(f"  b   from 0x{pc:x}")
    for pc in adr_to(t):
        print(f"  adr from 0x{pc:x}")
    for pc, k in adrp_to(t):
        print(f"  {k} from 0x{pc:x}")
