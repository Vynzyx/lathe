#!/usr/bin/env python3
from _common import cm_path
# RE helper for the extracted containermanagerd (arm64e MH_EXECUTE, base 0x100000000).
import sys, struct
from capstone import *
from capstone.arm64 import *
import subprocess

CM = cm_path()
data = open(CM, "rb").read()

# Parse LC_SEGMENT_64 for va<->off. arm64 mach-o.
segs = []
def parse():
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, resv = struct.unpack_from("<IiiIIIII", data, 0)
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off+8:off+24].split(b"\x00")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off+24)
            segs.append((segname, vmaddr, fileoff, vmsize, filesize))
        off += cmdsize
parse()

def va2off(va):
    for n, vm, fo, vs, fs in segs:
        if vm <= va < vm+vs and (va-vm) < fs:
            return fo + (va-vm)
    return None
def off2va(off):
    for n, vm, fo, vs, fs in segs:
        if fo <= off < fo+fs:
            return vm + (off-fo)
    return None

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True

def disas(va, count=60):
    o = va2off(va)
    for ins in md.disasm(data[o:o+count*4], va):
        print("0x%09x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))

def find_str(s):
    needle = s.encode()
    out = []; start = 0
    while True:
        i = data.find(needle, start)
        if i < 0: break
        out.append((i, off2va(i))); start = i+1
    return out

def xrefs(target_va):
    """ADRP+ADD compute of target_va across all exec segs."""
    refs = []
    for n, vm, fo, vs, fs in segs:
        if "TEXT" not in n: continue
        code = data[fo:fo+fs]
        page = {}
        for ins in md.disasm(code, vm):
            if ins.id == ARM64_INS_ADRP:
                page[ins.operands[0].reg] = ins.operands[1].imm
            elif ins.id == ARM64_INS_ADD and len(ins.operands)==3 and ins.operands[2].type==ARM64_OP_IMM:
                rn = ins.operands[1].reg
                if rn in page and page[rn]+ins.operands[2].imm == target_va:
                    refs.append(ins.address)
    return refs

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "seg":
        for s in segs: print(s)
    elif cmd == "str":
        for o,va in find_str(sys.argv[2]): print("off 0x%x va 0x%x"%(o, va or 0))
    elif cmd == "xref":
        # arg can be a string or hex va
        a = sys.argv[2]
        if a.startswith("0x"):
            tv = int(a,16)
        else:
            hits = find_str(a)
            if not hits: print("no string"); sys.exit()
            tv = hits[0][1]
            print("string va = 0x%x"%tv)
        for r in xrefs(tv): print("xref @ 0x%x"%r)
    elif cmd == "disas":
        disas(int(sys.argv[2],16), int(sys.argv[3]) if len(sys.argv)>3 else 60)
