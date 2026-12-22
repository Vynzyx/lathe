#!/usr/bin/env python3
from _common import kc_path
"""kext RE tooling for the ipswlab kernelcache.

The stock kctool xref relies on capstone linear disassembly, which desyncs on
data-in-code (pervasive in prelinked kexts) and silently misses references. This
tool decodes ADRP/ADD/LDR *manually* at every 4-byte-aligned word, so it finds
string/data references regardless of alignment — the thing that was blocking the
AppleMobileADBE0 / IOMobileFramebuffer display-timing-info RE.

Usage:
  kextre.py xref <hexaddr>          # find code that forms a pointer to <addr>
  kextre.py str <substring>         # find strings + their VAs
  kextre.py dis <hexaddr> [n]       # disassemble n insns at VA
  kextre.py func <hexaddr>          # disassemble the function containing VA
  kextre.py kexts                   # list prelinked kexts + load addrs
"""
import struct, sys, bisect
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

KC = kc_path()
data = open(KC, "rb").read()

# --- segment table (main mach-o) ---
_, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", data, 0)
o = 32
SEGS = []  # (name, vmaddr, vmsize, fileoff, filesize, initprot)
symoff = nsyms = stroff = 0
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, o)
    if cmd == 0x19:
        nm = data[o+8:o+24].split(b"\0")[0].decode()
        vm, vs, fo, fs = struct.unpack_from("<QQQQ", data, o+24)
        maxprot, initprot = struct.unpack_from("<ii", data, o+24+32)
        SEGS.append((nm, vm, vs, fo, fs, initprot))
    if cmd == 0x2:
        symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", data, o+8)
    o += cmdsize

def va2off(va):
    for nm, vm, vs, fo, fs, ip in SEGS:
        if vm <= va < vm+vs and va-vm < fs:
            return fo + (va-vm)
    return None

def off2va(off):
    for nm, vm, vs, fo, fs, ip in SEGS:
        if fo <= off < fo+fs:
            return vm + (off-fo)
    return None

EXEC = [(nm, vm, vs, fo, fs) for nm, vm, vs, fo, fs, ip in SEGS if (ip & 4)]

# --- symbols (sparse, but useful where present) ---
syms = []
for i in range(nsyms):
    b = symoff + i*16
    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", data, b)
    if n_value == 0:
        continue
    e = data.find(b"\0", stroff+n_strx)
    syms.append((n_value, data[stroff+n_strx:e].decode("latin1")))
syms.sort()
svals = [v for v, _ in syms]
def sym(va):
    i = bisect.bisect_right(svals, va) - 1
    if i < 0:
        return "?"
    d = va - syms[i][0]
    return f"{syms[i][1]}+0x{d:x}" if d else syms[i][1]

# --- manual ADRP + ADD/LDR page-relative pointer former ---
def find_refs(target):
    """Return list of (code_va, kind) that form a pointer equal to target via
    ADRP+ADD or ADRP+LDR(literal offset). Scans every exec word, tracks the last
    ADRP per register within a small window."""
    out = []
    for nm, vm, vs, fo, fs in EXEC:
        n = fs & ~3
        # last ADRP page per Rd, and the addr it was seen at
        adrp_page = [None]*32
        adrp_at = [0]*32
        for p in range(0, n, 4):
            w = struct.unpack_from("<I", data, fo+p)[0]
            va = vm + p
            op31 = (w >> 31) & 1
            b2824 = (w >> 24) & 0x1f
            if op31 == 1 and b2824 == 0x10:  # ADRP
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7ffff
                imm = ((immhi << 2) | immlo)
                if imm & (1 << 20):
                    imm -= (1 << 21)
                page = (va & ~0xfff) + (imm << 12)
                rd = w & 0x1f
                adrp_page[rd] = page
                adrp_at[rd] = va
                continue
            # ADD (immediate, 64-bit, LSL 0): 0x91 top byte
            if (w >> 24) & 0xff == 0x91:
                rd = w & 0x1f
                rn = (w >> 5) & 0x1f
                imm12 = (w >> 10) & 0xfff
                if adrp_page[rn] is not None and va - adrp_at[rn] < 0x400:
                    if adrp_page[rn] + imm12 == target:
                        out.append((va, "adrp+add"))
                continue
            # LDR (immediate unsigned offset, 64-bit): 0xf9 top byte, forms &page[off]
            if (w >> 24) & 0xff == 0xf9 and (w >> 22) & 1 == 1:
                rn = (w >> 5) & 0x1f
                imm12 = ((w >> 10) & 0xfff) << 3
                if adrp_page[rn] is not None and va - adrp_at[rn] < 0x400:
                    if adrp_page[rn] + imm12 == target:
                        out.append((va, "adrp+ldr"))
    return out

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
def dis(va, n=40):
    off = va2off(va)
    if off is None:
        print("unmapped", hex(va)); return
    code = data[off:off+n*4]
    for insn in md.disasm(code, va):
        ann = ""
        try:
            if insn.mnemonic in ("bl", "b") and insn.operands:
                ann = f"  ; -> {sym(insn.operands[0].imm)}"
        except Exception:
            pass
        print(f"0x{insn.address:x}: {insn.bytes.hex():8s} {insn.mnemonic} {insn.op_str}{ann}")

def find_func_start(va):
    """Walk back to a likely function start (stp x29,x30 / sub sp,sp preamble or a
    preceding ret+pad)."""
    off = va2off(va)
    for p in range(off, off-0x2000, -4):
        w = struct.unpack_from("<I", data, p)[0]
        # stp x29,x30,[sp,#-N]! (0xa9..7bfd) or sub sp,sp,#imm (0xd10..3ff) after a ret/brk
        prevw = struct.unpack_from("<I", data, p-4)[0]
        if prevw in (0xd65f03c0,) or (prevw & 0xffe0001f) == 0xd4200000:  # ret / brk before
            return off2va(p)
    return off2va(off & ~0xf)

def strings(sub):
    subb = sub.encode()
    i = 0
    seen = set()
    while True:
        j = data.find(subb, i)
        if j < 0:
            break
        s = j
        while s > 0 and 0x20 <= data[s-1] < 0x7f:
            s -= 1
        e = j
        while e < len(data) and 0x20 <= data[e] < 0x7f:
            e += 1
        va = off2va(s)
        key = (s,)
        if key not in seen:
            seen.add(key)
            print(f"0x{va:x}  {data[s:e].decode('latin1')[:90]!r}" if va else f"(off 0x{s:x}) {data[s:e][:90]!r}")
        i = j+1

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "xref":
        t = int(sys.argv[2], 16)
        for va, kind in find_refs(t):
            print(f"0x{va:x} {kind}  ({sym(va)})")
    elif cmd == "str":
        strings(sys.argv[2])
    elif cmd == "dis":
        dis(int(sys.argv[2], 16), int(sys.argv[3]) if len(sys.argv) > 3 else 40)
    elif cmd == "func":
        va = int(sys.argv[2], 16)
        st = find_func_start(va)
        print(f"; function start ~0x{st:x}")
        dis(st, 120)
    elif cmd == "segs":
        for s in SEGS:
            print(s[0], hex(s[1]), "size", hex(s[2]), "prot", s[5])
