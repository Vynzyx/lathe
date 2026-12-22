#!/usr/bin/env python3
from _common import kc_path
import struct, sys, bisect
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

KC = kc_path()
data = open(KC, "rb").read()

magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, resv = struct.unpack_from("<IiiIIIII", data, 0)
o = 32
SEGS = []
symoff = nsyms = stroff = strsize = 0
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, o)
    if cmd == 0x19:  # LC_SEGMENT_64
        segname = data[o+8:o+24].split(b"\0")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, o+24)
        SEGS.append((segname, vmaddr, vmsize, fileoff, filesize))
    if cmd == 0x2:  # LC_SYMTAB
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, o+8)
    o += cmdsize

syms = []
for i in range(nsyms):
    b = symoff + i*16
    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", data, b)
    if n_value == 0:
        continue
    e = data.find(b"\0", stroff+n_strx)
    syms.append((n_value, data[stroff+n_strx:e].decode("latin1")))
syms.sort()
vals = [v for v, _ in syms]

def sym(va):
    i = bisect.bisect_right(vals, va) - 1
    if i < 0:
        return "?"
    d = va - syms[i][0]
    return f"{syms[i][1]}+0x{d:x}" if d else syms[i][1]

def va2off(va):
    for n, vma, vms, fo, fs in SEGS:
        if vma <= va < vma + vms and va - vma < fs:
            return fo + (va - vma)
    return None

def read(va, n):
    o = va2off(va)
    return data[o:o+n] if o is not None else None

def rd64(va):
    b = read(va, 8)
    return struct.unpack_from("<Q", b)[0] if b else None

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

def dis(va0, n):
    o2 = va2off(va0)
    if o2 is None:
        print("unmapped", hex(va0)); return
    code = data[o2:o2+n*4]
    for insn in md.disasm(code, va0):
        s = insn.mnemonic
        ann = ""
        for op in insn.operands:
            if op.type == 2:  # ARM64_OP_IMM
                continue
            if op.type == 1:  # reg
                continue
            if op.type == 3 and insn.mnemonic.startswith("adr"):
                ann = f"  ; -> 0x{op.imm:x} ({sym(op.imm)})"
        # branch targets
        if insn.mnemonic in ("bl", "b") or insn.mnemonic.startswith("b."):
            imm = insn.operands[0].imm
            t = insn.address + imm
            if insn.mnemonic in ("bl", "b"):
                ann = f"  ; -> 0x{t:x} {sym(t)}"
            else:
                ann = f"  ; -> 0x{t:x}"
        print(f"0x{insn.address:x}: {insn.bytes.hex():8s}  {insn.mnemonic} {insn.op_str}{ann}")

def xrefs(target, seg_names=("__TEXT_EXEC", "__TEXT", "__PRELINK_TEXT", "__PLK_TEXT_EXEC")):
    out = []
    for n, vma, vms, fo, fs in SEGS:
        if n not in seg_names:
            continue
        code = data[fo:fo+fs]
        for insn in md.disasm(code, vma):
            if insn.mnemonic == "adrp":
                rd = insn.reg_name(insn.operands[0].reg)
                imm = insn.operands[1].imm
                page = (insn.address & ~0xfff) + imm
                for insn2 in md.disasm(code[max(0,insn.address-vma):fo+fs-fo+0], insn.address+4):
                    pass
            # simpler: disasm again with a small window
    for n, vma, vms, fo, fs in SEGS:
        if n not in seg_names:
            continue
        code = data[fo:fo+fs]
        insns = list(md.disasm(code, vma))
        for idx, insn in enumerate(insns):
            if insn.mnemonic == "adrp":
                rd = insn.reg_name(insn.operands[0].reg)
                page = (insn.address & ~0xfff) + insn.operands[1].imm
                for j in range(idx+1, min(idx+6, len(insns))):
                    w2 = insns[j]
                    if w2.mnemonic == "add" and len(w2.operands) >= 3 and w2.reg_name(w2.operands[1].reg) == rd and w2.operands[2].type == 2:
                        v = page + w2.operands[2].imm
                        if v == target:
                            out.append((insn.address, "adrp+add"))
                            break
                    if w2.mnemonic == "ldr" and len(w2.operands) >= 3 and w2.reg_name(w2.operands[1].reg) == rd:
                        v = page + w2.operands[2].mem.disp
                        if v == target:
                            out.append((insn.address, "adrp+ldr"))
                            break
            elif insn.mnemonic == "adr" and len(insn.operands) >= 2:
                if insn.operands[1].imm == target:
                    out.append((insn.address, "adr"))
    return out

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: kctool.py sym <va> | xref <va> | rd <va> [bytes]")
    cmd = sys.argv[1]
    if cmd == "segs":
        for s in SEGS:
            print(s)
    elif cmd == "dis":
        va = int(sys.argv[2], 16)
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 60
        dis(va, n)
    elif cmd == "sym":
        for a in sys.argv[2:]:
            va = int(a, 16)
            print(f"0x{va:x} = {sym(va)}")
    elif cmd == "xref":
        t = int(sys.argv[2], 16)
        for pc, kind in xrefs(t):
            print(f"0x{pc:x} {kind}  ({sym(pc)})")
    elif cmd == "rd":
        va = int(sys.argv[2], 16)
        n = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x40
        b = read(va, n)
        print(b.hex() if b else "unmapped")
