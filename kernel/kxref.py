#!/usr/bin/env python3
from _common import kc_path
# Better kernel xref: track adrp per-reg, report any add/ldr/str that references a
# target VA (or page+offset in a range). Prints instruction VA + computed target.
import sys, struct
from capstone import *
from capstone.arm64 import *

KC = kc_path()
data=open(KC,"rb").read()
SEGS=[("__TEXT_EXEC",0xfffffff007148000,1327104,0x68c000)]
def seg_of(name):
    for n,b,fo,sz in SEGS:
        if n==name: return b,fo,sz
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True

def scan(lo, hi):
    base,fo,sz=seg_of("__TEXT_EXEC")
    code=data[fo:fo+sz]
    page={}
    hits=[]
    pos=0
    while pos < len(code):
      advanced=False
      for ins in md.disasm(code[pos:], base+pos):
        advanced=True
        oid=ins.id
        if oid==ARM64_INS_ADRP:
            page[ins.operands[0].reg]=ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
        elif oid==ARM64_INS_ADD and len(ins.operands)==3 and ins.operands[2].type==ARM64_OP_IMM:
            rn=ins.operands[1].reg
            if rn in page:
                v=(page[rn]+ins.operands[2].imm) & 0xFFFFFFFFFFFFFFFF
                if lo<=v<hi: hits.append((ins.address,v,"add %s"%ins.op_str))
                page[ins.operands[0].reg]=v  # track computed base for ldr
        elif oid in (ARM64_INS_LDR,ARM64_INS_STR,ARM64_INS_LDRB,ARM64_INS_STRB,ARM64_INS_LDRH,ARM64_INS_LDP,ARM64_INS_STP):
            for op in ins.operands:
                if op.type==ARM64_OP_MEM and op.mem.base in page:
                    v=(page[op.mem.base]+op.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    if lo<=v<hi: hits.append((ins.address,v,"%s %s"%(ins.mnemonic,ins.op_str)))
        pos = ins.address - base + 4
      if not advanced:
        pos += 4
        page.clear()
    return hits

if __name__=="__main__":
    lo=int(sys.argv[1],16); hi=int(sys.argv[2],16) if len(sys.argv)>2 else lo+8
    for a,v,txt in scan(lo,hi):
        print("0x%x -> 0x%x  %s"%(a,v,txt))
