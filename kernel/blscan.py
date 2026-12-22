from _common import kc_path
import struct, sys
KC = kc_path()
data=open(KC,"rb").read()
# segments to scan (VA, fileoff, size)
SEGS=[("__TEXT_EXEC",0xfffffff007148000,1327104,0x68c000),
      ("__PLK_TEXT_EXEC",0xfffffff005b04000,16138240,0x1214000)]
def find_bl(target):
    out=[]
    for _,base,fo,sz in SEGS:
        for off in range(0,sz,4):
            w=struct.unpack_from("<I",data,fo+off)[0]
            op=w&0xFC000000
            if op==0x94000000 or op==0x14000000:  # bl or b
                imm=w&0x03FFFFFF
                if imm&0x02000000: imm-=0x04000000
                tgt=(base+off)+imm*4
                if tgt==target: out.append((base+off, "bl" if op==0x94000000 else "b"))
    return out
if __name__=="__main__":
    t=int(sys.argv[1],16)
    for a,k in find_bl(t): print("%s @0x%x"%(k,a))
