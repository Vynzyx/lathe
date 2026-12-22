#!/usr/bin/env python3
from _common import dsc_dir
# Minimal dyld_shared_cache RE for iOS15 split caches. Reads mounted RO cache files.
import sys, struct, os
from capstone import *
from capstone.arm64 import *

DIR = dsc_dir()
FILES = ["dyld_shared_cache_arm64"] + ["dyld_shared_cache_arm64.%d"%i for i in range(1,6)]

class Cache:
    def __init__(self):
        # load all subcache mappings: list of (fileidx, vaddr, size, fileoff)
        self.maps = []
        self.blobs = []
        for fi, fn in enumerate(FILES):
            p = os.path.join(DIR, fn)
            b = open(p, "rb").read()
            self.blobs.append(b)
            mappingOffset, mappingCount = struct.unpack_from("<II", b, 16)
            for m in range(mappingCount):
                off = mappingOffset + m*32
                address, size, fileOffset, maxProt, initProt = struct.unpack_from("<QQQII", b, off)
                self.maps.append((fi, address, size, fileOffset))
        # images live in the main cache header
        b = self.blobs[0]
        # dyld_cache_header: imagesOffset/Count are at specific fields; use
        # imagesOffsetOld? For iOS15 use imagesOffset (0x1c0?) Let's parse via known layout.
        # Fields: magic[16], mappingOffset(16),mappingCount(20),imagesOffsetOld(24),
        # imagesCountOld(28)... newer: imagesOffset@0x1c0, imagesCount@0x1c4? Try both.
        self.images = []
        for (io, ic) in [(struct.unpack_from("<I",b,0x1c0)[0], struct.unpack_from("<I",b,0x1c4)[0]),
                         (struct.unpack_from("<I",b,24)[0], struct.unpack_from("<I",b,28)[0])]:
            if 0 < ic < 5000 and io < len(b):
                ok=True
                imgs=[]
                for i in range(ic):
                    off = io + i*32
                    if off+32>len(b): ok=False;break
                    address, modt, inode, pathOff, pad = struct.unpack_from("<QQQII", b, off)
                    if pathOff>=len(b): ok=False;break
                    end=b.find(b"\x00",pathOff)
                    path=b[pathOff:end].decode('utf-8','replace')
                    imgs.append((address,path))
                if ok and imgs:
                    self.images=imgs; break

    def va2data(self, va, n):
        for fi, address, size, fileOffset in self.maps:
            if address <= va < address+size:
                o = fileOffset + (va-address)
                return self.blobs[fi][o:o+n]
        return None

    def find_image(self, substr):
        return [(a,p) for a,p in self.images if substr in p]

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN); md.detail=True

def read_export_trie(b, off, end, prefix, out):
    # standard dyld export trie walk
    if off>=end: return
    termSize = b[off]; p=off+1
    if termSize:
        # skip flags+offset (uleb) — read symbol offset
        flags,p2 = uleb(b,p)
        addr,p3 = uleb(b,p2)
        out[prefix]=addr
    child_p = off+1+termSize
    nchild = b[child_p]; child_p+=1
    for _ in range(nchild):
        e = b.find(b"\x00", child_p)
        s = b[child_p:e].decode()
        nodeoff,child_p2 = uleb(b, e+1)
        read_export_trie(b, off - (off-... ) if False else 0, 0, 0, out) if False else None
        read_export_trie(b, TRIE_BASE+nodeoff, end, prefix+s, out)
        child_p = child_p2

def uleb(b,p):
    r=0;s=0
    while True:
        x=b[p];p+=1;r|=(x&0x7f)<<s
        if not (x&0x80):break
        s+=7
    return r,p

if __name__=="__main__":
    c=Cache()
    cmd=sys.argv[1]
    if cmd=="maps":
        for m in c.maps: print("file%d va=0x%x size=0x%x foff=0x%x"%m)
    elif cmd=="img":
        for a,p in c.find_image(sys.argv[2]): print("0x%x  %s"%(a,p))
    elif cmd=="nimg":
        print("images:", len(c.images))
