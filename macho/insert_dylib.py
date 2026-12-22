#!/usr/bin/env python3
# Minimal LC_LOAD_DYLIB inserter for arm64 Mach-O (thin). Adds a load command pointing at
# a dylib so the shim loads into the target. Uses the free padding between the load commands
# and the first segment's file data. Re-sign afterwards (codesign -f -s - --entitlements ...).
import sys, struct

def insert(path, out, dylib="/usr/lib/shim.dylib"):
    data = bytearray(open(path, "rb").read())
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xfeedfacf:
        raise SystemExit("not a 64-bit thin Mach-O (magic=0x%x)" % magic)
    # mach_header_64: magic,cputype,cpusubtype,filetype,ncmds,sizeofcmds,flags,reserved
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    hdr = 32
    # find end of load commands + lowest section/segment file offset (start of payload)
    off = hdr
    lc_end = hdr + sizeofcmds
    lowest_fileoff = len(data)
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64: scan its section_64 entries for the min data offset
            nsects = struct.unpack_from("<I", data, off+64)[0]
            so = off + 72  # first section_64 struct
            for _s in range(nsects):
                secoff = struct.unpack_from("<I", data, so+48)[0]  # section_64.offset (u32)
                if secoff > 0 and secoff < lowest_fileoff:
                    lowest_fileoff = secoff
                so += 80
        off += cmdsize
    # new LC_LOAD_DYLIB
    name = dylib.encode() + b"\0"
    namelen = (len(name) + 7) & ~7
    cmdsize = 24 + namelen
    free = lowest_fileoff - lc_end
    if free < cmdsize:
        raise SystemExit("not enough header padding: need %d, have %d" % (cmdsize, free))
    newcmd = struct.pack("<IIIIII", 0x0c, cmdsize, 24, 0, 0x10000, 0x10000) + name + b"\0"*(namelen-len(name))
    assert len(newcmd) == cmdsize
    data[lc_end:lc_end+cmdsize] = newcmd
    struct.pack_into("<II", data, 16, ncmds+1, sizeofcmds+cmdsize)
    open(out, "wb").write(data)
    print("inserted LC_LOAD_DYLIB %s: ncmds %d->%d sizeofcmds %d->%d (free was %d)" %
          (dylib, ncmds, ncmds+1, sizeofcmds, sizeofcmds+cmdsize, free))

if __name__ == "__main__":
    insert(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "/usr/lib/shim.dylib")
