#!/usr/bin/env python3
# set_apfs_role.py — set the APFS volume role on every volume-superblock (APSB)
# copy in a bare container image, recomputing each Fletcher-64 checksum.
# Lets us give a ditto'd container the System role with NO root / entitlement /
# authenticated-root (which diskutil changeVolumeRole and fs ops all require).
#   usage: set_apfs_role.py <container.img> <volname-prefix> [role_int=1]
import struct, sys
p, pref = sys.argv[1], sys.argv[2].encode()
role = int(sys.argv[3]) if len(sys.argv) > 3 else 1   # APFS_VOL_ROLE_SYSTEM=1
BS = 4096
def fletcher64(buf):
    s1 = s2 = 0
    for i in range(0, len(buf), 4):
        s1 += int.from_bytes(buf[i:i+4], 'little'); s2 += s1
    c1 = 0xffffffff - ((s1 + s2) % 0xffffffff)
    c2 = 0xffffffff - ((s1 + c1) % 0xffffffff)
    return (c2 << 32) | c1
d = bytearray(open(p, 'rb').read())
n = 0
for off in range(0, len(d), BS):
    if d[off+0x20:off+0x24] == b'APSB':
        vi = d.find(pref, off, off+BS)
        if vi < 0: continue
        struct.pack_into('<H', d, vi+260, role)          # apfs_role = volname+260
        struct.pack_into('<Q', d, off, fletcher64(bytes(d[off+8:off+BS])))
        n += 1
open(p, 'wb').write(d)
print(f"set role={role} on {n} APSB copies (checksums fixed)")
