#!/usr/bin/env python3
"""
patch_dyld_cache.py — force iOS dyld to ACCEPT the dyld shared cache.

THE BLOCKER (full-OS boot, 2026-09-03): booting the real iOS system volume,
dyld maps the production dyld_shared_cache_arm64, then calls
    fcntl(fd, F_ADDFILESIGS_RETURN, &fsignatures)
to register the cache's code signature with the kernel. In this hardware-less
VMM that fcntl returns -1, so dyld reports reason string 0x4d88c
"code signature registration for shared cache failed", UNMAPS the cache, and
falls back to per-file dylib loading — but libSystem.B.dylib exists ONLY in the
cache, so:  "Library not loaded: /usr/lib/libSystem.B.dylib" -> initproc fails.

THE FIX: the cache-map routine's post-fcntl logic (dyld __TEXT file offsets):
    0x29710  cmn  w0, #1
    0x29714  b.eq 0x29734          ; fcntl == -1  -> reject "registration failed" (0x4d88c)
    0x29718  ldr  x8,[sp,#0xa0]    ; fs_file_start (kernel-filled on success)
    0x2971c  ldr  x9,[sp,#0x100]   ; blob_start
    0x29720  cmp  x8, x9
    0x29724  b.hs 0x2974c          ; fs_file_start >= blob_start -> ACCEPT (0x2974c)
    0x29728  ...                   ; else reject "does not cover entire file" (0x4d8c0)
The ACCEPT path (0x2974c) mmaps the cache PROT_READ|PROT_EXEC and validates its
first page. Because the kernel boots with cs_enforcement DISABLED, that RX mmap
succeeds WITHOUT a registered signature — so we just force both branches to accept:
    0x29714  b.eq 0x29734  ->  NOP            (0xd503201f)
    0x29724  b.hs 0x2974c  ->  b 0x2974c      (0x1400000a)

After patching, re-sign adhoc so the kernel loads it (cs_enforcement is off, but
dyld still needs a valid CodeDirectory with correct page hashes):
    codesign --remove-signature <out> ; codesign --force --sign - <out>
Then place <out> as /usr/lib/dyld in the booted rootfs container (must also be an
UNCOMPRESSED file — see docs/dyld-cache-patch.md for the container-staging steps).

Offsets are for the iPhone8,4 / iOS 15.8.8 (19H422) dyld (658480 bytes, arm64).
Verify with --check before trusting; if dyld differs, re-derive from the F_ADDFILESIGS
(fcntl cmd 0x61) call site (search: `mov w1,#0x61` before a bl to the fcntl thunk).
"""
import sys, struct, argparse

# (file_offset, original_word, patched_word, description)
PATCHES = [
    (0x29714, 0x54000100, 0xd503201f, "b.eq 0x29734 (reject on fcntl==-1) -> NOP"),
    (0x29724, 0x54000142, 0x1400000a, "b.hs 0x2974c (accept-if-covers) -> b 0x2974c (always accept)"),
]

def rd(buf, off):
    return struct.unpack_from("<I", buf, off)[0]

def main():
    ap = argparse.ArgumentParser(description="Force dyld to accept the shared cache.")
    ap.add_argument("dyld", help="path to the dyld arm64 Mach-O (e.g. /usr/lib/dyld)")
    ap.add_argument("-o", "--out", help="output path (default: <dyld>.patched)")
    ap.add_argument("--check", action="store_true", help="only verify current bytes, do not write")
    args = ap.parse_args()

    buf = bytearray(open(args.dyld, "rb").read())
    if rd(buf, 0) != 0xfeedfacf:
        sys.exit(f"not a 64-bit Mach-O (magic=0x{rd(buf,0):08x})")

    already = 0
    for off, orig, new, desc in PATCHES:
        cur = rd(buf, off)
        if cur == new:
            print(f"  0x{off:05x}: ALREADY PATCHED (0x{new:08x})  [{desc}]")
            already += 1
        elif cur == orig:
            print(f"  0x{off:05x}: 0x{orig:08x} -> 0x{new:08x}  [{desc}]")
            struct.pack_into("<I", buf, off, new)
        else:
            sys.exit(f"  0x{off:05x}: UNEXPECTED 0x{cur:08x} (want orig 0x{orig:08x} or patched 0x{new:08x}) "
                     f"— wrong dyld version; re-derive offsets.")
    if args.check:
        print("check-only: not writing.")
        return
    if already == len(PATCHES):
        print("nothing to do (fully patched already).")
        return
    out = args.out or (args.dyld + ".patched")
    open(out, "wb").write(bytes(buf))
    print(f"wrote {out} ({len(buf)} bytes). Now: codesign --remove-signature {out} ; "
          f"codesign --force --sign - {out}")

if __name__ == "__main__":
    main()
