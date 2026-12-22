<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="assets/banner-dark-still.svg">
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: light)" srcset="assets/banner-light-still.svg">
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img src="assets/banner-light.svg" width="100%" alt="Lathe">
</picture>

Tools for shaping iOS firmware images into something a hypervisor can boot, plus a small
kernelcache workbench for the offsets those images need.

Built for [EIDOLON](https://github.com/Vynzyx/eidolon). Nothing here contains Apple firmware.

## Tools

### APFS

| Tool | Purpose |
|---|---|
| `apfs/build_container.sh` | build a bootable APFS container from a rootfs, with launchd and dyld decompressed |
| `apfs/add_snapshot.sh` | add and tag the boot snapshot the kernel looks for, through `apfs_systemsnapshot` |
| `apfs/set_role.py` | write an APFS volume role on every superblock copy and fix the Fletcher-64 checksums |
| `apfs/provision_var.sh` | create containermanagerd's store on a `/var` image |

`set_role.py` avoids a restriction: `diskutil changeVolumeRole` needs root and an
authenticated root, while the superblock role byte does not. It rewrites every APSB copy
with a correct checksum.

### dyld

`dyld/patch_dyld_cache.py` forces dyld to accept the production shared cache when the
signature registration path is unavailable. It documents the `F_ADDFILESIGS_RETURN`
failure and applies the two-byte patch.

### Mach-O

`macho/insert_dylib.py` adds an `LC_LOAD_DYLIB` into the free padding after the load
commands. Used to load a shim into SpringBoard. Re-sign afterwards.

### Kernel workbench

| Tool | Purpose |
|---|---|
| `kernel/kctool.py` | symbol lookup, disassembly and VA reads over a decrypted kernelcache |
| `kernel/buildidx.py` | index every call, branch, ADR and ADRP in the text segments |
| `kernel/query.py` | query that index |
| `kernel/kextre.py` | ADRP/ADD/LDR scanner that survives data-in-code |
| `kernel/kxref.py` | xref scanner with per-register ADRP tracking |
| `kernel/cmre.py` | helpers for an extracted arm64e `containermanagerd` |
| `kernel/dscre.py` | minimal reader for a split dyld shared cache |

## Requirements

- macOS on Apple Silicon, for the APFS and Mach-O tools
- Python 3
- `capstone` for the kernel and dyld tools: `python3 -m pip install capstone`
- APFS work needs `hdiutil` and, for snapshots, root

The kernel tools expect a decrypted iPhone8,4 19H422 kernelcache. Point `KC` at it or use
the default:

```
~/.ipswlab/extracted/iPhone8,4/19H422/kernelcache/kernelcache.release.iPhone8,4
```

`LATHE_CACHE` moves the index cache out of `~/.cache/lathe`.

## Build a container

```bash
./apfs/build_container.sh rootfs.cdr /tmp/container.img
sudo ./apfs/add_snapshot.sh /tmp/container.img
```

Then boot it:

```bash
VMM_XNU_ROOTFS=/tmp/container.img VMM_XNU_1CPU=1 ./bin/vmboot -xnu kernelcache
```

The snapshot step is the one that trips people up. The kernel looks for
`com.apple.os.update-<name>` in the device tree; a plain `ditto` copy has no snapshot, so
the mount idles and launchd never runs.

## Kernel examples

```bash
./kernel/buildidx.py                     # one pass, then cached
./kernel/query.py bl 0xfffffff0071a2b40  # callers of a function
./kernel/kctool.py sym 0xfffffff007148000
./kernel/kctool.py dis 0xfffffff007148000 40
```

The segment map in `kxref.py` is for the 19H422 kernelcache. Other
builds need the offsets updated.

## Notes

- `set_role.py` and `add_snapshot.sh` write to the images. Keep a copy.
- `provision_var.sh` needs root because it mounts read-write and changes ownership.

## Credits

APFS structures were mapped with blacktop's go-apfs and ipsw (MIT). Capstone (BSD-3)
handles disassembly. The images these tools produce remain Apple's.

## License

MIT. See [`LICENSE`](LICENSE).
