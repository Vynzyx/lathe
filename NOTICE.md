# Notices

## Capstone

The kernel and dyld tools import [Capstone](https://github.com/capstone-engine/capstone),
licensed BSD-3-Clause. Capstone is a runtime dependency and is not vendored here.

## Apple

Apple firmware, APFS metadata and Mach-O layouts are Apple's. No images or binaries are
included. `apfs_systemsnapshot` is an Apple tool invoked from `add_snapshot.sh`.

## Prior work

The APFS container layout was mapped with blacktop's `go-apfs` (MIT) and `ipsw` (MIT).
