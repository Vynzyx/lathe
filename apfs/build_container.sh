#!/bin/bash
# build_container.sh — regenerate a bootable md0 container for the full-OS boot.
#
# Produces a bare APFS container (VMM_XNU_ROOTFS=...) with a DECOMPRESSED
# /sbin/launchd and /usr/lib/dyld (the VMM cannot decmpfs-decompress on the exec
# path -> ENOEXEC otherwise). The dyld shared-cache accept fix is applied at
# RUNTIME by the VMM (default-on; VMM_XNU_NO_DYLDPATCH to disable), so dyld is
# left with its original (valid) signature and no on-disk patch/re-sign is needed.
#
# Usage: apfs/build_container.sh [/path/to/rootfs.cdr] [/tmp/container.img]
set -euo pipefail
SRC_CDR="${1:-$HOME/.ipswlab/extracted/iPhone8,4/19H422/rootfs.cdr}"
OUT="${2:-/tmp/container.img}"
DMG=/tmp/fresh_container.dmg
VOL="SkyUpdate19H422.N69OS"

echo "==> detach any stale images"
for d in $(hdiutil info 2>/dev/null | grep -oE "/dev/disk[0-9]+" | sort -u); do hdiutil detach "$d" 2>/dev/null || true; done

echo "==> mount source read-only"
hdiutil attach -readonly "$SRC_CDR" >/dev/null
SRC=$(mount | grep -oE "/Volumes/${VOL}[^ ]*" | head -1)
echo "    source: $SRC ($(du -sh "$SRC" | cut -f1))"

echo "==> create fresh GPT+APFS disk (clean metadata + fresh extents; ~8.5GB)"
rm -f "$DMG"
hdiutil create -size 8500m -layout GPTSPUD -fs APFS -volname "$VOL" -ov "$DMG" >/dev/null
hdiutil attach -readwrite -nobrowse -owners on "$DMG" >/dev/null
DST="/Volumes/${VOL} 1"; [ -d "$DST" ] || DST=$(mount | grep -oE "/Volumes/${VOL} [0-9]" | head -1)

echo "==> ditto OS -> fresh volume (preserves decmpfs for non-executed files)"
ditto "$SRC" "$DST" 2>/dev/null || true   # a few synthetic files (/.file) are expected to fail

echo "==> decompress launchd + dyld (must be uncompressed to exec)"
for f in sbin/launchd usr/lib/dyld; do
  cp "$DST/$f" "/tmp/$(basename "$f").dec"; cp "/tmp/$(basename "$f").dec" "$DST/$f"
done
sync

echo "==> find APFS partition offset/size and detach"
APFS=$(diskutil list "$DMG" 2>/dev/null | awk '/Apple_APFS/{print $NF}' | head -1)
OFF=$(diskutil info "$APFS" | awk '/Partition Offset/{print $4}')     # bytes
SZ=$(diskutil info "$APFS"  | awk '/Disk Size/{for(i=1;i<=NF;i++)if($i=="exactly")print $(i+1)}')  # 512-units
for d in $(hdiutil info 2>/dev/null | grep -oE "/dev/disk[0-9]+" | sort -u); do hdiutil detach "$d" 2>/dev/null || true; done

echo "==> extract bare container (skip=$((OFF/4096)) count=$((SZ/8)))"
dd if="$DMG" of="$OUT" bs=4096 skip=$((OFF/4096)) count=$((SZ/8)) status=none
python3 - "$OUT" <<'PY'
import struct,sys
d=open(sys.argv[1],'rb').read(0x40)
m=struct.unpack_from('<I',d,0x20)[0]
print("    NXSB magic:", hex(m), "OK" if m==0x4253584e else "*** BAD ***")
PY
echo "==> done: $OUT"
echo "    NOTE: ditto copies FILES only — the container has NO system snapshot, but the"
echo "          iOS kernel boots DT /chosen root-snapshot-name. Add it (needs root, ONCE):"
echo "              sudo bash apfs/add_snapshot.sh $OUT"
echo "    boot: VMM_XNU_ROOTFS=$OUT VMM_XNU_KILLSENSOR=1 ./bin/vmboot -sample -xnu \$KC"
