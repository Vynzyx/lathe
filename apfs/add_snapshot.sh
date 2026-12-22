#!/bin/bash
# add_container_snapshot.sh — give the ditto'd md0 container the sealed-snapshot +
# System role that the iOS kernel's root-mount path requires.
#
# WHY: build_container.sh uses `ditto`, which copies FILES only — it does NOT
# create the APFS system snapshot that iOS boots (DT /chosen root-snapshot-name).
# The kernel mounts the container, looks up that snapshot, finds none, and stalls
# (boot idles, launchd never runs). This adds a snapshot with the exact expected
# name so the mount can proceed (the kernel's SSV authenticator check is already
# bypassed in the VMM, so an unsealed snapshot is accepted).
#
# fs_snapshot_create(2) needs root (PRIV_VFS_SNAPSHOT), so RUN THIS WITH SUDO:
#     sudo bash apfs/add_snapshot.sh
#
set -euo pipefail
IMG="${1:-/tmp/container.img}"
NAME="${2:-com.apple.os.update-ipswlab}"

if [ "$(id -u)" != "0" ]; then
  echo "!! must run as root:  sudo bash apfs/add_snapshot.sh" >&2
  exit 2
fi
[ -f "$IMG" ] || { echo "!! no container at $IMG" >&2; exit 1; }

echo "==> detach any stale attachment of $IMG"
hdiutil detach "$(hdiutil info 2>/dev/null | awk -v i="$IMG" '$0~i{f=1} f&&/\/dev\/disk/{print $1; exit}')" 2>/dev/null || true

echo "==> attach (synthesize APFS, no auto-mount)"
OUT=$(hdiutil attach -readwrite -nomount -nobrowse "$IMG")
sleep 1
DEV=$(echo "$OUT" | grep -oE "/dev/disk[0-9]+" | head -1)         # raw image disk
VOL=$(echo "$OUT" | grep -oE "/dev/disk[0-9]+s[0-9]+" | tail -1)  # synthesized system volume
echo "    raw=$DEV  volume=${VOL:-<unknown>}"
[ -n "${VOL:-}" ] || { echo "!! could not locate the container volume" >&2; hdiutil detach "$DEV"; exit 1; }

echo "==> set System role (best-effort; unmounted)"
diskutil apfs changeVolumeRole "$VOL" S 2>&1 | tail -1 || echo "   (role change skipped/failed — continuing)"

echo "==> mount the volume"
diskutil mount "$VOL" >/dev/null
MP=$(diskutil info "$VOL" | awk -F': *' '/Mount Point/{print $2; exit}')
echo "    mounted at: $MP"

echo "==> existing snapshots:"
diskutil apfs listSnapshots "$VOL" 2>&1 | grep -iE "Name|No snap" || true

if diskutil apfs listSnapshots "$VOL" 2>/dev/null | grep -q "$NAME"; then
  echo "==> snapshot '$NAME' already present — nothing to do"
else
  # apfs_systemsnapshot is the Apple-signed tool that carries the restricted
  # com.apple.developer.vfs.snapshot entitlement (a plain fs_snapshot_create(2)
  # gets EPERM even as root; an ad-hoc-signed copy is SIGKILL'd). As user it only
  # hit EPERM (no ARV block), so as root it creates the (unsealed) snapshot.
  SNAPTOOL=/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_systemsnapshot
  echo "==> create snapshot '$NAME' via apfs_systemsnapshot"
  "$SNAPTOOL" -s "$NAME" -v "$MP" 2>&1 | sed 's/^/   /'
  echo "==> tag '$NAME' as the boot snapshot (-r)"
  "$SNAPTOOL" -r "$NAME" -v "$MP" 2>&1 | sed 's/^/   /' || true
fi

echo "==> final snapshot list:"
diskutil apfs listSnapshots "$VOL" 2>&1 | grep -iE "Name|XID|No snap" || true

echo "==> flush + detach"
sync
diskutil unmount "$VOL" 2>/dev/null || true
hdiutil detach "$DEV" 2>/dev/null | head -1
echo "==> done. Now boot:  VMM_XNU_1CPU=1 VMM_XNU_ROOTFS=$IMG VMM_XNU_KILLSENSOR=1 ./bin/vmboot -sample -xnu \$KC"
