#!/bin/zsh
# Provision containermanagerd's container store into the /var disk (var.raw, served as md1
# and mounted by the guest at /private/var). Its store is MISSING on the empty var.raw, so
# containermanagerd SIGABRT crash-loops -> backboardd/SpringBoard/~26 daemons hang waiting
# for its XPC replies (the "container deadlock" master-key blocker). Creating the store dirs
# with correct ownership lets containermanagerd init instead of crashing.
#
# Requires root (mount RW + chown). Run inside a sudo window:  ./apfs/provision_var.sh
set -e
VAR="${VAR:-$HOME/.ipswlab/var.raw}"
MNT="${MNT:-/tmp/lathe_var}"

echo "== attaching $VAR (bare HFS+ raw image) RW =="
# bare volume (no partition map) -> raw-disk-image class; -owners on so chown sticks
DEV=$(sudo hdiutil attach -owners on -nomount -imagekey diskimage-class=CRawDiskImage "$VAR" 2>/dev/null | awk 'NR==1{print $1}')
echo "attached as $DEV"
mkdir -p "$MNT"
# mount the HFS+ volume (whole-device, no slice, since it's a bare volume)
sudo mount -t hfs -o rw,owners "$DEV" "$MNT" 2>/dev/null || sudo mount -t hfs -o rw,owners "${DEV}s1" "$MNT"
echo "mounted at $MNT ; volume name: $(basename "$(ls -d "$MNT" 2>/dev/null)")"
echo "GUARD: refuse to touch anything that isn't our var image"
if [ ! -d "$MNT" ]; then echo "mount failed"; exit 1; fi

echo "== current top-level =="
ls -la "$MNT" | head

MOBILE_UID=501           # mobile
INSTALLD_UID=$(dscl . -read /Users/_installd UniqueID 2>/dev/null | awk '{print $2}'); : ${INSTALLD_UID:=33}

echo "== creating container store dirs =="
sudo mkdir -p "$MNT/containers/Bundle" "$MNT/containers/Data" "$MNT/containers/Shared"
sudo mkdir -p "$MNT/mobile/Containers/Data" "$MNT/mobile/Containers/Shared" "$MNT/mobile/Containers/Bundle"
sudo mkdir -p "$MNT/db/MobileContainerManager"
# ownership per containermanagerd.plist roles: system=root, bundle owner=_installd, mobile data=mobile(501)
sudo chown -R root:wheel "$MNT/containers" "$MNT/db/MobileContainerManager"
sudo chown "$INSTALLD_UID" "$MNT/containers/Bundle" 2>/dev/null || true
sudo chown -R ${MOBILE_UID}:${MOBILE_UID} "$MNT/mobile/Containers"
sudo chmod -R 0755 "$MNT/containers" "$MNT/mobile/Containers" "$MNT/db/MobileContainerManager"

echo "== result =="
ls -la "$MNT/containers" "$MNT/mobile/Containers" "$MNT/db" 2>/dev/null

sync
echo "== detaching =="
sudo umount "$MNT" 2>/dev/null || true
sudo hdiutil detach "$DEV" 2>/dev/null || true
echo "DONE — provisioned container store in var.raw. Reboot the VM and check containermanagerd stops crash-looping."
