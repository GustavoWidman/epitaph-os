# A filesystem whose journal a mount replayed is like any other from then on:
# one mounted read-only becomes writable, and its free blocks can be trimmed.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mkdir /recovered
truncate -s 16M /recovered.img
mkfs.ext4 -q -F -b 4096 /recovered.img
# What a crash leaves: a transaction in the journal. A loop device that
# `mount -o loop,ro` makes could not be written, so nothing would be replayed.
crash() {
    debugfs -w -f - /recovered.img <<'DEBUGFS'
jo
jw -b 3000 /recovered.block
jc
DEBUGFS
    dumpe2fs -h /recovered.img 2> /dev/null | grep -q needs_recovery || fail 'nothing to recover'
    disk=$(losetup --find --show /recovered.img)
}
dd if=/fixtures/random of=/recovered.block bs=4096 count=1 status=none

crash
mount -t ext4 -o ro "$disk" /recovered
mount -o remount,rw /recovered || fail 'read-only for good'
echo first > /recovered/first
fstrim /recovered || fail 'no trim after a remount'
umount /recovered
losetup -d "$disk"

crash
mount -t ext4 "$disk" /recovered
fstrim /recovered || fail 'no trim after a mount'
mount -o remount,ro /recovered
mount -o remount,rw /recovered || fail 'read-only after a remount'
[ "$(cat /recovered/first)" = first ] || fail 'the file is gone'
echo second > /recovered/second
umount /recovered

losetup -d "$disk"
e2fsck -fn /recovered.img
rm /recovered.img /recovered.block
rmdir /recovered
