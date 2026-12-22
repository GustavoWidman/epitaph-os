# `fstrim` shrinks the file under a filesystem, ext4 and FAT, and `-o discard`
# does so without it.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mountpoint -q /sys || /bin/mount -t sysfs none /sys
mkdir /trimmed
image=/trimmed.img
used() { sync; echo $(($(stat -c '%b * %B' $image) >> 20)); }
fill() {
    dd if=/fixtures/random of=/trimmed/kept bs=1M count=3 conv=fsync status=none
    dd if=/fixtures/random of=/trimmed/gone bs=1M count=40 conv=fsync status=none
}
kept() { cmp -n 3145728 /fixtures/random /trimmed/kept || fail "$1: a file changed"; }

truncate -s 64M $image
mkfs.ext4 -q -F -b 4096 $image
mount -t ext4 -o loop $image /trimmed
fill
rm /trimmed/gone
full=$(used)
[ "$full" -ge 40 ] || fail "ext4: only $full MiB before the trim"
! grep ' /trimmed ' /proc/mounts | grep discard || fail 'discard without the option'
fstrim -v /trimmed
[ "$(used)" -le 20 ] || fail "ext4: $(used) MiB after the trim"
kept ext4

# A commit tells the disk by itself with the option, not without it.
mount -o remount,discard /trimmed
grep ' /trimmed ' /proc/mounts | grep -q discard || fail 'discard is not shown'
fill
rm /trimmed/gone
sync
# Linux discards after the commit, on its own time.
for i in $(seq 50); do
    [ "$(used)" -gt 20 ] || break
    sleep 0.1
done
[ "$(used)" -le 20 ] || fail "discard: $(used) MiB after a commit"
mount -o remount,nodiscard /trimmed
fill
rm /trimmed/gone
[ "$(used)" -ge 40 ] || fail "nodiscard: $(used) MiB after a commit"
umount /trimmed

# Blocks that are free are so on a filesystem that is only read too.
disk=$(losetup --find --show $image)
mount -t ext4 -o ro "$disk" /trimmed
fstrim /trimmed
[ "$(used)" -le 20 ] || fail "read-only: $(used) MiB after the trim"
kept read-only
umount /trimmed
losetup -d "$disk"
e2fsck -fn $image
rm $image

if [ -b "$(findfs LABEL=TESTESP 2> /dev/null)" ]; then
    dd if="$(findfs LABEL=TESTESP)" of=$image bs=1M status=none
    mount -t vfat -o loop $image /trimmed
    fill
    rm /trimmed/gone
    [ "$(used)" -ge 40 ] || fail "vfat: only $(used) MiB before the trim"
    fstrim -v /trimmed
    [ "$(used)" -le 20 ] || fail "vfat: $(used) MiB after the trim"
    kept vfat
    umount /trimmed
    rm $image
fi
rmdir /trimmed
