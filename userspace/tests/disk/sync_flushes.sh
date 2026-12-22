# What says that it makes files durable empties the disk's own cache: on FAT,
# and on an overlay whose upper layer is ext4. The flush counter of a loop
# device tells.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || mount -t sysfs none /sys
fail() { echo "$*"; exit 1; }
image=/flushed.img
mkdir /flushed /over
case $(uname -r) in
    *epitaph*) epitaph=1 ;;
    *) epitaph= ;;
esac

# flushes WHAT COMMAND...: COMMAND flushes the disk after a write to $file.
flushes() {
    what=$1
    shift
    echo "$what" > "$file"
    before=$(count)
    "$@" || fail "$what failed"
    after=$(count)
    echo "$what: $((after - before)) flushes"
    [ "$after" -gt "$before" ] || fail "$what did not flush the disk"
}
count() { awk -v name="${disk#/dev/}" '$3 == name { print $19 }' /proc/diskstats; }

dd if="$(findfs LABEL=TESTESP)" of=$image bs=1M status=none
disk=$(losetup --find --show $image)
mount -t vfat "$disk" /flushed
file=/flushed/file
flushes 'fsync on FAT' sync $file
flushes 'fdatasync on FAT' sync -d $file
flushes 'fsync of a directory on FAT' sync /flushed
# Linux writes everything here too, but leaves it in the disk's cache.
if [ -n "$epitaph" ]; then
    flushes 'sync on FAT' sync
    flushes 'syncfs on FAT' sync -f $file
    flushes 'remounting FAT read-only' mount -o remount,ro /flushed
    mount -o remount,rw /flushed
    flushes 'unmounting FAT' umount /flushed
else
    umount /flushed
fi
mount -t vfat -o ro "$disk" /flushed
[ -s $file ] || fail 'the file is gone'
umount /flushed
losetup -d "$disk"
rm $image

truncate -s 64M $image
mkfs.ext4 -q -F $image
disk=$(losetup --find --show $image)
mount -t ext4 "$disk" /flushed
mkdir /flushed/lower /flushed/upper /flushed/work
sync
# over [OPTIONS]: mounts the overlay, with more options.
over() {
    layers=lowerdir=/flushed/lower,upperdir=/flushed/upper,workdir=/flushed/work
    mount -t overlay -o "$layers${1-}" none /over
}
over
file=/over/file
flushes 'fsync on an overlay' sync $file
flushes 'syncfs on an overlay' sync -f $file
flushes 'sync on an overlay' sync
# mount repeats the options of the overlay, which Linux ignores in mount(2)
# and refuses in fsconfig(2).
export LIBMOUNT_FORCE_MOUNT2=always
flushes 'remounting an overlay read-only' mount -o remount,ro /over
unset LIBMOUNT_FORCE_MOUNT2
umount /over
over
flushes 'unmounting an overlay' umount /over
over ,volatile
sync -f /flushed
echo volatile > $file
before=$(count)
umount /over
after=$(count)
[ "$after" -eq "$before" ] || fail 'unmounting a volatile overlay flushed the disk'
umount /flushed
losetup -d "$disk"
e2fsck -fn $image
rm $image
rmdir /flushed /over
