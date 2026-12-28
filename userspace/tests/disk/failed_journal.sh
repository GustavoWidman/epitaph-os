# Once the disk has failed a write of its journal, ext4 takes no more changes:
# they fail with EROFS, also a write that the cache alone could take. What was
# there still reads, and the next mount has all that was synced.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
# Nobody else makes the nodes here.
export DM_DISABLE_UDEV=1
export LC_ALL=C
mountpoint -q /sys || /bin/mount -t sysfs none /sys
fail() { echo "$*" >&2; exit 1; }
refused() {
    if "$@" 2> /tmp/refused; then fail "$*: went well"; fi
    grep -q "Read-only file system" /tmp/refused || fail "$*: $(cat /tmp/refused)"
}
# Has the disk go by $1 from now on.
goes_by() {
    dmsetup suspend --noflush --nolockfs failing
    echo "0 $sectors $1" | dmsetup load failing
    dmsetup resume failing
}

truncate -s 32M /tmp/failing
disk=$(losetup -f --show /tmp/failing)
sectors=$(blockdev --getsz "$disk")
mkfs.ext4 -q "$disk"
echo "0 $sectors linear $disk 0" | dmsetup create failing
at=/tmp/on-failing
mkdir $at
mount -t ext4 -o errors=remount-ro /dev/mapper/failing $at
echo kept > $at/file
sync -f $at/file

# Reads go on, writes fail.
goes_by "flakey $disk 0 0 60 1 error_writes"
mkdir $at/lost
sync -f $at 2> /dev/null || true
refused mkdir $at/more
refused touch $at/new
refused sh -c "echo more >> $at/file"
refused rm $at/file
refused truncate -s 0 $at/file
[ "$(cat $at/file)" = kept ] || fail "the file has '$(cat $at/file)'"

umount $at || fail "it does not unmount"
goes_by "linear $disk 0"
mount -t ext4 /dev/mapper/failing $at || fail "it does not mount again"
[ "$(cat $at/file)" = kept ] || fail "after the next mount the file has '$(cat $at/file)'"
[ ! -e $at/lost ] && [ ! -e $at/more ] || fail "a change that failed is there"
echo again > $at/file && sync -f $at/file || fail "it takes no changes after the next mount"
umount $at
dmsetup remove failing
losetup -d "$disk"
