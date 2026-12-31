# `BLKPG_RESIZE_PARTITION` through resizepart and partx: a partition in use
# gets another length, which is all that can change of one.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mountpoint -q /sys || /bin/mount -t sysfs none /sys
image=/resized-partition.img
dir=/resized-partition
truncate -s 64M $image
# The first ends within a page. What lies behind it there is not its own yet.
printf 'label: gpt\nstart=2048,size=32769\nstart=100352,size=2048\n' | sfdisk -q $image
printf behind | dd of=$image bs=512 seek=$((2048 + 32769)) conv=notrunc status=none
disk=$(losetup -fP --show $image)
name=${disk#/dev/}
one=${disk}p1

is() {
    [ "$(blockdev --getsz "$one")" = "$1" ] || fail "BLKGETSIZE64 says $(blockdev --getsz "$one") sectors, not $1"
    [ "$(cat /sys/block/"$name"/"$name"p1/size)" = "$1" ] || fail "sysfs does not say $1"
}
refused() {
    want=$1
    shift
    if said=$("$@" 2>&1); then fail "$* went well"; fi
    case $said in *"$want"*) ;; *) fail "$*: $said, not $want" ;; esac
}

is 32769
mkfs.ext4 -q -F "$one"
mkdir $dir
mount -t ext4 "$one" $dir
echo kept > $dir/file
# The page that the partition ends in is in memory from here on.
[ "$(dd if="$one" bs=512 skip=32768 status=none | wc -c)" = 512 ] || fail 'the end is elsewhere'
refused busy blockdev --rereadpt "$disk"

resizepart "$disk" 1 65536
is 65536
# Linux keeps the zeros that it had in that page past the old end.
case $(uname -r) in *epitaph*)
    [ "$(dd if="$one" bs=512 skip=32769 count=1 status=none | head -c 6)" = behind ] ||
        fail 'the page at the old end is not read again'
    ;;
esac
printf end | dd of="$one" bs=512 seek=65535 conv=fsync status=none
[ "$(dd if=$image bs=512 skip=$((2048 + 65535)) count=1 status=none | head -c 3)" = end ] ||
    fail 'the new end is elsewhere on the disk'
[ "$(cat $dir/file)" = kept ] || fail 'the filesystem lost a file'

refused busy resizepart "$disk" 1 100000
refused argument resizepart "$disk" 1 0
is 65536

# As growpart does it: the table on the disk first, then the kernel.
echo ,81920 | sfdisk -q --no-reread --force -N 1 "$disk"
is 65536
partx --update --nr 1 "$disk"
is 81920
echo more >> $dir/file
umount $dir
e2fsck -fn "$one" || fail 'the filesystem is damaged'
blockdev --rereadpt "$disk"
is 81920

losetup -d "$disk"
rm $image
rmdir $dir
