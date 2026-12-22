# A file that outgrows its inode while the disk refuses the block that its data
# moves to does not read as what that block held before, and takes the write
# once the disk does.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
export DM_DISABLE_UDEV=1
fail() { echo "$*" >&2; exit 1; }
image=/lost-inline.img
dir=/lost-inline
tree=/tmp/lost-inline
mkdir $dir $tree
printf 'in the inode' > $tree/grown
# Every block that mkfs does not write keeps the secret.
yes 'a secret' 2> /dev/null | head -c 16M > $image
mkfs.ext4 -q -F -b 4096 -I 256 -O inline_data -E nodiscard,lazy_itable_init=0 -d $tree $image
rm -r $tree
debugfs -R 'stat grown' $image 2> /dev/null | grep -q 'inline data' ||
    fail "the file is not in its inode"

# A disk without the free blocks.
end=$(($(stat -c %s $image) / 512))
disk=$(losetup -f --show $image)
free=$(dumpe2fs $image 2> /dev/null | sed -n 's/^  Free blocks: //p' | tr -d ,)
table() {
    at=0
    for run in $free; do
        first=$((${run%-*} * 8)) next=$(((${run#*-} + 1) * 8))
        [ $at = $first ] || echo "$at $((first - at)) linear $disk $at"
        echo "$first $((next - first)) error"
        at=$next
    done
    [ $at = $end ] || echo "$at $((end - at)) linear $disk $at"
}
table > /tmp/table
grep -q error /tmp/table || fail "no block is free"
dmsetup create lost-inline < /tmp/table
mount -t ext4 /dev/mapper/lost-inline $dir
# The write fails, and changes nothing, or the sync after it does.
text='in the inode'
if printf '%5000s' 'and past it' 2> /dev/null >> $dir/grown; then
    ! sync $dir/grown 2> /dev/null || fail "the disk took the write"
    text=
fi
holds() {
    sync $dir
    echo 3 > /proc/sys/vm/drop_caches
    ! grep -aq secret $dir/grown || fail "$1: it reads as what its block held"
    [ -z "$text" ] || [ "$(cat $dir/grown)" = "$text" ] || fail "$1: it lost its data"
}
holds "after a write that the disk refused"
umount $dir
dmsetup remove lost-inline

mount -t ext4 "$disk" $dir
holds "after another mount"
more=$(printf '%5000s' 'once more')
printf '%s' "$more" >> $dir/grown
sync $dir/grown
text=${text:+$text$more}
holds "after a write that the disk took"
[ "$(tail -c 5000 $dir/grown)" = "$more" ] || fail "the last write is not there"
umount $dir
losetup -d "$disk"
e2fsck -fn $image > /tmp/fsck 2>&1 || fail "$(cat /tmp/fsck)"
rmdir $dir
rm $image
