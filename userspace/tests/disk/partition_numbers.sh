# A partition gives its minor number back, so a disk whose table is read
# again and again has the same few numbers. Linux frees one a moment after
# the new partitions have theirs.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mountpoint -q /sys || /bin/mount -t sysfs none /sys
image=/partition-numbers.img
truncate -s 8M $image
printf 'label: gpt\nstart=2048,size=2048\nstart=4096,size=2048\n' | sfdisk -q $image
disk=$(losetup -fP --show $image)
name=${disk#/dev/}
seen=
for _ in 1 2 3 4 5 6 7 8 9 10; do
    one=$(cat /sys/block/"$name"/"$name"p1/dev)
    two=$(cat /sys/block/"$name"/"$name"p2/dev)
    [ "$one" != "$two" ] || fail "both partitions are $one"
    [ "${one%:*}" = 259 ] || fail "a partition of a loop disk is $one"
    seen="$seen $one $two"
    blockdev --rereadpt "$disk"
    sleep 0.1
done
count=$(printf '%s\n' $seen | sort -u | wc -l)
[ "$count" -le 4 ] || fail "two partitions had $count numbers:$seen"
losetup -d "$disk"
rm $image
