# The root partition and the disk it is on carry the names, owner, mode,
# numbers and sizes Linux gives them, with the logical block the disk was
# attached with, in stat, /proc/partitions and the ioctls, and flushing them
# works.
# The disk starts with a protective MBR and a GPT header, keeps the backup
# header in its last sector, and the partition starts with an ext4
# superblock.
fail() { echo "$*" >&2; exit 1; }
# The bytes at $2 of $1, $3 of them, in hex.
bytes() {
    dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | od -An -tx1 | tr -d ' \n'
}
# The place of the letter $1 in the alphabet, from 0.
place() { echo $(($(printf %d "'$1") - $(printf %d "'a"))); }

root=$(sed -n 's,^\(/dev/[^ ]*\) / ext4 .*,\1,p' /proc/mounts)
read -r block < /etc/logical-block
case $root in
/dev/[vs]d[a-z]1)
    disk=${root%1}
    name=${disk#/dev/}
    case $name in
    # Linux gives it the first major number that is free.
    vd*) major=$(sed -n 's/^ *\([0-9]*\) virtblk$/\1/p' /proc/devices) ;;
    sd*) major=8 ;;
    esac
    minor=$(($(place "${name#?d}") * 16))
    numbers="$major:$minor $major:$((minor + 1))"
    ;;
/dev/nvme[0-9]n1p1)
    # Extended numbers go to whoever comes next.
    disk=${root%p1}
    numbers="259:* 259:*"
    ;;
*) fail "the root is on $root" ;;
esac

read -r disk_bytes part_bytes < /etc/fixtures/disk
for spec in "$disk $disk_bytes ${numbers% *}" "$root $part_bytes ${numbers#* }"; do
    set -f
    set -- $spec
    set +f
    dev=$1 size=$2 want=$3
    [ -b "$dev" ] || fail "$dev is not a block device"
    [ "$(stat -c '%a %u %g' "$dev")" = "600 0 0" ] || fail "$dev has mode, owner and group $(stat -c '%a %u %g' "$dev"), not 600 0 0"
    got=$(stat -c '%t %T' "$dev")
    got=$((0x${got% *})):$((0x${got#* }))
    case $got in
    $want) ;;
    *) fail "$dev is $got, not $want" ;;
    esac
    listed=$(awk -v name="${dev#/dev/}" '$4 == name { print $1 ":" $2, $3 }' /proc/partitions)
    [ "$listed" = "$got $((size / 1024))" ] || fail "/proc/partitions has $dev as $listed, not $got $((size / 1024))"
    grep -q "^ *${got%:*} *${got#*:} ${dev#/dev/} " /proc/diskstats || fail "/proc/diskstats has no $dev"
    [ "$(blockdev --getsize64 "$dev")" = "$size" ] || fail "$dev has $(blockdev --getsize64 "$dev") bytes, not $size"
    [ "$(blockdev --getss "$dev")" = "$block" ] || fail "$dev has sectors of $(blockdev --getss "$dev") bytes, not $block"
    blockdev --flushbufs "$dev" || fail "cannot flush $dev"
done

[ "$(bytes "$disk" 510 2)" = 55aa ] || fail "sector 0 ends in $(bytes "$disk" 510 2), not 55aa"
[ "$(bytes "$disk" 450 1)" = ee ] || fail "the MBR partition type is $(bytes "$disk" 450 1), not ee"
header() {
    dd if="$disk" bs="$block" skip="$1" count=1 2>/dev/null | head -c 8
}
[ "$(header 1)" = "EFI PART" ] || fail "sector 1 starts with $(header 1)"
last=$((disk_bytes / block - 1))
[ "$(header "$last")" = "EFI PART" ] || fail "the last sector starts with $(header "$last")"
[ "$(bytes "$root" 1080 2)" = 53ef ] || fail "the partition has no ext4 magic at 1080"
