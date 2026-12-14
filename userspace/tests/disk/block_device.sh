# /dev/vda is the disk and /dev/vda1 its root partition, as Linux numbers a
# virtio disk: major 254, minors 0 and 1. Their sizes are those of the disk
# xtask built, flushing them works, and the disk starts with a protective
# MBR and a GPT header, keeps the backup header in its last sector, and the
# partition starts with an ext4 superblock.
fail() { echo "$*" >&2; exit 1; }
# The bytes at $2 of $1, $3 of them, in hex.
bytes() {
    dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | od -An -tx1 | tr -d ' \n'
}

read -r disk_bytes part_bytes < /etc/fixtures/disk
for spec in /dev/vda:0:$disk_bytes /dev/vda1:1:$part_bytes; do
    IFS=: read -r dev minor size <<EOT
$spec
EOT
    [ -b "$dev" ] || fail "$dev is not a block device"
    [ "$(stat -c '%t %T' "$dev")" = "fe $minor" ] || fail "$dev is $(stat -c '%t:%T' "$dev") in hex, not fe:$minor"
    [ "$(blockdev --getsize64 "$dev")" = "$size" ] || fail "$dev has $(blockdev --getsize64 "$dev") bytes, not $size"
    [ "$(blockdev --getss "$dev")" = 512 ] || fail "$dev has sectors of $(blockdev --getss "$dev") bytes"
    blockdev --flushbufs "$dev" || fail "cannot flush $dev"
done

[ "$(bytes /dev/vda 510 2)" = 55aa ] || fail "sector 0 ends in $(bytes /dev/vda 510 2), not 55aa"
[ "$(bytes /dev/vda 450 1)" = ee ] || fail "the MBR partition type is $(bytes /dev/vda 450 1), not ee"
header() {
    dd if=/dev/vda bs=512 skip="$1" count=1 2>/dev/null | head -c 8
}
[ "$(header 1)" = "EFI PART" ] || fail "sector 1 starts with $(header 1)"
last=$((disk_bytes / 512 - 1))
[ "$(header "$last")" = "EFI PART" ] || fail "the last sector starts with $(header "$last")"
[ "$(bytes /dev/vda1 1080 2)" = 53ef ] || fail "the partition has no ext4 magic at 1080"
