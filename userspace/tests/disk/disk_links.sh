# The disk runner has no udev. Reuse a loop device with two different tables.
set -eu
if [ -e /proc/modules ]; then
    echo "udev names disks on Linux"
    exit 77
fi
PATH=/nix/profile/disk:/nix/profile/bin:/bin
if ! mountpoint -q /sys; then
    /bin/mount -t sysfs none /sys
    trap 'umount /sys' EXIT
fi
image=/tmp/disk-links.img
truncate -s 32M "$image"
guid=2ef710df-6244-4e8f-80c2-a88aa267120f
printf 'label: gpt\nstart=2048,size=32768,uuid=%s,name="A / B"\n' "$guid" | sfdisk "$image"
loop=$(losetup -fP --show "$image")
part=${loop}p1
label='/dev/disk/by-partlabel/A\x20\x2f\x20B'
id=/dev/disk/by-partuuid/$guid
test "$(readlink "$label")" = "../../${part#/dev/}"
test "$(readlink "$id")" = "../../${part#/dev/}"
mkfs.ext4 -q -F -L 'C / D' "$part"
losetup -d "$loop"
test ! -L "$label"
test ! -L "$id"
loop=$(losetup -fP --show "$image")
name='/dev/disk/by-label/C\x20\x2f\x20D'
test "$(readlink "$name")" = "../../${loop#/dev/}p1"
blockdev --rereadpt "$loop"
test -b "$name"
losetup -d "$loop"
test ! -L "$name"
rm "$image"

truncate -s 32M "$image"
printf 'label: dos\nlabel-id: 0x1a2b3c4d\nstart=2048,size=8192,type=83\n' | sfdisk "$image"
loop=$(losetup -fP --show "$image")
id=/dev/disk/by-partuuid/1a2b3c4d-01
test "$(readlink "$id")" = "../../${loop#/dev/}p1"
losetup -d "$loop"
test ! -L "$id"
rm "$image"
