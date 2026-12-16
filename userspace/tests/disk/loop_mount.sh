# An ext4 image on disk, in memory and on another loop mount.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || /bin/mount -t sysfs none /sys
mkdir /outer /inner
format() {
    truncate -s "$2" "$1"
    mkfs.ext4 -q -F -b 4096 "$1"
}
check() {
    e2fsck -fn "$1"
}
if [ "${1-}" = pressure ]; then
    format /disk.img 96M
    mount -t ext4 -o loop /disk.img /outer
    (
        for i in 1 2 3 4; do
            dd if=/dev/zero of=/writer bs=1M count=32 conv=fsync
        done
    ) &
    writer=$!
    /libexec/pressure 48 24 /outer/pressure
    wait "$writer"
    rm /writer
    umount /outer
    check /disk.img
    rm /disk.img
    exit
fi
mkdir /memory
mount -t tmpfs none /memory
for image in /memory/memory.img /disk.img; do
    format "$image" 80M
    mount -t ext4 -o loop "$image" /outer
    echo outside > /outer/marker
    format /outer/nested.img 32M
    /bin/busybox mount -t ext4 -o loop /outer/nested.img /inner
    dd if=/fixtures/random of=/inner/file bs=1M count=2 conv=fsync
    umount /inner
    check /outer/nested.img
    umount /outer
    check "$image"
    loop=$(losetup -r -f --show "$image")
    mount -r -t ext4 "$loop" /outer
    losetup -d "$loop"
    [ "$(cat /outer/marker)" = outside ]
    mount -r -t ext4 -o loop /outer/nested.img /inner
    cmp -n 2097152 /fixtures/random /inner/file
    umount /inner
    umount /outer
    rm "$image"
done
umount /memory
rmdir /outer /inner /memory
