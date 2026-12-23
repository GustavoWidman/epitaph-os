# `blockdev --setro` makes a disk with its partitions, or one partition,
# read-only for programs and for new mounts. A filesystem that is mounted
# goes on.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mountpoint -q /sys || /bin/mount -t sysfs none /sys
image=/setro.img
dir=/setro
mkdir $dir
truncate -s 64M $image
printf 'label: gpt\nstart=2048,size=65536\nstart=67584,size=8192\n' | sfdisk -q $image
disk=$(losetup -fP --show $image)
name=${disk#/dev/}
one=${disk}p1
two=${disk}p2

# What the ioctl and sysfs say of the disk and of both partitions.
is() {
    set -- "$1" "$2" "$3" "$(blockdev --getro "$disk") $(blockdev --getro "$one") $(blockdev --getro "$two")" \
        "$(cat /sys/block/"$name"/ro /sys/block/"$name"/"$name"p1/ro /sys/block/"$name"/"$name"p2/ro | paste -sd ' ')"
    [ "$4" = "$1 $2 $3" ] || fail "BLKROGET says $4, not $1 $2 $3"
    [ "$5" = "$1 $2 $3" ] || fail "sysfs says $5, not $1 $2 $3"
}
# Runs a system call that must fail with the error of that name.
refused() {
    python3 - "$@" <<'P' || fail "$*"
import ctypes, errno, os, sys
want, what, path, flags = sys.argv[1:5]
kind = sys.argv[7] if len(sys.argv) > 7 else "ext4"
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open(path, os.O_RDWR) if what != "mount" else -1
try:
    if what == "write":
        os.pwrite(fd, b"data", 0)
    elif what == "user":
        import fcntl
        os.seteuid(1000)
        fcntl.ioctl(fd, 0x125d, b"\1\0\0\0")
    elif libc.mount(path.encode(), sys.argv[5].encode(), kind.encode(), int(flags), sys.argv[6].encode()):
        raise OSError(ctypes.get_errno(), "mount")
except OSError as err:
    sys.exit(None if err.errno == getattr(errno, want) else f"{err}, not {want}")
sys.exit(f"no {want}")
P
}
RDONLY=1
REMOUNT=32

is 0 0 0
refused EACCES user "$one" 0
blockdev --setro "$two"
is 0 0 1
refused EPERM write "$two" 0
echo more | dd of="$one" conv=fsync status=none
blockdev --setrw "$two"
blockdev --setro "$disk"
is 1 1 1
refused EPERM write "$one" 0
blockdev --setrw "$one"
is 1 1 1
blockdev --setrw "$disk"
is 0 0 0

mkfs.ext4 -q -F "$one"
blockdev --setro "$one"
refused EACCES mount "$one" 0 $dir ''
mount -t ext4 -o ro "$one" $dir
refused EACCES mount "$one" $((REMOUNT)) $dir ''
umount $dir
blockdev --setrw "$one"

# What a filesystem has to write reaches the disk after the ioctl too.
mount -t ext4 "$one" $dir
blockdev --setro "$one"
echo kept > $dir/file
sync -f $dir
# A copy of a filesystem that is mounted needs recovery.
dd if="$one" of="$image.copy" bs=1M status=none
umount $dir
mount -t ext4 -o ro "$one" $dir
[ "$(cat $dir/file)" = kept ] || fail 'the file is lost'
umount $dir
blockdev --setrw "$one"

copy=$(losetup --find --show "$image.copy")
blockdev --setro "$copy"
refused EROFS mount "$copy" $RDONLY $dir ''
mount -t ext4 -o ro,noload "$copy" $dir
umount $dir
blockdev --setrw "$copy"
mount -t ext4 -o ro "$copy" $dir
[ "$(cat $dir/file)" = kept ] || fail 'the file is lost after recovery'
umount $dir

# FAT is refused like ext4.
if [ -b "$(findfs LABEL=TESTESP 2> /dev/null)" ]; then
    losetup -d "$copy"
    dd if="$(findfs LABEL=TESTESP)" of="$image.copy" bs=1M status=none
    copy=$(losetup --find --show "$image.copy")
    blockdev --setro "$copy"
    refused EACCES mount "$copy" 0 $dir '' vfat
    mount -t vfat -o ro "$copy" $dir
    refused EACCES mount "$copy" $REMOUNT $dir '' vfat
    umount $dir
    blockdev --setrw "$copy"
fi

# It stays when a loop device gets another file.
blockdev --setro "$copy"
losetup -d "$copy"
losetup "$copy" $image
[ "$(blockdev --getro "$copy")" = 1 ] || fail 'another file made the device writable'
blockdev --setrw "$copy"
[ "$(blockdev --getro "$copy")" = 0 ] || fail 'the device stays read-only'

losetup -d "$copy"
losetup -d "$disk"
rm $image $image.copy
rmdir $dir
