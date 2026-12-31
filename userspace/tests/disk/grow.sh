# `EXT4_IOC_RESIZE_FS` as growpart and resize2fs use it on a mounted root: the
# partition gets longer twice, and the filesystem on it, while programs write.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mountpoint -q /sys || /bin/mount -t sysfs none /sys
image=/grow.img
dir=/grow
mkdir $dir
truncate -s 1600M $image
printf 'label: gpt\nstart=2048,size=200M\n' | sfdisk -q $image
disk=$(losetup -fP --show $image)
part=${disk}p1

# Calls EXT4_IOC_RESIZE_FS, which must fail with the error of that name.
refused() {
    python3 - "$@" <<'P' || fail "$*"
import errno, fcntl, os, struct, sys
want, blocks, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
fd = os.open(path, os.O_RDONLY)
if want == "EPERM":
    os.setresuid(1000, 1000, 1000)
try:
    fcntl.ioctl(fd, 0x40086610, struct.pack("Q", blocks))
except OSError as err:
    sys.exit(None if err.errno == getattr(errno, want) else f"{err}, not {want}")
sys.exit(f"no {want}")
P
}
blocks() { dumpe2fs -h "$1" 2> /dev/null | sed -n 's/^Block count: *//p'; }
size() { stat -f -c %b $dir; }

# Makes files, keeps the sums of some and removes the others, until `stop` is
# there.
work() {
    mkdir $dir/"$1"
    round=0
    while [ ! -e $dir/stop ]; do
        round=$((round + 1))
        file=$dir/$1/$round
        dd if=/dev/urandom of="$file" bs=64k count=$((round % 24 + 1)) status=none
        mkdir "$file.dir"
        if [ $((round % 3)) = 0 ]; then
            sha256sum "$file" >> $dir/"$1".sums
        else
            rm "$file"
        fi
        [ $((round % 10)) != 0 ] || sync -f $dir
        sleep 0.05
    done
}

mkfs.ext4 -q -F -b 4096 "$part"
mount -t ext4 "$part" $dir
old=$(size)
work one &
one=$!
work two &
two=$!
sleep 1
for to in 700M 1500M; do
    echo ,$to | sfdisk -q --no-reread --force -N 1 "$disk"
    partx --update --nr 1 "$disk"
    resize2fs "$part"
    [ "$(blocks "$part")" = $(($(blockdev --getsize64 "$part") / 4096)) ] ||
        fail "the superblock says $(blocks "$part") blocks"
    [ "$(size)" -gt $((old * 3 / 2)) ] || fail "statfs says $(size) blocks after $old"
    old=$(size)
    sleep 1
done
touch $dir/stop
wait $one
wait $two
rm $dir/stop

# The new space is there for files, more than the filesystem ever had before.
fallocate -l 1000M $dir/large
dd if=/dev/urandom of=$dir/new bs=1M count=20 conv=fsync status=none
sha256sum $dir/new > $dir/new.sums
check() { cat $dir/*.sums | sha256sum --quiet -c || fail "$1"; }
check 'a file is wrong'

count=$(blocks "$part")
refused EINVAL $((count - 1)) $dir
refused ENOSPC $((count + 100)) $dir
refused EPERM "$count" $dir
refused ENOTTY "$count" /dev
mount -o remount,ro $dir
refused EROFS "$count" $dir
umount $dir
e2fsck -fn "$part" || fail 'the filesystem is damaged'
mount -t ext4 "$part" $dir
[ "$(size)" = "$old" ] || fail "statfs says $(size) blocks after another mount, not $old"
check 'a file is wrong after another mount'
umount $dir

# What cannot be done is refused before anything changes.
mkfs.ext4 -q -F -b 1024 -O sparse_super2,^resize_inode "$part" 64M
mount -t ext4 "$part" $dir
refused EOPNOTSUPP $((100 * 1024)) $dir
umount $dir
e2fsck -fn "$part" || fail 'a refusal damaged the filesystem'
if [ ! -e /sys/fs/ext4/features/meta_bg_resize ]; then
    mkfs.ext4 -q -F -b 1024 -E resize=300M "$part" 64M
    mount -t ext4 "$part" $dir
    if said=$(resize2fs "$part" 1400M 2>&1); then fail 'there was room for all descriptors'; fi
    case $said in *'Not enough reserved gdt blocks'*) ;; *) fail "resize2fs says $said" ;; esac
    refused EOPNOTSUPP $((1400 * 1024)) $dir
    [ "$(blocks "$part")" = 65536 ] || fail 'a refused resize went half of the way'
    umount $dir
fi

losetup -d "$disk"
rm $image
rmdir $dir
