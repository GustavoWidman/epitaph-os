# fio measures a loop device over a prewritten ext4 file. O_DIRECT bypasses
# the block device cache. The backing file uses the default buffered I/O.
. /libexec/apps/setup.sh
mountpoint -q /sys || mount -t sysfs none /sys
dir=$(mktemp -d -p "$HOME")
cd "$dir"
dd if=/dev/zero of=image bs=1M count=128 conv=fsync
disk=$(losetup --find --show "$dir/image")
trap 'losetup -d "$disk"; rm -rf "$dir"' EXIT
for depth in 1 32; do
    for op in read write randread randwrite; do
        case $op in
            rand*) size=4k ;;
            *) size=128k ;;
        esac
        case $op in
            *read) column=7 ;;
            *write) column=48 ;;
        esac
        fio --name=loop --filename="$disk" --size=128M --direct=1 --ioengine=libaio \
            --rw="$op" --bs="$size" --iodepth="$depth" --runtime=2 --time_based \
            --minimal > log || fail "$op: $(cat log)"
        echo "bench loop_${op}_${size}_qd$depth $(cut -d ';' -f "$column" log) KiB/s" > /dev/console
    done
done
