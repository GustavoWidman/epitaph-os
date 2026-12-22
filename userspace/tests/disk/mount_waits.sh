# A mount that waits for its disk holds up no other disk, and a disk mounted
# twice at once is one filesystem.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
# Nobody else makes the nodes here.
export DM_DISABLE_UDEV=1
mountpoint -q /sys || /bin/mount -t sysfs none /sys
fail() { echo "$*" >&2; exit 1; }

for name in cold warm; do
    truncate -s 16M /tmp/$name.img
    mkfs.ext4 -q /tmp/$name.img
done
mkdir -p /cold /again /warm
cold=$(losetup -f --show /tmp/cold.img)
warm=$(losetup -f --show /tmp/warm.img)

# A suspended disk answers once it is resumed. Without --nolockfs Linux
# refuses to mount it.
dmsetup create cold --table "0 32768 linear $cold 0"
dmsetup suspend --nolockfs cold
# Whatever becomes of this script, the disk does not stay suspended.
(while kill -0 $$ 2> /dev/null; do sleep 0.2; done; dmsetup resume cold 2> /dev/null || :) &
watcher=$!

mount -t ext4 /dev/mapper/cold /cold &
first=$!
mount -t ext4 /dev/mapper/cold /again &
second=$!
sleep 0.5
kill -0 $first || fail "the first mount did not wait for the disk"
kill -0 $second || fail "the second mount did not wait for the disk"

# Runs a command that has three seconds.
soon() {
    "$@" &
    local command=$! tries=30
    while kill -0 $command 2> /dev/null; do
        [ $tries -gt 0 ] || fail "held up: $*"
        tries=$((tries - 1))
        sleep 0.1
    done
    wait $command
}
soon mount -t ext4 "$warm" /warm
soon dd if=/dev/urandom of=/warm/file bs=64k count=4 conv=fsync status=none
soon umount /warm
kill -0 $first || fail "the first mount did not wait until the end"

dmsetup resume cold
wait $first
wait $second
echo one > /cold/file
[ "$(cat /again/file)" = one ] || fail "the disk is two filesystems"
umount /cold /again
kill $watcher
dmsetup remove cold
losetup -d "$cold" "$warm"
