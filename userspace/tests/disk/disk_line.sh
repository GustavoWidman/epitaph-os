# Disks in files on disks in files, which all go with the last unmount: directly
# on each other, and with an overlay between each.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || mount -t sysfs none /sys
mkdir /line
ls /sys/block > /disks

# The most disks on top of each other. Linux has no limit.
case $(uname -r) in
*epitaph*) most=6 ;;
*) most= ;;
esac

# line LEVELS KIND
line() {
    mount -t tmpfs none /line
    at=/line
    i=0
    while [ $i -lt "$1" ]; do
        truncate -s 64M "$at/image"
        mkfs.ext4 -q -F -b 4096 -O ^has_journal "$at/image"
        disk=/line/disk$i
        mkdir "$disk"
        mount -t ext4 -o loop "$at/image" "$disk"
        at=$disk
        if [ "$2" = overlays ]; then
            at=/line/over$i
            mkdir "$at" "$disk/lower" "$disk/upper" "$disk/work"
            mount -t overlay -o "lowerdir=$disk/lower,upperdir=$disk/upper,workdir=$disk/work" none "$at"
        fi
        i=$((i + 1))
    done
    if [ "$1" = "$most" ]; then
        truncate -s 1M "$at/more"
        if losetup --find "$at/more"; then
            echo "there are more than $most disks on top of each other"
            exit 1
        fi
    fi
    # The file of each disk keeps the filesystem below, until the last goes.
    i=0
    while [ $i -lt "$1" ]; do
        umount -l "/line/disk$i"
        [ "$2" = plain ] || umount -l "/line/over$i"
        i=$((i + 1))
    done
    umount /line
    [ -z "$(losetup -a)" ]
}

line 6 plain
# Each flush, of mkfs.ext4 and of every unmount, goes down through all the disks
# below, so many of them take long.
line "${most:-12}" overlays
rmdir /line
# The numbers go again, as another test may add one of them.
python3 - <<'PY'
import os
from fcntl import ioctl

REMOVE = 0x4c81
with open("/disks") as disks, open("/dev/loop-control") as control:
    for disk in set(os.listdir("/sys/block")) - set(disks.read().split()):
        ioctl(control, REMOVE, int(disk.removeprefix("loop")))
PY
rm /disks
