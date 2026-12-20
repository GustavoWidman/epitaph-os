# The services initramfs has no udev. The test ESP follows the swap scratch disk.
. /usr/lib/epitaph/lib
set -eu
if [ -e /proc/modules ]; then
    echo "udev names disks on Linux"
    exit 77
fi
for name in by-label/TESTESP by-uuid/ABCD-1234 \
    by-partuuid/ebecbf01-74dd-42c7-a22e-5d33bbe233af 'by-partlabel/Test\x20ESP'; do
    same "$name" "$(readlink "/dev/disk/$name")" ../../vdb1
    test -b "/dev/disk/$name"
done
