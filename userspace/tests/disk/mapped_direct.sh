# A mapped disk takes a direct transfer of 1 MiB, which is more than many disks
# take at once: the spare disk gets it in parts that it takes, and the data is
# right. /bad-read on it has a block that does not read.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
# Nobody else makes the nodes here.
export DM_DISABLE_UDEV=1
mountpoint -q /sys || /bin/mount -t sysfs none /sys
fail() { echo "$*" >&2; exit 1; }

spare=$(findfs LABEL=spare) || fail "no disk is labelled spare"
sectors=$(blockdev --getsz "$spare")
key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
key=${key}202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f

# Reads at once four of the MiB of $1 that read in blocks of 4 KiB.
whole_reads() {
    good=0
    for at in $(seq 0 $((sectors / 2048 - 1))); do
        dd if="$1" of=/tmp/want iflag=direct bs=4096 skip=$((at * 256)) count=256 2> /dev/null || continue
        dd if="$1" of=/tmp/got iflag=direct bs=1M skip="$at" count=1 2> /tmp/dd-error ||
            fail "$1: MiB $at does not read at once: $(cat /tmp/dd-error)"
        cmp /tmp/want /tmp/got || fail "$1: MiB $at differs"
        good=$((good + 1))
        [ $good -lt 4 ] || return 0
    done
    fail "$1: only $good MiB read"
}

dmsetup create sealed --readonly --table "0 $sectors crypt aes-xts-plain64 $key 0 $spare 0"
whole_reads /dev/mapper/sealed
dmsetup remove sealed

dmsetup create whole --table "0 $sectors linear $spare 0"
whole_reads /dev/mapper/whole
mkdir -p /tmp/mapped
mount -t ext4 /dev/mapper/whole /tmp/mapped
head -c 4M /dev/urandom > /tmp/data
dd if=/tmp/data of=/tmp/mapped/direct oflag=direct bs=1M 2> /tmp/dd-error ||
    fail "a direct write: $(cat /tmp/dd-error)"
dd if=/tmp/mapped/direct of=/tmp/got iflag=direct bs=1M 2> /tmp/dd-error ||
    fail "a direct read: $(cat /tmp/dd-error)"
cmp /tmp/data /tmp/got || fail "what was written directly differs"
cp /tmp/data /tmp/mapped/cached
sync -f /tmp/mapped/cached || fail "the writeback failed"
echo 3 > /proc/sys/vm/drop_caches
cmp /tmp/data /tmp/mapped/cached || fail "what was written back differs"
rm /tmp/mapped/direct /tmp/mapped/cached
umount /tmp/mapped
dmsetup remove whole
