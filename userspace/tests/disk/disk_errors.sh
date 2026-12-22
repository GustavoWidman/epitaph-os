# A disk that fails a request fails only who asked: on the spare disk,
# /bad-read has a block that does not read and /bad-write one that does not
# write, both of 16 blocks with the trouble in block 9. The read of that
# block fails with EIO and the others' do not, an fsync after a write to it
# fails, and the filesystem and the root work on.
fail() { echo "$*" >&2; exit 1; }

mountpoint -q /sys || mount -t sysfs none /sys
spare=$(findfs LABEL=spare) || fail "no disk is labelled spare"
at=/tmp/spare
mkdir $at && mount -t ext4 "$spare" $at || fail "cannot mount $spare"

# One block of $1, number $2, to standard output.
block() { dd if="$at/$1" bs=4096 skip="$2" count=1 2>/tmp/dd-error; }

for index in 0 8 9 10 15; do
    block bad-write $index > /tmp/want || fail "block $index of bad-write: $(cat /tmp/dd-error)"
    if block bad-read $index > /tmp/got; then
        [ $index -ne 9 ] || fail "the bad block reads"
        cmp /tmp/got /tmp/want || fail "block $index of bad-read differs"
    else
        [ $index -eq 9 ] || fail "block $index of bad-read: $(cat /tmp/dd-error)"
        grep -q "I/O error" /tmp/dd-error || fail "reading the bad block: $(cat /tmp/dd-error)"
    fi
done

if dd if=/dev/zero of=$at/bad-write bs=4096 seek=9 count=1 conv=notrunc,fsync 2>/tmp/dd-error; then
    fail "fsync succeeds though the block was not written"
fi
# Linux has ENODATA for what an NVMe disk calls an error of its medium.
grep -qE "I/O error|No data available" /tmp/dd-error || fail "fsync of the bad block: $(cat /tmp/dd-error)"
dd if=/tmp/want of=$at/bad-write bs=4096 seek=3 count=1 conv=notrunc,fsync 2>/tmp/dd-error ||
    fail "writing a good block after the bad one: $(cat /tmp/dd-error)"

echo alive > $at/alive && sync && echo 3 > /proc/sys/vm/drop_caches
[ "$(cat $at/alive)" = alive ] || fail "the spare disk does not keep a new file"
echo alive > /disk-errors && sync && [ "$(cat /disk-errors)" = alive ] && rm /disk-errors ||
    fail "the root does not keep a new file"
umount $at || fail "cannot unmount the spare disk"
