# What a loop disk cannot read of its file fails and never reads as zeros,
# however much one request asks for. Block 9 of the spare disk's /bad-read does
# not read and block 9 of its /bad-write does not write.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || mount -t sysfs none /sys
spare=$(findfs LABEL=spare)
mkdir /spare /over
mount -t ext4 "$spare" /spare
cat > /loop-errors.py <<'PY'
import errno, mmap, os, sys

PAGE, BAD = 4096, 9
# Linux has ENODATA for what an NVMe disk calls an error of its medium.
ERRORS = (errno.EIO, errno.ENODATA)

def drop_caches():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as file:
        file.write("3")

def fails(what, call, *args):
    try:
        got = call(*args)
    except OSError as err:
        assert err.errno in ERRORS, (what, err)
    else:
        raise AssertionError(f"{what} succeeds with {got}")

def read(fd, block, count):
    """Some of `count` blocks from `block` on, or None for an error."""
    buffer = mmap.mmap(-1, count * PAGE)
    try:
        got = os.preadv(fd, [buffer], block * PAGE)
    except OSError as err:
        assert err.errno in ERRORS, err
        return None
    return buffer[:got]

def check(path, want, flags=0):
    """Every read of `path` has the bytes of `want` or fails. One of the bad
    block fails, and one of a good block alone does not. Several good blocks
    may: Linux caches some in one piece with the bad one."""
    blocks = len(want) // PAGE
    for count in (blocks, 4, 2, 1):
        for block in range(0, blocks, count):
            what = f"{path}, flags {flags:o}: {count} blocks from {block} on"
            drop_caches()
            fd = os.open(path, os.O_RDONLY | flags)
            got = read(fd, block, count)
            os.close(fd)
            holds_bad = block <= BAD < block + count
            if got is None:
                assert holds_bad or count > 1, f"{what} fail"
                continue
            at = block * PAGE
            wrong = [(at + index) // PAGE for index in range(0, len(got), PAGE)
                     if got[index:index + PAGE] != want[at + index:][:PAGE]]
            assert not wrong, f"{what}: {wrong} differ"
            most = (BAD - block if holds_bad else count) * PAGE
            assert len(got) <= most, f"{what}: the bad block reads"
            assert got, f"{what} read nothing"

mode, path, original = sys.argv[1:4]
with open(original, "rb") as file:
    want = file.read()
if mode == "read":
    check(path, want)
    check(path, want, os.O_DIRECT)
elif mode == "part":
    # A part of a block needs the rest of it from the file. These write what
    # is there, so the file stays as it is.
    buffer = mmap.mmap(-1, 2 * PAGE)
    for flags in (0, os.O_DIRECT):
        drop_caches()
        fd = os.open(path, os.O_RDWR | flags)
        def write(offset, length):
            buffer[:length] = want[offset:][:length]
            done = os.pwritev(fd, [memoryview(buffer)[:length]], offset)
            os.fsync(fd)
            # It may stop at the bad block.
            if done < length:
                raise OSError(errno.EIO, "a short write")
        bad = BAD * PAGE
        fails("a write to a part of the bad block", write, bad + 512, 512)
        # Linux's loop disk takes one for done of which the file took a part.
        if "epitaph" in os.uname().release:
            fails("one that ends in it", write, bad - PAGE, PAGE + 512)
        write((BAD - 2) * PAGE + 512, 512)
        os.close(fd)
elif mode == "sync":
    fd = os.open(path, os.O_RDWR)
    def write(block):
        os.pwrite(fd, want[block * PAGE:][:PAGE], block * PAGE)
        os.fsync(fd)
    write(BAD - 1)
    fails("an fsync of the bad block", write, BAD)
    os.close(fd)
PY
check() { /nix/profile/bin/python3 /loop-errors.py "$@"; }
# What is in /bad-read, whose bad block only the other file can tell.
for block in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    from=bad-read
    [ $block -ne 9 ] || from=bad-write
    dd if=/spare/$from bs=4096 skip=$block count=1 iflag=direct status=none
done > /read
dd if=/spare/bad-write of=/write bs=4096 status=none

for direct in off on; do
    disk=$(losetup --find --show --direct-io=$direct /spare/bad-read)
    check read "$disk" /read
    # A loop disk with direct I/O reads nothing for a write of whole sectors.
    [ $direct = on ] || check part "$disk" /read
    losetup -d "$disk"
done
disk=$(losetup --find --show /spare/bad-write)
check sync "$disk" /write
losetup -d "$disk"
umount /spare

# The filesystem of the spare disk through a loop disk on it.
disk=$(losetup --find --show "$spare")
mount -t ext4 "$disk" /over
check read /over/bad-read /read
check sync /over/bad-write /write
umount /over
losetup -d "$disk"
rmdir /spare /over
rm /read /write /loop-errors.py
