# Files with blocks in more block groups than the journal has blocks, as on a
# filesystem that was made small and grew: what frees or takes them all goes in
# several transactions, others go on in between, and e2fsck finds nothing.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /large
truncate -s 320M /large.img
# A journal of 1024 blocks for 1280 groups.
mkfs.ext4 -q -F -b 1024 -g 256 -I 256 -N 15360 -J size=1 -O ^resize_inode /large.img
mount -t ext4 -o loop /large.img /large
/nix/profile/bin/python3 - <<'PY'
import os

MIB = 1 << 20
SIZE = 280 * MIB
free = lambda: os.statvfs("/large").f_bfree
before = free()


def filled():
    fd = os.open("/large/file", os.O_RDWR | os.O_CREAT, 0o644)
    for at in range(0, SIZE, 8 * MIB):
        os.posix_fallocate(fd, at, 8 * MIB)
        os.fsync(fd)
    return fd


def goes_on(what):
    fd = os.open("/large/other", os.O_RDWR | os.O_CREAT, 0o644)
    os.write(fd, what)
    os.fsync(fd)
    os.close(fd)
    with open("/large/other", "rb") as other:
        assert other.read() == what
    os.unlink("/large/other")
    os.sync()


fd = filled()
os.unlink("/large/file")
os.close(fd)
goes_on(b"after a removal")
assert free() == before, f"{before - free()} blocks in use after the removal"

fd = filled()
os.pwrite(fd, b"kept", 5000)
os.ftruncate(fd, 5004)
goes_on(b"after a cut")
assert os.pread(fd, 8, 5000) == b"kept"
os.ftruncate(fd, SIZE)
assert not any(os.pread(fd, MIB, 5004)) and not any(os.pread(fd, MIB, SIZE - MIB))
os.close(fd)
with open("/large/file", "wb"):
    pass
os.unlink("/large/file")
os.sync()
assert free() == before, f"{before - free()} blocks in use after the cuts"
PY
umount /large
e2fsck -fn /large.img
rm /large.img
rmdir /large
