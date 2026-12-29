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
import ctypes
import os

MIB = 1 << 20
SIZE = 280 * MIB
free = lambda: os.statvfs("/large").f_bfree
before = free()


def filled():
    fd = os.open("/large/file", os.O_RDWR | os.O_CREAT, 0o644)
    os.posix_fallocate(fd, 0, SIZE)
    os.fsync(fd)
    return fd


libc = ctypes.CDLL(None, use_errno=True)


def fallocate(fd, mode, at, size):
    at, size = ctypes.c_int64(at), ctypes.c_int64(size)
    if libc.fallocate(fd, mode, at, size) != 0:
        raise OSError(ctypes.get_errno(), f"fallocate with mode {mode}")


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

PUNCH_HOLE, COLLAPSE_RANGE, ZERO_RANGE = 3, 8, 16
fd = filled()
os.pwrite(fd, b"first", 0)
os.pwrite(fd, b"gone", 100 * MIB)
os.pwrite(fd, b"last", SIZE - 4)
fallocate(fd, PUNCH_HOLE, 4096, SIZE - 8192)
goes_on(b"after a hole")
assert os.fstat(fd).st_blocks * 512 < 64 << 10
assert os.pread(fd, 5, 0) == b"first" and os.pread(fd, 5, SIZE - 4) == b"last"
assert os.pread(fd, 4, 100 * MIB) == bytes(4)
os.pwrite(fd, b"zeroed", 50 * MIB)
fallocate(fd, ZERO_RANGE, 4096, SIZE - 8192)
goes_on(b"after zeros")
assert os.fstat(fd).st_blocks * 512 >= SIZE
assert os.pread(fd, 6, 50 * MIB) == bytes(6)
fallocate(fd, COLLAPSE_RANGE, 4096, SIZE - 8192)
goes_on(b"after a move")
assert os.fstat(fd).st_size == 8192
assert os.pread(fd, 5, 0) == b"first" and os.pread(fd, 5, 8188) == b"last"
os.close(fd)
os.unlink("/large/file")
os.sync()
assert free() == before, f"{before - free()} blocks in use at the end"
PY
umount /large
e2fsck -fn /large.img
rm /large.img
rmdir /large
