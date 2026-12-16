# A page spans several filesystem blocks.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /small
truncate -s 32M /small.img
mkfs.ext4 -q -F -b 1024 /small.img
mount -t ext4 -o loop /small.img /small
dd if=/fixtures/random of=/small/file bs=1024 count=97 conv=fsync
[ "$(stat -c %o /small/file)" = 1024 ]
dd if=/fixtures/random of=/small/partial bs=1024 count=8 conv=fsync
fallocate -p -o 1024 -l 2048 /small/partial
dd if=/fixtures/random of=/small/direct bs=4096 count=3 oflag=direct
dd if=/fixtures/random of=/small/sparse bs=1024 seek=5 count=1 conv=fsync
# Stores to a page whose blocks come and go while it is mapped.
/nix/profile/bin/python3 - <<'PY'
import ctypes
import mmap
import os

PUNCH, ZERO = 3, 0x10
libc = ctypes.CDLL(None, use_errno=True)
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]


def change(fd, mode):
    assert libc.fallocate(fd, mode, 1024, 1024) == 0, os.strerror(ctypes.get_errno())


def stored(name, then):
    fd = os.open(f"/small/{name}", os.O_RDWR | os.O_CREAT)
    os.write(fd, b"a" * 4096)
    page = mmap.mmap(fd, 4096)
    page[0] = ord("b")
    then(fd, page)
    page[1500] = ord("c")
    page.close()
    os.close(fd)


def grow(to):
    def then(fd, page):
        os.ftruncate(fd, 1024)
        page[1] = ord("b")
        to(fd)

    return then


stored("punched", lambda fd, page: change(fd, PUNCH))
stored("zeroed", lambda fd, page: change(fd, ZERO))
stored("grown", grow(lambda fd: os.ftruncate(fd, 4096)))
stored("appended", grow(lambda fd: os.pwrite(fd, b"d", 3000)))
PY
umount /small
e2fsck -fn /small.img
mount -r -t ext4 -o loop /small.img /small
cmp -n 99328 /fixtures/random /small/file
cmp -n 12288 /fixtures/random /small/direct
/nix/profile/bin/python3 - <<'PY'
from pathlib import Path
with open("/fixtures/random", "rb") as f:
    data = f.read(8192)
assert Path("/small/partial").read_bytes() == data[:1024] + bytes(2048) + data[3072:]
assert Path("/small/sparse").read_bytes() == bytes(5120) + data[:1024]
hole = bytes(476) + b"c" + bytes(547)
for name in ["punched", "zeroed"]:
    assert Path(f"/small/{name}").read_bytes() == b"b" + b"a" * 1023 + hole + b"a" * 2048, name
start = b"bb" + b"a" * 1022 + hole
assert Path("/small/grown").read_bytes() == start + bytes(2048)
assert Path("/small/appended").read_bytes() == start + bytes(952) + b"d"
PY
umount /small
rm /small.img
rmdir /small
